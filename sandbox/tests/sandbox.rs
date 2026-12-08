//! Each broker (the enclave stand-in) runs as namespace init so its exit also removes every
//! worker descendant. Requires root: run the built test executable under sudo.

#[cfg(target_os = "linux")]
use std::{fs::File, os::unix::fs::PermissionsExt, path::Path, process::Command, time::Duration};

#[cfg(target_os = "linux")]
use tabernaculum::{
    ConnectionConfig, ConnectionError, DIRECT_WORKER_UID, DirectWorker, DirectWorkerError,
    Launcher, Limits, OneShotPool, OutputStream, POOL_UID_BASE, Pool, PoolConfig, PoolError,
    RestartPolicy, SandboxConfig, SeccompPolicy, WorkerOutput,
};

#[cfg(target_os = "linux")]
fn peer() -> String {
    std::env::var("WORKER_TEST_PEER")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_sandbox-test-worker").to_owned())
}
#[cfg(target_os = "linux")]
fn policy() -> String {
    std::env::var("WORKER_TEST_POLICY")
        .unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/worker.policy").to_owned())
}
#[cfg(target_os = "linux")]
const FATAL_EXIT: i32 = 70;

#[cfg(target_os = "linux")]
/// Allows startup initialization while keeping deliberately stuck requests short.
fn config() -> ConnectionConfig {
    ConnectionConfig {
        startup_timeout: Duration::from_secs(2),
        request_timeout: Duration::from_secs(2),
        max_ready_bytes: 16,
        max_request_bytes: 1024,
        max_response_bytes: 1024,
    }
}

#[cfg(target_os = "linux")]
static POLICY: std::sync::LazyLock<SeccompPolicy> =
    std::sync::LazyLock::new(SeccompPolicy::default_worker);

#[cfg(target_os = "linux")]
/// Explicit test budgets; production must size these against its enclave memory reservation.
fn sandbox(root: &Path) -> SandboxConfig<'_> {
    SandboxConfig {
        root,
        limits: Limits {
            address_space_bytes: 1 << 30,
            max_threads: 8,
        },
        policy: &POLICY,
        output: WorkerOutput::Discard,
    }
}

#[cfg(target_os = "linux")]
/// Output cases; Inherit writes into the supervisor's pipes.
fn sandbox_for<'a>(case: &str, root: &'a Path) -> SandboxConfig<'a> {
    let output = match case {
        "inherit-output" => WorkerOutput::Inherit,
        "capture-output" => WorkerOutput::Capture,
        _ => return sandbox(root),
    };
    SandboxConfig {
        output,
        ..sandbox(root)
    }
}

#[cfg(target_os = "linux")]
/// What request 230 writes, after the startup output every non-null stdio receives.
fn expected_output() -> (Vec<u8>, Vec<u8>) {
    let mut stderr = format!("{}\n", "z".repeat(2 * 1024 * 1024)).into_bytes();
    stderr.extend_from_slice(b"ERROR worker \x1b[31mred\x1b[0m\n");
    stderr.extend_from_slice(format!("{}\n", "x".repeat(20_000)).as_bytes());
    (b"worker stdout line\n".to_vec(), stderr)
}

#[cfg(target_os = "linux")]
/// Chooses fixture behavior through the request's first byte.
fn request(id: u8) -> Vec<u8> {
    vec![id; 8]
}

#[cfg(target_os = "linux")]
/// The broker owns process termination; expose the original error for the test supervisor.
fn fatal(error: ConnectionError) -> ! {
    eprintln!("fatal_worker:{error}");
    std::process::exit(FATAL_EXIT);
}

/// Exits with `FATAL_EXIT` so the parent test can see the fatal path ran.
#[cfg(target_os = "linux")]
fn pool_fatal(error: PoolError) -> ! {
    eprintln!("fatal_worker:{error}");
    std::process::exit(FATAL_EXIT);
}

/// A pool with fast health checks and short backoff for the Minijail tests.
#[cfg(target_os = "linux")]
fn pool_config(size: usize, max_failures: usize) -> PoolConfig {
    PoolConfig {
        size,
        health_interval: Duration::from_millis(20),
        restart: RestartPolicy {
            initial_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(100),
            max_failures,
            window: Duration::from_secs(60),
        },
        ..PoolConfig::default()
    }
}

#[cfg(target_os = "linux")]
/// Polls the pool for up to three seconds.
async fn wait_for(pool: &Pool, done: impl Fn(&Pool) -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while !done(pool) {
        assert!(
            std::time::Instant::now() < deadline,
            "pool state not reached: {:?}",
            pool.status()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[cfg(target_os = "linux")]
/// Polls a one-shot pool until its replacement is ready, for up to three seconds.
async fn wait_for_one_shot(pool: &OneShotPool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while !pool.status().is_full() {
        assert!(
            std::time::Instant::now() < deadline,
            "no replacement: {:?}",
            pool.status()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[cfg(target_os = "linux")]
/// Pool cases: the launcher is forked before the runtime and spawns every worker after it.
fn pool_broker(case: &str, binary: &File, root: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let broker = unsafe { libc::getpid() };
    match case {
        "pool-threaded" => {
            std::thread::spawn(std::thread::park);
            assert!(matches!(
                Launcher::fork(binary, sandbox(root), config()),
                Err(PoolError::MultiThreaded)
            ));
            return Ok(());
        }
        "pool-invalid-sandbox" => {
            // An invalid sandbox is rejected before the launcher is forked.
            let unlimited = SandboxConfig {
                limits: Limits {
                    max_threads: 0,
                    ..sandbox(root).limits
                },
                ..sandbox(root)
            };
            assert!(matches!(
                Launcher::fork(binary, unlimited, config()),
                Err(PoolError::InvalidConfig("invalid resource limits"))
            ));
            assert!(children(broker).is_empty());
            return Ok(());
        }
        _ => {}
    }
    let sandbox = if case.starts_with("pool-capture") {
        sandbox_for("capture-output", root)
    } else {
        sandbox(root)
    };
    let launcher = Launcher::fork(binary, sandbox, config())?;
    runtime().block_on(pool_case(case, launcher, broker))
}

/// Runs the named pool scenario against a real launcher.
#[cfg(target_os = "linux")]
async fn pool_case(
    case: &str,
    launcher: Launcher,
    broker: i32,
) -> Result<(), Box<dyn std::error::Error>> {
    match case {
        "pool-supervised" => {
            let pool = Pool::start(launcher, pool_config(3, 5), pool_fatal).await?;
            assert!(pool.take_output().is_none());
            let [launcher] = children(broker)[..] else {
                panic!("the broker must only parent the launcher");
            };
            assert_eq!(children(launcher).len(), 3);

            // Each slot has its own UID, so held workers report distinct ones.
            let mut leases = Vec::new();
            for _ in 0..3 {
                leases.push(pool.acquire().await?);
            }
            let mut uids = Vec::new();
            for lease in &mut leases {
                let uid = lease.exchange(request(233)).await?;
                uids.push(u32::from_le_bytes(uid[..].try_into()?));
            }
            uids.sort_unstable();
            assert_eq!(
                uids,
                (0..3).map(|slot| POOL_UID_BASE + slot).collect::<Vec<_>>()
            );
            // With every worker leased, waiting is bounded only by the caller's deadline.
            assert!(
                tokio::time::timeout(Duration::from_millis(50), pool.acquire())
                    .await
                    .is_err()
            );
            // Per-UID thread budgets: one worker gets all seven extra threads.
            assert_eq!(leases[0].exchange(request(222)).await?, request(222));
            drop(leases);

            let started = std::time::Instant::now();
            let (a, b, c) = tokio::join!(
                pool.exchange(request(234)),
                pool.exchange(request(234)),
                pool.exchange(request(234))
            );
            assert_eq!((a?, b?, c?), (request(234), request(234), request(234)));
            assert!(
                started.elapsed() < Duration::from_millis(800),
                "requests ran serially"
            );

            let victim = pool.workers()[0];
            pool.kill(victim)?;
            wait_for(&pool, |pool| {
                pool.status().is_full() && !pool.workers().contains(&victim)
            })
            .await;
            assert_eq!(pool.status().recent_failures, 0);

            // A retired lease's worker is reaped and never serves another request.
            let mut lease = pool.acquire().await?;
            let retired = lease.id();
            assert_eq!(lease.exchange(request(1)).await?, request(1));
            lease.retire();
            wait_for(&pool, |pool| {
                pool.status().is_full() && !pool.workers().contains(&retired)
            })
            .await;
            assert_eq!(children(launcher).len(), 3);
            assert_eq!(pool.status().recent_failures, 0);

            // A crash, an idle exit and a seccomp kill each retire only their worker; only the
            // idle exit had no request to blame, so only it counts.
            assert!(matches!(
                pool.exchange(request(253)).await,
                Err(PoolError::Worker(_))
            ));
            wait_for(&pool, |pool| pool.status().is_full()).await;
            assert_eq!(pool.exchange(request(235)).await?, request(235));
            wait_for(&pool, |pool| {
                pool.status().recent_failures == 1 && pool.status().is_full()
            })
            .await;
            assert!(matches!(
                pool.exchange(request(202)).await,
                Err(PoolError::Worker(_))
            ));
            wait_for(&pool, |pool| pool.status().is_full()).await;
            assert_eq!(pool.status().recent_failures, 1);

            // Retired workers were reaped, not left as zombies.
            assert_eq!(children(launcher).len(), 3);
            pool.shutdown().await;
            assert!(children(broker).is_empty());
        }
        "pool-one-shot" => {
            let pool = OneShotPool::start(launcher, pool_config(1, 5), pool_fatal).await?;
            let [launcher] = children(broker)[..] else {
                panic!("the broker must only parent the launcher");
            };
            // Every request lands on a fresh process, even with one slot.
            for _ in 0..3 {
                wait_for_one_shot(&pool).await;
                assert_eq!(pool.exchange(request(236)).await?, 1_u32.to_le_bytes());
            }
            assert!(matches!(
                pool.exchange_checked(request(1), |_| false).await,
                Err(PoolError::Worker(ConnectionError::Protocol))
            ));
            wait_for_one_shot(&pool).await;
            assert_eq!(pool.status().recent_failures, 0);
            // A cancelled request still retires its worker.
            let cancelled =
                tokio::time::timeout(Duration::from_millis(50), pool.exchange(request(237))).await;
            assert!(cancelled.is_err());
            wait_for_one_shot(&pool).await;
            assert_eq!(pool.exchange(request(236)).await?, 1_u32.to_le_bytes());
            // Retired workers were reaped, not left as zombies.
            wait_for_one_shot(&pool).await;
            assert_eq!(children(launcher).len(), 1);
            pool.shutdown().await;
        }
        "pool-capture" => {
            let settings = PoolConfig {
                output_capacity: 4096,
                ..pool_config(2, 5)
            };
            let pool = Pool::start(launcher, settings, pool_fatal).await?;
            let mut output = pool.take_output().expect("captured output");
            assert!(pool.take_output().is_none());
            let mut lease = pool.acquire().await?;
            let id = lease.id();
            assert_eq!(lease.exchange(request(230)).await?, request(230));
            drop(lease);

            // Rebuild this worker's streams; continued chunks join without a newline.
            let expected = expected_output();
            let mut streams = (Vec::new(), Vec::new());
            while streams != expected {
                let line = tokio::time::timeout(Duration::from_secs(3), output.recv())
                    .await?
                    .expect("an open output channel");
                assert!(line.worker.slot < 2, "untagged line: {:?}", line.worker);
                if line.worker != id {
                    continue;
                }
                let stream = match line.stream {
                    OutputStream::Stdout => &mut streams.0,
                    OutputStream::Stderr => &mut streams.1,
                };
                stream.extend_from_slice(&line.line);
                if !line.continued {
                    stream.push(b'\n');
                }
            }
            assert_eq!(pool.dropped_output_lines(), 0);
            pool.shutdown().await;
            // All senders drop once the pool and every worker are gone.
            tokio::time::timeout(Duration::from_secs(3), async {
                while output.recv().await.is_some() {}
            })
            .await?;
        }
        "pool-capture-overflow" => {
            // Nobody reads: startup output overflows the channel instead of blocking workers.
            let settings = PoolConfig {
                output_capacity: 1,
                ..pool_config(1, 5)
            };
            let pool = OneShotPool::start(launcher, settings, pool_fatal).await?;
            assert_eq!(pool.exchange(request(230)).await?, request(230));
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            while pool.dropped_output_lines() == 0 {
                assert!(std::time::Instant::now() < deadline, "no line was dropped");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let output = pool.take_output().expect("captured output");
            assert!(output.len() <= 1);
            pool.shutdown().await;
        }
        "pool-cancelled-exchange" => {
            let pool = Pool::start(launcher, pool_config(1, 5), pool_fatal).await?;
            let id = pool.workers()[0];
            let cancelled =
                tokio::time::timeout(Duration::from_millis(50), pool.exchange(request(237))).await;
            assert!(cancelled.is_err(), "request 237 must outlast the caller");
            assert_eq!(pool.status().draining, 1);
            // The same worker serves the next request once its leftover finished.
            assert_eq!(pool.exchange(request(1)).await?, request(1));
            assert_eq!(pool.workers(), [id]);
            assert_eq!(pool.status().recent_failures, 0);
        }
        "pool-shutdown" => {
            let pool = Pool::start(launcher, pool_config(2, 5), pool_fatal).await?;
            assert_eq!(children(broker).len(), 1);
            pool.shutdown().await;
            assert!(
                children(broker).is_empty(),
                "shutdown returned before the launcher was reaped"
            );
        }
        "pool-launcher-death" => {
            let _pool = Pool::start(launcher, pool_config(1, 5), pool_fatal).await?;
            let [launcher] = children(broker)[..] else {
                panic!("the broker must only parent the launcher");
            };
            // Stop the launcher so it cannot respawn, end its workers, then the launcher.
            unsafe { libc::kill(launcher, libc::SIGSTOP) };
            for worker in children(launcher) {
                unsafe { libc::kill(worker, libc::SIGKILL) };
            }
            unsafe { libc::kill(launcher, libc::SIGKILL) };
            tokio::time::sleep(Duration::from_secs(5)).await;
            panic!("a dead launcher must be fatal");
        }
        "pool-crash-loop" => {
            let pool = Pool::start(launcher, pool_config(1, 2), pool_fatal).await?;
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            // Each worker exits after its response; the health check counts the idle exit. The
            // pause keeps the next request off a worker that already exited.
            while std::time::Instant::now() < deadline {
                let _ = pool.exchange(request(235)).await;
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            panic!("a crash loop must be fatal");
        }
        _ => panic!("unknown pool case: {case}"),
    }
    Ok(())
}

#[cfg(target_os = "linux")]
/// A current-thread runtime starts no threads, so workers can still be forked while it exists.
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("broker runtime")
}

#[cfg(target_os = "linux")]
/// Forks outside the runtime and waits for readiness inside it.
fn spawn(
    runtime: &tokio::runtime::Runtime,
    binary: &File,
    sandbox: SandboxConfig<'_>,
    config: ConnectionConfig,
) -> Result<(DirectWorker, Vec<u8>), DirectWorkerError> {
    let starting = DirectWorker::start(binary, sandbox, config, fatal)?;
    runtime.block_on(starting.ready())
}

#[cfg(target_os = "linux")]
/// The worker's PID; each broker parents exactly one.
fn worker_pid() -> i32 {
    let [pid] = children(unsafe { libc::getpid() })[..] else {
        panic!("the broker must parent exactly one worker");
    };
    pid
}

#[cfg(target_os = "linux")]
/// True once `pid` exited, without reaping it.
fn exited(pid: i32) -> bool {
    // SAFETY: Zero initializes siginfo_t, and waitid writes only this owned buffer.
    let mut status: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let result = unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            &mut status,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    result == 0 && unsafe { status.si_pid() } != 0
}

#[cfg(target_os = "linux")]
fn children(pid: i32) -> Vec<i32> {
    std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
        .unwrap()
        .split_whitespace()
        .map(|pid| pid.parse().unwrap())
        .collect()
}

#[cfg(target_os = "linux")]
/// Captured output is drained between `start` and `ready`, as production callers must.
fn capture_broker(
    case: &str,
    binary: &File,
    root: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let capture = || sandbox_for("capture-output", root);
    let runtime = runtime();
    match case {
        "capture-output" => {
            let mut starting = DirectWorker::start(binary, capture(), config(), fatal)?;
            runtime.block_on(async {
                let readers = [starting.take_stdout()?, starting.take_stderr()?].map(|pipe| {
                    let mut pipe = pipe.expect("captured stream");
                    tokio::spawn(async move {
                        let mut bytes = Vec::new();
                        tokio::io::AsyncReadExt::read_to_end(&mut pipe, &mut bytes)
                            .await
                            .map(|_| bytes)
                    })
                });
                assert!(starting.take_stdout()?.is_none() && starting.take_stderr()?.is_none());
                // The worker writes 2 MiB before readiness; this only returns because it was drained.
                let (mut worker, ready) = starting.ready().await?;
                assert_eq!(ready, b"ready");
                assert!(worker.take_stdout()?.is_none() && worker.take_stderr()?.is_none());
                assert_eq!(worker.exchange(request(230)).await?, request(230));
                // Killing the worker closes its write ends, so both readers reach EOF.
                drop(worker);
                let [stdout, stderr] = readers;
                let output = (stdout.await??, stderr.await??);
                assert_eq!(
                    output,
                    expected_output(),
                    "captured bytes must be unchanged"
                );
                Ok::<_, Box<dyn std::error::Error>>(())
            })?;
        }
        "capture-abandoned" => {
            let starting = DirectWorker::start(binary, capture(), config(), fatal)?;
            let pid = worker_pid();
            drop(starting);
            // Test-only reaping proves the dropped handle requested SIGKILL.
            let mut status = 0;
            assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
            assert!(libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGKILL);
        }
        _ => panic!("unknown capture case: {case}"),
    }
    Ok(())
}

#[cfg(target_os = "linux")]
/// Executes one broker lifetime without libtest threads or in-process worker replacement.
fn broker(case: &str, mut root: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let binary = File::open(if case == "bad-executable" {
        policy()
    } else {
        peer()
    })?;
    // The worker checks that unrelated descriptors do not survive launch.
    use std::os::fd::{AsRawFd, FromRawFd};
    let secret = File::open("/dev/null")?;
    let unrelated_fd = unsafe { libc::fcntl(secret.as_raw_fd(), libc::F_DUPFD, 64) };
    assert_eq!(unrelated_fd, 64);
    // SAFETY: fcntl returned a newly owned descriptor.
    let _unrelated_fd = unsafe { File::from_raw_fd(unrelated_fd) };
    if case.starts_with("capture-") {
        return capture_broker(case, &binary, root);
    }
    if case.starts_with("pool-") {
        return pool_broker(case, &binary, root);
    }

    if case == "nitro-root" {
        // Match the pinned AWS init's bind, move, chroot sequence.
        // Only the broker needs proc/dev; the nested worker must still see neither.
        use std::os::unix::ffi::OsStrExt;
        let outer_root = root.parent().unwrap();
        let outer_path = std::ffi::CString::new(outer_root.as_os_str().as_bytes())?;
        assert_eq!(
            unsafe {
                libc::mount(
                    outer_path.as_ptr(),
                    outer_path.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                )
            },
            0
        );
        // Install test-only proc/dev mounts before switching root, while mount is available.
        std::fs::create_dir(outer_root.join("proc"))?;
        std::fs::create_dir(outer_root.join("dev"))?;
        File::create(outer_root.join("dev/null"))?;
        for (source, target) in [("/proc", "proc"), ("/dev/null", "dev/null")] {
            assert!(
                Command::new("mount")
                    .args(["--bind", source])
                    .arg(outer_root.join(target))
                    .status()?
                    .success()
            );
        }
        assert_eq!(unsafe { libc::chdir(outer_path.as_ptr()) }, 0);
        assert_eq!(
            unsafe {
                libc::mount(
                    c".".as_ptr(),
                    c"/".as_ptr(),
                    std::ptr::null(),
                    libc::MS_MOVE,
                    std::ptr::null(),
                )
            },
            0
        );
        assert_eq!(unsafe { libc::chroot(c".".as_ptr()) }, 0);
        assert_eq!(unsafe { libc::chdir(c"/".as_ptr()) }, 0);
        // Fail at the mount operation itself, before worker stderr is redirected.
        assert_eq!(
            unsafe {
                libc::mount(
                    std::ptr::null(),
                    c"/".as_ptr(),
                    std::ptr::null(),
                    libc::MS_REC | libc::MS_PRIVATE,
                    std::ptr::null(),
                )
            },
            0,
            "Nitro root must support private mounts: {}",
            std::io::Error::last_os_error()
        );
        assert_eq!(std::env::current_dir()?, Path::new("/"));
        root = Path::new("/root");
    }

    let runtime = runtime();
    if case == "recoverable" {
        assert!(
            spawn(
                &runtime,
                &binary,
                sandbox(Path::new("/missing-worker-root")),
                config()
            )
            .is_err()
        );
        assert!(spawn(&runtime, &binary, sandbox(Path::new("/")), config()).is_err());
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o777))?;
        assert!(spawn(&runtime, &binary, sandbox(root), config()).is_err());
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755))?;
        for (address_space_bytes, max_threads) in
            [(0, 8), (u64::MAX, 8), (1 << 30, 0), (1 << 30, 257)]
        {
            assert!(
                spawn(
                    &runtime,
                    &binary,
                    SandboxConfig {
                        root,
                        limits: Limits {
                            address_space_bytes,
                            max_threads
                        },
                        policy: &POLICY,
                        output: WorkerOutput::Discard,
                    },
                    config()
                )
                .is_err()
            );
        }
        let mut invalid_config = config();
        invalid_config.request_timeout = Duration::ZERO;
        assert!(spawn(&runtime, &binary, sandbox(root), invalid_config).is_err());

        // This broker already has a private mount namespace. A host submount under
        // the runtime tree must not be carried into the worker by the root bind.
        assert!(
            Command::new("mount")
                .args(["--bind", "/proc"])
                .arg(root.join("proc"))
                .status()?
                .success()
        );
    }
    let verified_runtime = if case == "provisioned-runtime" {
        use sha2::{Digest, Sha384};
        use tabernaculum::bundle::{Manifest, WORKER_PATH};

        let bytes = std::fs::read(root.join(WORKER_PATH))?;
        let manifest = serde_json::to_vec(&Manifest {
            manifest_version: 4,
            sha384: hex::encode(Sha384::digest(&bytes)),
            size: bytes.len() as u64,
            application_config: None,
        })?;
        let mut bundle = Vec::new();
        tabernaculum::bundle::package(&mut bundle, &manifest, &root.join(WORKER_PATH))?;
        Some(tabernaculum::bundle::receive(
            &mut std::io::Cursor::new(bundle),
            1 << 30,
            root.parent().unwrap(),
        )?)
    } else {
        None
    };
    let executable = verified_runtime
        .as_ref()
        .map_or(&binary, |runtime| &runtime.binary);
    let runtime_root = verified_runtime
        .as_ref()
        .map_or(root, |runtime| runtime.root.path());
    let mut limits = config();
    if matches!(
        case,
        "timeout"
            | "first-request-timeout"
            | "kill-failure"
            | "hung-leftover-idle"
            | "hung-leftover-check"
    ) {
        limits.request_timeout = Duration::from_millis(300);
    }
    if case == "startup-timeout" {
        limits.startup_timeout = Duration::from_millis(50);
    }
    let worker = match spawn(
        &runtime,
        executable,
        sandbox_for(case, runtime_root),
        limits,
    ) {
        Ok((worker, ready)) => {
            assert_eq!(ready, b"ready");
            worker
        }
        Err(DirectWorkerError::Connection(error)) => fatal(error),
        Err(error) => return Err(error.into()),
    };

    runtime.block_on(serve(case, worker))
}

#[cfg(target_os = "linux")]
/// Runs the case's requests against a ready worker inside the broker runtime.
async fn serve(case: &str, mut worker: DirectWorker) -> Result<(), Box<dyn std::error::Error>> {
    if case == "provisioned-runtime" {
        worker.check_alive();
        assert_eq!(worker.exchange(request(1)).await?, request(1));
        assert_eq!(worker.exchange(request(2)).await?, request(2));
        worker.exchange(request(253)).await?;
        panic!("provisioned worker crash must terminate the broker");
    }

    if case == "inherit-output" {
        assert_eq!(worker.exchange(request(230)).await?, request(230));
        return Ok(());
    }

    if case == "moved-owner" {
        worker.check_alive();
        // `tokio::spawn` requires `Send`, so this proves the worker can move between tasks.
        tokio::spawn(async move {
            assert_eq!(worker.exchange(request(1)).await.unwrap(), request(1));
            worker.check_alive();
            assert_eq!(worker.exchange(request(2)).await.unwrap(), request(2));
        })
        .await
        .expect("worker ownership transfer failed");
        return Ok(());
    }

    if case == "cancelled-exchange" {
        let cancelled =
            tokio::time::timeout(Duration::from_millis(50), worker.exchange(request(237))).await;
        assert!(cancelled.is_err(), "request 237 must outlast the caller");
        // The stale response to 237 is discarded, and the worker serves the next request.
        assert_eq!(worker.exchange(request(1)).await?, request(1));
        worker.check_alive();
        return Ok(());
    }

    if matches!(case, "hung-leftover-idle" | "hung-leftover-check") {
        let pid = worker_pid();
        let cancelled =
            tokio::time::timeout(Duration::from_millis(50), worker.exchange(request(252))).await;
        assert!(cancelled.is_err());
        if case == "hung-leftover-idle" {
            worker.idle().await;
            panic!("idle returned for a hung leftover exchange");
        }
        // The worker hangs without exiting, so only the leftover's timeout can reveal it.
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!exited(pid), "the hung worker must still be running");
        worker.check_alive();
        panic!("check_alive missed a failed leftover exchange");
    }

    if case == "protocol-reject" {
        assert_eq!(worker.exchange(request(250)).await?, b"reject");
        worker.fail();
    }

    if matches!(case, "recoverable" | "nitro-root") {
        assert!(matches!(
            worker.exchange(Vec::new()).await,
            Err(ConnectionError::InvalidRequest)
        ));
        assert!(matches!(
            worker.exchange(vec![1; 1025]).await,
            Err(ConnectionError::InvalidRequest)
        ));
        for id in 1..=3 {
            assert_eq!(worker.exchange(request(id)).await?, request(id));
        }
        assert_eq!(
            worker.exchange(request(201)).await?,
            request(201),
            "worker threads must work"
        );
        for id in 220..=222 {
            assert_eq!(
                worker.exchange(request(id)).await?,
                request(id),
                "resource limit check {id}"
            );
        }
        assert_eq!(worker.exchange(request(200)).await?, request(200));
        let [pid] = children(unsafe { libc::getpid() })[..] else {
            panic!("expected exactly one worker child");
        };
        let status = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
        for name in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
            assert!(
                status
                    .lines()
                    .any(|line| line == format!("{name}:\t0000000000000000")),
                "{name} not cleared"
            );
        }
        assert!(status.contains(&format!(
            "Uid:\t{DIRECT_WORKER_UID}\t{DIRECT_WORKER_UID}\t{DIRECT_WORKER_UID}\t{DIRECT_WORKER_UID}"
        )));
        drop(worker);

        // Test-only reaping proves Drop requests SIGKILL without relying on guest teardown.
        // The outer timeout bounds this wait if the worker or its descendants survive.
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFSIGNALED(status));
        assert_eq!(libc::WTERMSIG(status), libc::SIGKILL);
        return Ok(());
    }

    // A worker thread remains alive during the warm timeout case.
    if !matches!(
        case,
        "first-request-timeout" | "model-error" | "bad-executable"
    ) {
        let id = if case == "timeout" { 200 } else { 1 };
        assert_eq!(worker.exchange(request(id)).await?, request(id));
    }
    if case == "shared-idle-exit" {
        let worker = tokio::sync::Mutex::new(worker);
        let [pid] = children(unsafe { libc::getpid() })[..] else {
            panic!("expected exactly one worker child");
        };
        assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);

        // A held lock means a request is in flight; the check must neither block nor exit.
        let busy = worker.try_lock().unwrap();
        tabernaculum::check_alive_if_idle(&worker);
        drop(busy);

        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        while std::time::Instant::now() < deadline {
            tabernaculum::check_alive_if_idle(&worker);
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("shared idle worker exit was not terminal");
    }
    if case == "idle-exit" {
        worker.check_alive();
        let [pid] = children(unsafe { libc::getpid() })[..] else {
            panic!("expected exactly one worker child");
        };
        assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);

        // No request, handshake or reaper is needed to detect the idle worker's exit.
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        while std::time::Instant::now() < deadline {
            worker.check_alive();
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("idle worker exit was not terminal");
    }
    if case == "kill-failure" {
        // A different unprivileged UID cannot kill the worker; SIGKILL fails with EPERM.
        // The fatal handler must still exit with the original timeout, not a cleanup error.
        assert_eq!(unsafe { libc::setuid(65534) }, 0);
    }
    let mode = match case {
        "seccomp" => 202,
        "vsock" => 205,
        "fork" => 206,
        "thread-seccomp" => 207,
        "ptrace" => 208,
        "process-memory" => 209,
        "setuid" => 210,
        "namespace" => 211,
        "filesystem-write" => 212,
        "raise-limit" => 213,
        "device-ioctl" => 214,
        "terminal-query-rpc" => 223,
        "terminal-query2-rpc" => 224,
        "terminal-write-stdio" => 225,
        "path-exec" => 215,
        "rwx-memory" => 216,
        "chroot-escape" => 217,
        "set-hostname" => 218,
        "read-hostname" => 219,
        "timeout" | "first-request-timeout" | "kill-failure" => 252,
        "model-error" => 254,
        "bad-executable" => 1,
        _ => panic!("unknown broker case: {case}"),
    };
    let result = worker.exchange(request(mode)).await;
    panic!("fatal request returned to the broker: {result:?}");
}

#[cfg(target_os = "linux")]
/// Supervises isolated broker processes under individual deadlines; requires root and util-linux.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "run this test executable as root"
    );
    if let Some(case) = std::env::args().nth(1) {
        let root = std::env::args_os().nth(2).expect("runtime root argument");
        return broker(&case, Path::new(&root));
    }

    // The provisioned-runtime test uses exactly one static executable, as production does.
    let headers = Command::new("readelf").args(["-lW", &peer()]).output()?;
    let dynamic = Command::new("readelf").args(["-dW", &peer()]).output()?;
    assert!(headers.status.success() && dynamic.status.success());
    assert!(
        !String::from_utf8_lossy(&headers.stdout).contains("INTERP"),
        "build the fixture with -C target-feature=+crt-static"
    );
    assert!(!String::from_utf8_lossy(&dynamic.stdout).contains("(NEEDED)"));
    let temp = Command::new("mktemp")
        .args(["-d", "/tmp/sandbox-test.XXXXXXXX"])
        .output()?;
    assert!(temp.status.success());
    let temp = std::path::PathBuf::from(String::from_utf8(temp.stdout)?.trim());
    let root = temp.join("root");
    std::fs::create_dir(&root)?;
    std::fs::create_dir(root.join("bin"))?;
    std::fs::create_dir(root.join("proc"))?;
    std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o755))?;
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755))?;
    std::fs::copy(peer(), root.join(tabernaculum::bundle::WORKER_PATH))?;
    std::fs::write(temp.join("broker-secret"), b"must not be visible")?;

    for (case, expected_error) in [
        ("recoverable", None),
        ("startup-timeout", Some("worker startup timed out")),
        ("nitro-root", None),
        ("provisioned-runtime", Some("worker socket I/O failed")),
        ("moved-owner", None),
        (
            "protocol-reject",
            Some("worker response violates the protocol"),
        ),
        ("idle-exit", Some("worker socket I/O failed")),
        ("shared-idle-exit", Some("worker socket I/O failed")),
        ("seccomp", Some("worker socket I/O failed")),
        ("vsock", Some("worker socket I/O failed")),
        ("fork", Some("worker socket I/O failed")),
        ("thread-seccomp", Some("worker socket I/O failed")),
        ("ptrace", Some("worker socket I/O failed")),
        ("process-memory", Some("worker socket I/O failed")),
        ("setuid", Some("worker socket I/O failed")),
        ("namespace", Some("worker socket I/O failed")),
        ("filesystem-write", Some("worker socket I/O failed")),
        ("raise-limit", Some("worker socket I/O failed")),
        ("device-ioctl", Some("worker socket I/O failed")),
        ("terminal-query-rpc", Some("worker socket I/O failed")),
        ("terminal-query2-rpc", Some("worker socket I/O failed")),
        ("terminal-write-stdio", Some("worker socket I/O failed")),
        ("path-exec", Some("worker socket I/O failed")),
        ("rwx-memory", Some("worker socket I/O failed")),
        ("chroot-escape", Some("worker socket I/O failed")),
        ("set-hostname", Some("worker socket I/O failed")),
        ("read-hostname", Some("worker socket I/O failed")),
        ("timeout", Some("worker request timed out")),
        ("first-request-timeout", Some("worker request timed out")),
        ("kill-failure", Some("worker request timed out")),
        ("cancelled-exchange", None),
        ("hung-leftover-idle", Some("worker request timed out")),
        ("hung-leftover-check", Some("worker request timed out")),
        ("pool-threaded", None),
        ("pool-supervised", None),
        ("pool-invalid-sandbox", None),
        ("pool-capture", None),
        ("pool-one-shot", None),
        ("pool-capture-overflow", None),
        ("pool-cancelled-exchange", None),
        ("pool-shutdown", None),
        ("pool-launcher-death", Some("worker launcher failed: ")),
        (
            "pool-crash-loop",
            Some("3 pooled worker failures within the restart window"),
        ),
        ("model-error", Some("worker socket I/O failed")),
        ("bad-executable", Some("worker socket I/O failed")),
    ] {
        let output = run_broker(case, &root)?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(expected_error.map_or(0, |_| FATAL_EXIT)),
            "{case}: {stderr}"
        );
        if let Some(error) = expected_error {
            assert!(
                stderr.contains(&format!("fatal_worker:{error}")),
                "{case}: {stderr}"
            );
        }
    }

    // Inherited stdio is the broker's own, so the supervisor receives the exact bytes.
    let (stdout, stderr) = expected_output();
    for case in ["inherit-output", "capture-output", "capture-abandoned"] {
        let output = run_broker(case, &root)?;
        let log = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "{case}: {log}");
        if case == "inherit-output" {
            assert_eq!(output.stdout, stdout, "{case}");
            assert_eq!(output.stderr, stderr, "{case}");
        }
    }

    std::fs::remove_dir_all(&temp)?;
    println!("Production Minijail confinement, resource limits and broker lifecycle tests passed");
    Ok(())
}

#[cfg(target_os = "linux")]
/// Runs one broker as PID 1 of its own namespace under a deadline.
fn run_broker(case: &str, root: &Path) -> std::io::Result<std::process::Output> {
    Command::new("timeout")
        .args([
            "--kill-after=1s",
            "10s",
            "unshare",
            "--fork",
            "--pid",
            "--mount-proc",
            "--kill-child",
            "--",
        ])
        .arg(std::env::current_exe()?)
        .arg(case)
        .arg(root)
        .output()
}

#[cfg(not(target_os = "linux"))]
/// The broker RPC tests remain portable; Minijail execution requires Linux.
fn main() {
    eprintln!("sandbox integration tests require Linux");
}
