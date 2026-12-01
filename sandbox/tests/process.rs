//! Each broker (the enclave stand-in) runs as namespace init so its exit also removes every
//! worker descendant. Requires root: run the built test executable under sudo.

#[cfg(target_os = "linux")]
use std::{fs::File, os::unix::fs::PermissionsExt, path::Path, process::Command, time::Duration};

#[cfg(target_os = "linux")]
use tabernaculum::{
    ConnectionConfig, ConnectionError, Limits, SandboxConfig, SeccompPolicy, WORKER_UID, Worker,
    WorkerError, WorkerOutput,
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

#[cfg(target_os = "linux")]
fn children() -> Vec<i32> {
    let pid = unsafe { libc::getpid() };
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
    match case {
        "capture-output" => {
            let mut starting = Worker::start(binary, capture(), config(), fatal)?;
            let readers = [starting.take_stdout(), starting.take_stderr()].map(|pipe| {
                let mut pipe = pipe.expect("captured stream");
                std::thread::spawn(move || {
                    let mut bytes = Vec::new();
                    std::io::Read::read_to_end(&mut pipe, &mut bytes).map(|_| bytes)
                })
            });
            assert!(starting.take_stdout().is_none() && starting.take_stderr().is_none());
            // The worker writes 2 MiB before readiness; this only returns because it was drained.
            let (mut worker, ready) = starting.ready()?;
            assert_eq!(ready, b"ready");
            assert!(worker.take_stdout().is_none() && worker.take_stderr().is_none());
            assert_eq!(worker.exchange(&request(230))?, request(230));
            // Killing the worker closes its write ends, so both readers reach EOF.
            drop(worker);
            let [stdout, stderr] = readers.map(|reader| reader.join().unwrap().unwrap());
            assert_eq!(
                (stdout, stderr),
                expected_output(),
                "captured bytes must be unchanged"
            );
        }
        "capture-requires-start" => {
            assert!(matches!(
                Worker::spawn(binary, capture(), config(), fatal),
                Err(WorkerError::InvalidSandbox(_))
            ));
            assert!(
                children().is_empty(),
                "spawn must reject capture before forking"
            );
        }
        "capture-abandoned" => {
            let starting = Worker::start(binary, capture(), config(), fatal)?;
            let [pid] = children()[..] else {
                panic!("start must fork exactly one worker");
            };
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

    if case == "recoverable" {
        assert!(
            Worker::spawn(
                &binary,
                sandbox(Path::new("/missing-worker-root")),
                config(),
                fatal
            )
            .is_err()
        );
        assert!(Worker::spawn(&binary, sandbox(Path::new("/")), config(), fatal).is_err());
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o777))?;
        assert!(Worker::spawn(&binary, sandbox(root), config(), fatal).is_err());
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755))?;
        for (address_space_bytes, max_threads) in
            [(0, 8), (u64::MAX, 8), (1 << 30, 0), (1 << 30, 257)]
        {
            assert!(
                Worker::spawn(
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
                    config(),
                    fatal
                )
                .is_err()
            );
        }
        let mut invalid_config = config();
        invalid_config.request_timeout = Duration::ZERO;
        assert!(Worker::spawn(&binary, sandbox(root), invalid_config, fatal).is_err());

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
    if matches!(case, "timeout" | "first-request-timeout" | "kill-failure") {
        limits.request_timeout = Duration::from_millis(300);
    }
    if case == "startup-timeout" {
        limits.startup_timeout = Duration::from_millis(50);
    }
    let mut worker = match Worker::spawn(executable, sandbox_for(case, runtime_root), limits, fatal)
    {
        Ok((worker, ready)) => {
            assert_eq!(ready, b"ready");
            worker
        }
        Err(WorkerError::Connection(error)) => fatal(error),
        Err(error) => return Err(error.into()),
    };

    if case == "provisioned-runtime" {
        worker.check_alive();
        assert_eq!(worker.exchange(&request(1))?, request(1));
        assert_eq!(worker.exchange(&request(2))?, request(2));
        worker.exchange(&request(253))?;
        panic!("provisioned worker crash must terminate the broker");
    }

    if case == "inherit-output" {
        assert_eq!(worker.exchange(&request(230))?, request(230));
        return Ok(());
    }

    if case == "moved-owner" {
        worker.check_alive();
        std::thread::spawn(move || {
            assert_eq!(worker.exchange(&request(1)).unwrap(), request(1));
            worker.check_alive();
            assert_eq!(worker.exchange(&request(2)).unwrap(), request(2));
        })
        .join()
        .expect("worker ownership transfer failed");
        return Ok(());
    }

    if case == "protocol-reject" {
        assert_eq!(worker.exchange(&request(250))?, b"reject");
        worker.fail();
    }

    if matches!(case, "recoverable" | "nitro-root") {
        assert!(matches!(
            worker.exchange(&[]),
            Err(ConnectionError::InvalidRequest)
        ));
        assert!(matches!(
            worker.exchange(&[1; 1025]),
            Err(ConnectionError::InvalidRequest)
        ));
        for id in 1..=3 {
            assert_eq!(worker.exchange(&request(id))?, request(id));
        }
        assert_eq!(
            worker.exchange(&request(201))?,
            request(201),
            "worker threads must work"
        );
        for id in 220..=222 {
            assert_eq!(
                worker.exchange(&request(id))?,
                request(id),
                "resource limit check {id}"
            );
        }
        assert_eq!(worker.exchange(&request(200))?, request(200));
        let children_path = format!("/proc/self/task/{}/children", unsafe { libc::getpid() });
        let pid = std::fs::read_to_string(children_path)?
            .trim()
            .parse::<i32>()?;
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
            "Uid:\t{WORKER_UID}\t{WORKER_UID}\t{WORKER_UID}\t{WORKER_UID}"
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
        assert_eq!(worker.exchange(&request(id))?, request(id));
    }
    if case == "shared-idle-exit" {
        let worker = std::sync::Mutex::new(worker);
        let children_path = format!("/proc/self/task/{}/children", unsafe { libc::getpid() });
        let pid = std::fs::read_to_string(children_path)?
            .trim()
            .parse::<i32>()?;
        assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);

        // A held lock means a request is in flight; the check must neither block nor exit.
        let busy = worker.lock().unwrap();
        tabernaculum::check_alive_if_idle(&worker);
        drop(busy);

        // A panicked request poisons the lock; liveness must still be checked.
        let _ = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let _request = worker.lock().unwrap();
                    panic!("request panicked");
                })
                .join()
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        while std::time::Instant::now() < deadline {
            tabernaculum::check_alive_if_idle(&worker);
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("shared idle worker exit was not terminal");
    }
    if case == "idle-exit" {
        worker.check_alive();
        let children_path = format!("/proc/self/task/{}/children", unsafe { libc::getpid() });
        let pid = std::fs::read_to_string(children_path)?
            .trim()
            .parse::<i32>()?;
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
    let result = worker.exchange(&request(mode));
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
    for case in [
        "inherit-output",
        "capture-output",
        "capture-requires-start",
        "capture-abandoned",
    ] {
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
    eprintln!("sandbox process tests require Linux");
}
