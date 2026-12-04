//! Fail-closed Minijail setup and worker launch.

#[cfg(not(target_arch = "x86_64"))]
compile_error!("the worker seccomp policy is reviewed for x86_64 Linux only");

use std::{
    fs::File,
    io::{self, PipeReader, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{fs::MetadataExt, net::UnixStream},
    },
    path::{Path, PathBuf},
};

use minijail::Minijail;

use crate::{Limits, SeccompPolicy};

// Upstream's Cargo fallback builds static Minijail but does not declare its libcap dependency.
#[link(name = "cap")]
unsafe extern "C" {}

/// File descriptor carrying framed worker IPC inside the jailed child.
const IPC_FD: i32 = 3;
/// Temporary descriptor holding the verified executable until `execveat`.
const BINARY_FD: i32 = 4;

/// Sandbox validation and launch errors.
#[derive(Debug, thiserror::Error)]
pub(crate) enum JailError {
    /// Invalid trusted root or resource configuration, rejected before forking.
    #[error("invalid worker sandbox: {0}")]
    InvalidSandbox(&'static str),
    /// Required whole-process seccomp termination is unavailable or blocked.
    #[error("worker requires kernel support for seccomp KILL_PROCESS: {0}")]
    UnsupportedKernel(#[source] io::Error),
    /// Socket, runtime root or policy storage failed.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// Minijail could not launch or configure the worker.
    #[error(transparent)]
    Jail(#[from] minijail::Error),
}

/// Trusted boot configuration, not values supplied by the private worker manifest.
pub struct SandboxConfig<'a> {
    /// Minimal, root-owned runtime tree containing the verified executable.
    /// Provisioning must keep the entire tree and its ancestors immutable during launch.
    pub root: &'a Path,
    /// Worker resource limits.
    pub limits: Limits,
    /// Seccomp policy, usually [`SeccompPolicy::default_worker`] or built with
    /// [`crate::SeccompPolicyBuilder`].
    pub policy: &'a SeccompPolicy,
    /// Worker stdout/stderr. Its bytes may contain biometric diagnostics: anything other than
    /// [`WorkerOutput::Discard`] belongs only in builds whose output never reaches production logs.
    pub output: WorkerOutput,
}

/// Where the worker's stdout and stderr go, like [`std::process::Stdio`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WorkerOutput {
    /// `/dev/null`.
    #[default]
    Discard,
    /// The enclave's own stdout and stderr; worker bytes reach them unchanged.
    Inherit,
    /// Captures stdout and stderr. For [`crate::DirectWorker`], these are async pipes read
    /// through [`crate::StartingDirectWorker::take_stdout`] and
    /// [`crate::StartingDirectWorker::take_stderr`], and an undrained pipe blocks the worker once
    /// full. For [`crate::Pool`] and [`crate::OneShotPool`], the pool drains them into a bounded
    /// channel read through [`crate::Pool::take_output`], dropping lines instead of blocking.
    Capture,
}

impl SandboxConfig<'_> {
    /// Builds the same fail-closed sandbox for production and adversarial fixtures.
    pub(crate) fn create_jail(&self, uid: u32) -> Result<Minijail, JailError> {
        self.validate_limits()?;
        let root = self.validate_root()?;
        require_seccomp_kill_process()?;

        let mut jail = Minijail::new()?;
        jail.no_new_privs();
        jail.reset_signal_mask();
        jail.namespace_pids();
        // The worker is PID 1, not a Minijail supervisor. Do not mount /proc.
        jail.run_as_init();
        jail.namespace_net();
        jail.namespace_ipc();
        jail.namespace_cgroups();
        jail.set_remount_mode(libc::MS_PRIVATE);
        // Init establishes the broker's mount root before launch. Minijail resets cwd;
        // closed FDs, zero capabilities and seccomp confine the worker to its own root.
        jail.enter_chroot(&root)?;
        // Non-recursive bind excludes any host submounts (notably proc/dev/sys).
        jail.mount(&root, "/", "", libc::MS_BIND as usize)?;
        jail.mount(
            "none",
            "/",
            "",
            (libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV)
                as usize,
        )?;
        jail.change_uid(uid);
        jail.change_gid(uid);
        jail.set_supplementary_gids(&[]);
        jail.use_caps(0);
        for (resource, limit) in [
            (libc::RLIMIT_AS, self.limits.address_space_bytes),
            (libc::RLIMIT_NPROC, u64::from(self.limits.max_threads)),
            (libc::RLIMIT_NOFILE, 64),
            (libc::RLIMIT_CORE, 0),
            (libc::RLIMIT_FSIZE, 0),
            (libc::RLIMIT_MEMLOCK, 0),
        ] {
            jail.set_rlimit(resource as i32, limit, limit)?;
        }

        self.install_seccomp_policy(&mut jail)?;
        Ok(jail)
    }

    fn validate_limits(&self) -> Result<(), JailError> {
        if self.limits.address_space_bytes == 0
            || self.limits.address_space_bytes > isize::MAX as u64
            || !(1..=256).contains(&self.limits.max_threads)
        {
            return Err(JailError::InvalidSandbox("invalid resource limits"));
        }
        Ok(())
    }

    fn validate_root(&self) -> Result<PathBuf, JailError> {
        let root = self.root.canonicalize()?;
        let metadata = root.metadata()?;
        if root == Path::new("/")
            || !metadata.is_dir()
            || metadata.uid() != 0
            || metadata.mode() & 0o022 != 0
        {
            return Err(JailError::InvalidSandbox(
                "runtime root must be a dedicated root-owned directory, not group/world writable",
            ));
        }
        Ok(root)
    }

    fn install_seccomp_policy(&self, jail: &mut Minijail) -> Result<(), JailError> {
        // The policy is built in the measured binary; never accept a worker policy path.
        // Minijail's Rust parser takes a path, so expose these bytes through a private memfd.
        // SAFETY: The name is NUL-terminated; the returned FD is checked and owned below.
        let fd = unsafe { libc::memfd_create(c"worker-seccomp".as_ptr(), libc::MFD_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: memfd_create returned a newly owned descriptor.
        let mut policy = unsafe { File::from_raw_fd(fd) };
        policy.write_all(self.policy.as_str().as_bytes())?;
        jail.set_seccomp_filter_tsync();
        jail.parse_seccomp_filters(format!("/proc/self/fd/{}", policy.as_raw_fd()))?;
        jail.use_seccomp_filter();
        Ok(())
    }
}

/// A freshly forked worker: its PID, the broker's IPC end, and captured output read ends.
pub(crate) struct Launched {
    pub(crate) pid: libc::pid_t,
    pub(crate) rpc: UnixStream,
    pub(crate) stdout: Option<PipeReader>,
    pub(crate) stderr: Option<PipeReader>,
}

/// Forks one jailed worker running as `uid`.
/// The caller must be single-threaded; Minijail refuses to fork otherwise.
pub(crate) fn launch(
    binary: &File,
    sandbox: &SandboxConfig<'_>,
    uid: u32,
) -> Result<Launched, JailError> {
    let (rpc, child) = UnixStream::pair()?;
    let jail = sandbox.create_jail(uid)?;
    // Minijail points stdio missing from this list at /dev/null.
    let mut fds = vec![(child.as_raw_fd(), IPC_FD), (binary.as_raw_fd(), BINARY_FD)];
    let pipes = match sandbox.output {
        WorkerOutput::Discard => None,
        WorkerOutput::Inherit => {
            fds.extend([(1, 1), (2, 2)]);
            None
        }
        WorkerOutput::Capture => {
            let ((stdout_r, stdout_w), (stderr_r, stderr_w)) = (io::pipe()?, io::pipe()?);
            fds.extend([(stdout_w.as_raw_fd(), 1), (stderr_w.as_raw_fd(), 2)]);
            Some(((stdout_r, stdout_w), (stderr_r, stderr_w)))
        }
    };

    let argv = [c"worker".as_ptr(), c"--bundled".as_ptr(), std::ptr::null()];
    let envp = [std::ptr::null::<libc::c_char>()];
    // SAFETY: Minijail checks that the caller is single-threaded and remaps/closes FDs.
    // In the child, only libc calls run; failed exec exits without dropping Rust owners.
    // run_fd_remap uses LD_PRELOAD, which would let a supplied loader run before seccomp.
    let pid = unsafe { jail.fork_remap(&fds)? };
    if pid == 0 {
        // SAFETY: BINARY_FD is the executable. Close it on exec; only IPC and stdio survive.
        unsafe {
            if libc::fcntl(BINARY_FD, libc::F_SETFD, libc::FD_CLOEXEC) == 0 {
                libc::syscall(
                    libc::SYS_execveat,
                    BINARY_FD,
                    c"".as_ptr(),
                    argv.as_ptr(),
                    envp.as_ptr(),
                    libc::AT_EMPTY_PATH,
                );
            }
            libc::_exit(127);
        }
    }

    // Minijail::drop only frees the parent's configuration; it neither signals nor waits
    // for the child, so this owner can move between tasks.
    drop(jail);
    // Close the parent's duplicate so an initialization failure is observed as EOF.
    drop(child);
    let (stdout, stderr) = match pipes {
        None => (None, None),
        Some(((stdout, stdout_writer), (stderr, stderr_writer))) => {
            // Readers reach EOF at worker exit only once the parent holds no write end.
            drop((stdout_writer, stderr_writer));
            (Some(stdout), Some(stderr))
        }
    };
    Ok(Launched {
        pid,
        rpc,
        stdout,
        stderr,
    })
}

/// Ensures the kernel supports `SECCOMP_RET_KILL_PROCESS` so TSYNC does not fall back to SIGSYS.
fn require_seccomp_kill_process() -> Result<(), JailError> {
    // TSYNC makes Minijail select KILL_PROCESS. Refuse its catchable SIGSYS fallback
    // on old kernels: a forbidden syscall in an inference thread must kill all threads.
    let mut action = libc::SECCOMP_RET_KILL_PROCESS;
    // SAFETY: The kernel reads one initialized u32 and retains no pointer.
    if unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_GET_ACTION_AVAIL,
            0,
            &mut action,
        )
    } != 0
    {
        return Err(JailError::UnsupportedKernel(io::Error::last_os_error()));
    }
    Ok(())
}
