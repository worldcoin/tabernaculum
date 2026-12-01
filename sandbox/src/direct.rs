//! Direct, fail-stop worker ownership through Minijail; launch before threads or keys exist.
//!
//! A [`DirectWorker`] is forked directly by the enclave, without a launcher child process or
//! supervisor thread. Any fatal worker error ends the enclave through `on_fatal`.

use std::{
    fs::File,
    io::{self, PipeReader},
    os::unix::net::UnixStream,
    sync::{Arc, Mutex, TryLockError},
};

use crate::{
    ConnectionConfig, ConnectionError,
    connection::Connection,
    jail::{JailError, Launched, SandboxConfig, WorkerOutput, launch},
};

/// Reserved exclusively for a direct worker inside the enclave, never the broker.
pub const DIRECT_WORKER_UID: u32 = 65532;

/// Launch failures; failures after launch go through the enclave's exit handler.
#[derive(Debug, thiserror::Error)]
pub enum DirectWorkerError {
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
    /// Invalid limits, or the worker failed before its readiness frame.
    #[error(transparent)]
    Connection(#[from] ConnectionError),
}

impl From<JailError> for DirectWorkerError {
    fn from(error: JailError) -> Self {
        match error {
            JailError::InvalidSandbox(reason) => Self::InvalidSandbox(reason),
            JailError::UnsupportedKernel(error) => Self::UnsupportedKernel(error),
            JailError::Io(error) => Self::Io(error),
            JailError::Jail(error) => Self::Jail(error),
        }
    }
}

/// Owns one directly forked worker for the enclave's lifetime. Fatal failures terminate the
/// enclave.
pub struct DirectWorker {
    /// Closes permanently after the first fatal failure.
    connection: Connection,
    /// Never reaped here, so it cannot be reused before the enclave exits.
    pid: libc::pid_t,
    /// Enclave-owned exit policy; must not unwind or wait for worker cleanup.
    on_fatal: fn(ConnectionError) -> !,
    /// Read ends in [`WorkerOutput::Capture`] mode, until taken.
    stdout: Option<PipeReader>,
    stderr: Option<PipeReader>,
}

impl DirectWorker {
    /// Launches an open executable with FD 3 inside the embedded sandbox and returns it with
    /// its undecoded readiness frame. Call from a single-threaded bootstrap before generating
    /// keys. `on_fatal` must exit the enclave process immediately, not panic or stop a task.
    ///
    /// # Errors
    /// Returns an error if the sandbox, configuration or launch is invalid, or the worker
    /// never becomes ready. [`WorkerOutput::Capture`] requires [`DirectWorker::start`], so
    /// captured output can be drained while the worker initializes.
    pub fn spawn(
        binary: &File,
        sandbox: SandboxConfig<'_>,
        config: ConnectionConfig,
        on_fatal: fn(ConnectionError) -> !,
    ) -> Result<(Self, Vec<u8>), DirectWorkerError> {
        if sandbox.output == WorkerOutput::Capture {
            return Err(DirectWorkerError::InvalidSandbox(
                "captured output requires DirectWorker::start",
            ));
        }
        Self::start(binary, sandbox, config, on_fatal)?.ready()
    }

    /// Launches like [`DirectWorker::spawn`] but returns before the readiness wait. The caller
    /// may start threads now, for example to drain captured output, then call
    /// [`StartingDirectWorker::ready`]. Call from a single-threaded bootstrap before generating
    /// keys.
    ///
    /// # Errors
    /// Returns an error if the sandbox, configuration or launch is invalid.
    pub fn start(
        binary: &File,
        sandbox: SandboxConfig<'_>,
        config: ConnectionConfig,
        on_fatal: fn(ConnectionError) -> !,
    ) -> Result<StartingDirectWorker, DirectWorkerError> {
        config.validate()?;
        let Launched {
            pid,
            rpc,
            stdout,
            stderr,
        } = launch(binary, &sandbox, DIRECT_WORKER_UID)?;

        Ok(StartingDirectWorker {
            worker: KillOnDrop(pid),
            rpc,
            config,
            on_fatal,
            stdout,
            stderr,
        })
    }

    /// Sends one request and returns the response undecoded. Returns only recoverable errors;
    /// a fatal failure kills the worker and exits through `on_fatal`.
    ///
    /// # Errors
    /// Returns [`ConnectionError::InvalidRequest`] for an empty or oversized request.
    #[tracing::instrument(skip_all, fields(dependency = "worker", pid = self.pid))]
    pub fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, ConnectionError> {
        self.check_alive();
        match self.connection.exchange(request) {
            Ok(response) => Ok(response),
            Err(error) => {
                if let Some(fatal) = self.connection.failure().cloned() {
                    tracing::error!(dependency = "worker", pid = self.pid, error = %fatal, "worker exchange failed");
                    kill(self.pid);
                    (self.on_fatal)(fatal);
                }
                Err(error)
            }
        }
    }

    /// Ends the worker after the caller rejects one of its responses.
    pub fn fail(&mut self) -> ! {
        tracing::error!(
            dependency = "worker",
            pid = self.pid,
            "worker response rejected"
        );
        self.connection.close(ConnectionError::Protocol);
        kill(self.pid);
        (self.on_fatal)(ConnectionError::Protocol)
    }

    /// The worker's stdout in [`WorkerOutput::Capture`] mode, if not taken before readiness.
    pub fn take_stdout(&mut self) -> Option<PipeReader> {
        self.stdout.take()
    }

    /// The worker's stderr in [`WorkerOutput::Capture`] mode, if not taken before readiness.
    pub fn take_stderr(&mut self) -> Option<PipeReader> {
        self.stderr.take()
    }

    /// Detects idle exits without reaping, signalling a healthy worker, or sending IPC.
    pub fn check_alive(&self) {
        // SAFETY: Zero initializes siginfo_t, and waitid writes only this owned buffer.
        // WNOWAIT preserves the child PID so Drop can never signal a reused process ID.
        let mut status: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                self.pid as libc::id_t,
                &mut status,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        let error = if result != 0 {
            Some(io::Error::last_os_error())
        } else if unsafe { status.si_pid() } != 0 {
            Some(io::Error::new(io::ErrorKind::BrokenPipe, "worker exited"))
        } else {
            None
        };

        if let Some(error) = error {
            tracing::error!(dependency = "worker", pid = self.pid, %error, "worker liveness check failed");
            kill(self.pid);
            (self.on_fatal)(ConnectionError::Transport(Arc::new(error)));
        }
    }
}

impl Drop for DirectWorker {
    /// Requests termination on normal shutdown or unwinding, without reaping.
    fn drop(&mut self) {
        kill(self.pid);
    }
}

/// A forked direct worker that has not sent its readiness frame. Dropping it kills the worker.
pub struct StartingDirectWorker {
    worker: KillOnDrop,
    rpc: UnixStream,
    config: ConnectionConfig,
    on_fatal: fn(ConnectionError) -> !,
    stdout: Option<PipeReader>,
    stderr: Option<PipeReader>,
}

impl StartingDirectWorker {
    /// The worker's stdout in [`WorkerOutput::Capture`] mode, once, like `Child::stdout.take()`.
    /// Keep reading it: a full pipe blocks the worker, and a dropped reader fails its writes.
    pub fn take_stdout(&mut self) -> Option<PipeReader> {
        self.stdout.take()
    }

    /// The worker's stderr in [`WorkerOutput::Capture`] mode, once; drain it like stdout.
    pub fn take_stderr(&mut self) -> Option<PipeReader> {
        self.stderr.take()
    }

    /// Waits for the readiness frame and returns the running worker with it undecoded.
    ///
    /// # Errors
    /// Returns an error if the worker never becomes ready; the worker is then killed.
    pub fn ready(self) -> Result<(DirectWorker, Vec<u8>), DirectWorkerError> {
        let Self {
            worker,
            rpc,
            config,
            on_fatal,
            stdout,
            stderr,
        } = self;
        // On failure `worker` drops here and kills the worker.
        let (connection, ready) = Connection::open(rpc, config)?;
        Ok((
            DirectWorker {
                connection,
                // The worker is ready: stop the guard from killing it; `DirectWorker` owns it now.
                pid: worker.disarm(),
                on_fatal,
                stdout,
                stderr,
            },
            ready,
        ))
    }
}

/// Kills an unready worker; a separate guard so `StartingDirectWorker` has no `Drop` and `ready`
/// can move its fields.
struct KillOnDrop(libc::pid_t);

impl KillOnDrop {
    /// Hands the worker over without killing it.
    fn disarm(self) -> libc::pid_t {
        let pid = self.0;
        std::mem::forget(self);
        pid
    }
}

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        kill(self.0);
    }
}

/// Checks liveness unless a request holds the lock; that request's exchange reports a dead
/// worker itself. A lock poisoned by a panicked request is still checked.
pub fn check_alive_if_idle(worker: &Mutex<DirectWorker>) {
    match worker.try_lock() {
        Ok(worker) => worker.check_alive(),
        Err(TryLockError::Poisoned(worker)) => worker.into_inner().check_alive(),
        Err(TryLockError::WouldBlock) => {}
    }
}

/// Requests namespace termination without waiting; guest teardown owns final cleanup.
fn kill(pid: libc::pid_t) {
    // SAFETY: This owner never reaps pid. SIGKILL terminates namespace PID 1 and its
    // descendants; a failed signal must not prevent the enclave's fatal exit.
    if unsafe { libc::kill(pid, libc::SIGKILL) } != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            tracing::error!(dependency = "worker", pid, %error, "worker kill failed");
        }
    }
}
