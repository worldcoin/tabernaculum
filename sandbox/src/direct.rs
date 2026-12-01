//! Direct, fail-stop worker ownership through Minijail; launch before threads or keys exist.
//!
//! A [`DirectWorker`] is forked directly by the enclave, without a launcher child process or
//! supervisor thread. Any fatal worker error ends the enclave through `on_fatal`.

use std::{
    fs::File,
    io::{self, PipeReader},
    os::{fd::OwnedFd, unix::net::UnixStream},
    sync::Arc,
};

use tokio::{net::unix::pipe, sync::Mutex};

use crate::{
    ConnectionConfig, ConnectionError,
    connection::Connection,
    jail::{JailError, Launched, SandboxConfig, launch},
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
    /// Read ends in [`crate::WorkerOutput::Capture`] mode, until taken.
    stdout: Option<PipeReader>,
    stderr: Option<PipeReader>,
}

impl DirectWorker {
    /// Forks an open executable with FD 3 inside the embedded sandbox. Call from a
    /// single-threaded bootstrap before starting any runtime or generating keys, then await
    /// [`StartingDirectWorker::ready`] inside a tokio runtime with I/O enabled. `on_fatal` must
    /// exit the enclave process immediately, not panic or stop a task.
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

    /// Sends one request and returns the response undecoded under a fresh `request_timeout`.
    /// Returns only recoverable errors; a fatal failure kills the worker and exits through
    /// `on_fatal`.
    ///
    /// # Cancel safety
    /// Dropping this future discards its response. The exchange still finishes in the
    /// background, bounded by `request_timeout`, and the worker stays usable. The next call
    /// first waits for it, then gets its own full `request_timeout`. If the dropped exchange
    /// fails, the next `exchange`, [`DirectWorker::idle`] or [`DirectWorker::check_alive`]
    /// reports that failure through `on_fatal`.
    ///
    /// # Errors
    /// Returns [`ConnectionError::InvalidRequest`] for an empty or oversized request.
    #[tracing::instrument(skip_all, fields(dependency = "worker", pid = self.pid))]
    pub async fn exchange(&mut self, request: Vec<u8>) -> Result<Vec<u8>, ConnectionError> {
        self.check_alive();
        match self.connection.exchange(request).await {
            Ok(response) => Ok(response),
            Err(error) => {
                if let Some(fatal) = self.connection.failure().cloned() {
                    self.terminate(fatal, "worker exchange failed");
                }
                Err(error)
            }
        }
    }

    /// Waits until no dropped exchange owns the worker; a failed one exits through `on_fatal`.
    ///
    /// # Cancel safety
    /// Dropping this future is safe: the leftover exchange keeps running, and the next call
    /// waits again.
    ///
    /// # Example
    /// Send only when the worker can still finish before `deadline`, so a timed-out caller
    /// never leaves new work behind for the next one:
    /// ```no_run
    /// # use std::time::Duration;
    /// # use tokio::{sync::Mutex, time::{sleep_until, timeout_at, Instant}};
    /// # use tabernaculum::DirectWorker;
    /// # enum Error { Busy, Timeout, Request }
    /// /// How long the worker needs for one request; the caller's estimate.
    /// const MIN_SERVICE_TIME: Duration = Duration::from_secs(1);
    ///
    /// async fn run(
    ///     worker: &Mutex<DirectWorker>,
    ///     request: Vec<u8>,
    ///     deadline: Instant,
    /// ) -> Result<Vec<u8>, Error> {
    ///     let send_deadline = deadline.checked_sub(MIN_SERVICE_TIME).ok_or(Error::Busy)?;
    ///     let mut worker = tokio::select! {
    ///         // Checked first, so a free worker never lets a late caller through.
    ///         biased;
    ///         () = sleep_until(send_deadline) => return Err(Error::Busy),
    ///         worker = async {
    ///             let mut worker = worker.lock().await;
    ///             worker.idle().await;
    ///             worker
    ///         } => worker,
    ///     };
    ///     timeout_at(deadline, worker.exchange(request))
    ///         .await
    ///         .map_err(|_| Error::Timeout)?
    ///         .map_err(|_| Error::Request)
    /// }
    /// ```
    pub async fn idle(&mut self) {
        self.check_alive();
        if let Err(fatal) = self.connection.idle().await {
            self.terminate(fatal, "worker exchange failed");
        }
    }

    /// Kills the worker and exits through `on_fatal`.
    fn terminate(&self, fatal: ConnectionError, message: &'static str) -> ! {
        tracing::error!(dependency = "worker", pid = self.pid, error = %fatal, "{message}");
        kill(self.pid);
        (self.on_fatal)(fatal)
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

    /// The worker's stdout in [`crate::WorkerOutput::Capture`] mode, if not taken before readiness.
    ///
    /// # Errors
    /// Returns an error if the pipe cannot be registered with the runtime.
    ///
    /// # Panics
    /// Panics if called outside a tokio runtime with I/O enabled.
    pub fn take_stdout(&mut self) -> io::Result<Option<pipe::Receiver>> {
        self.stdout.take().map(receiver).transpose()
    }

    /// The worker's stderr in [`crate::WorkerOutput::Capture`] mode, if not taken before readiness.
    ///
    /// # Errors
    /// Returns an error if the pipe cannot be registered with the runtime.
    ///
    /// # Panics
    /// Panics if called outside a tokio runtime with I/O enabled.
    pub fn take_stderr(&mut self) -> io::Result<Option<pipe::Receiver>> {
        self.stderr.take().map(receiver).transpose()
    }

    /// Detects idle exits and failed dropped exchanges without reaping, signalling a healthy
    /// worker, sending IPC or waiting.
    pub fn check_alive(&mut self) {
        self.connection.poll_in_flight();
        if let Some(fatal) = self.connection.failure().cloned() {
            self.terminate(fatal, "worker failed");
        }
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
            self.terminate(
                ConnectionError::Transport(Arc::new(error)),
                "worker liveness check failed",
            );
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
    /// The worker's stdout in [`crate::WorkerOutput::Capture`] mode, once, like
    /// `Child::stdout.take()`. Keep reading it: a full pipe blocks the worker, and a dropped
    /// reader fails its writes.
    ///
    /// # Errors
    /// Returns an error if the pipe cannot be registered with the runtime.
    ///
    /// # Panics
    /// Panics if called outside a tokio runtime with I/O enabled.
    pub fn take_stdout(&mut self) -> io::Result<Option<pipe::Receiver>> {
        self.stdout.take().map(receiver).transpose()
    }

    /// The worker's stderr in [`crate::WorkerOutput::Capture`] mode, once; drain it like stdout.
    ///
    /// # Errors
    /// Returns an error if the pipe cannot be registered with the runtime.
    ///
    /// # Panics
    /// Panics if called outside a tokio runtime with I/O enabled.
    pub fn take_stderr(&mut self) -> io::Result<Option<pipe::Receiver>> {
        self.stderr.take().map(receiver).transpose()
    }

    /// Waits for the readiness frame and returns the running worker with it undecoded.
    /// Must run inside a tokio runtime with I/O enabled.
    ///
    /// # Errors
    /// Returns an error if the worker never becomes ready; the worker is then killed, also when
    /// this future is dropped.
    pub async fn ready(self) -> Result<(DirectWorker, Vec<u8>), DirectWorkerError> {
        let Self {
            worker,
            rpc,
            config,
            on_fatal,
            stdout,
            stderr,
        } = self;
        // On failure or cancellation `worker` drops and kills the worker.
        let (connection, ready) = Connection::open(rpc, config).await?;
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

/// Checks liveness unless a request holds the lock; that request reports a dead worker itself.
pub fn check_alive_if_idle(worker: &Mutex<DirectWorker>) {
    if let Ok(mut worker) = worker.try_lock() {
        worker.check_alive();
    }
}

/// Wraps a captured read end for async reads. Panics outside a runtime with I/O enabled.
fn receiver(reader: PipeReader) -> io::Result<pipe::Receiver> {
    pipe::Receiver::from_owned_fd(OwnedFd::from(reader))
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
