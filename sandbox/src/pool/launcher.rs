//! The launcher process: the production backend that forks, kills and reaps pool workers.
//!
//! The launcher is forked while the enclave is single-threaded and stays single-threaded, so
//! Minijail can fork from it at any time. It owns every pool worker as their parent: only it
//! signals and reaps them, so a worker PID is never reused while the pool can still name it.
//! Requests and replies travel over a `SOCK_SEQPACKET` pair; each spawned worker's IPC socket,
//! and its stdout and stderr read ends when output is captured, are passed back with
//! `SCM_RIGHTS`.

use std::{
    collections::HashSet,
    fs::File,
    future::Future,
    io,
    os::{
        fd::{AsFd, AsRawFd, OwnedFd, RawFd},
        unix::net::UnixStream,
    },
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use super::{
    MAX_POOL_SIZE, POOL_UID_BASE, PoolConfig, PoolError, WorkerId,
    core::{Backend, Endpoint, Pool},
    output::{Drain, OutputLine},
};
use crate::{
    ConnectionConfig, ConnectionError, SandboxConfig, WorkerOutput,
    connection::Connection,
    jail::{JailError, Launched, launch},
    seqpacket::{AsyncSeqPacket, MAX_PASSED_FDS, SeqPacket},
};

/// Bounds every launcher round trip; forking and reaping a jailed worker is fast.
const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
const OP_SPAWN: u8 = 1;
const OP_KILL: u8 = 2;
const STATUS_OK: u8 = 0;
const STATUS_ERR: u8 = 1;
/// `op`, slot (`u32` LE) and PID (`i32` LE).
const REQUEST_BYTES: usize = 9;
/// Status byte and PID (`i32` LE).
const REPLY_HEADER_BYTES: usize = 5;
/// Header plus an error message of at most 256 bytes.
const REPLY_BYTES: usize = REPLY_HEADER_BYTES + 256;

enum Request {
    Spawn { slot: u32 },
    Kill { pid: libc::pid_t },
}

impl Request {
    /// Encodes the request as a fixed-size control message.
    fn encode(&self) -> [u8; REQUEST_BYTES] {
        let (op, slot, pid) = match *self {
            Self::Spawn { slot } => (OP_SPAWN, slot, 0),
            Self::Kill { pid } => (OP_KILL, 0, pid),
        };
        let mut bytes = [0; REQUEST_BYTES];
        bytes[0] = op;
        bytes[1..5].copy_from_slice(&slot.to_le_bytes());
        bytes[5..9].copy_from_slice(&pid.to_le_bytes());
        bytes
    }

    /// Decodes a control message; `None` for a wrong size, opcode or slot.
    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != REQUEST_BYTES {
            return None;
        }
        let slot = u32::from_le_bytes(bytes[1..5].try_into().expect("four bytes"));
        let pid = libc::pid_t::from_le_bytes(bytes[5..9].try_into().expect("four bytes"));
        match bytes[0] {
            OP_SPAWN if (slot as usize) < MAX_POOL_SIZE => Some(Self::Spawn { slot }),
            OP_KILL => Some(Self::Kill { pid }),
            _ => None,
        }
    }
}

/// The forked launcher before the pool starts. Fork it with [`Launcher::fork`] from a
/// single-threaded bootstrap, then pass it to [`crate::Pool::start`] inside the runtime.
/// Dropping an unstarted launcher ends it.
pub struct Launcher {
    /// `None` once handed to the pool.
    control: Option<SeqPacket>,
    pid: libc::pid_t,
    connection: ConnectionConfig,
    capture: bool,
}

impl Launcher {
    /// Forks the launcher. Call from a single-threaded bootstrap before any runtime or keys
    /// exist, like [`crate::DirectWorker::start`]; the launcher keeps a copy of this memory.
    /// `sandbox_config.root` must stay unchanged for the pool's lifetime. With
    /// [`WorkerOutput::Capture`], read output through [`crate::Pool::take_output`].
    ///
    /// # Errors
    /// Returns an error for invalid configuration or a multi-threaded caller.
    pub fn fork(
        binary: &File,
        sandbox_config: SandboxConfig<'_>,
        connection_config: ConnectionConfig,
    ) -> Result<Self, PoolError> {
        connection_config
            .validate()
            .map_err(|_| PoolError::InvalidConfig("invalid worker connection configuration"))?;
        // Checked before forking, so a bad sandbox is a configuration error, not a failed launch.
        sandbox_config
            .create_jail(POOL_UID_BASE)
            .map_err(|error| match error {
                JailError::InvalidSandbox(reason) => PoolError::InvalidConfig(reason),
                error => PoolError::Launch(error.to_string()),
            })?;
        let tasks = std::fs::read_dir("/proc/self/task")
            .map_err(|error| PoolError::Launcher(format!("cannot count threads: {error}")))?
            .count();
        if tasks != 1 {
            return Err(PoolError::MultiThreaded);
        }
        let (parent, child) = SeqPacket::pair().map_err(launcher_error)?;
        // SAFETY: getpid has no preconditions.
        let parent_pid = unsafe { libc::getpid() };
        // SAFETY: The process is single-threaded, so the child may run ordinary Rust code.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(launcher_error(io::Error::last_os_error()));
        }
        if pid == 0 {
            drop(parent);
            serve(&child, binary, &sandbox_config, parent_pid);
        }
        drop(child);
        Ok(Self {
            control: Some(parent),
            pid,
            connection: connection_config,
            capture: sandbox_config.output == WorkerOutput::Capture,
        })
    }
}

impl Drop for Launcher {
    /// An unstarted launcher exits once its control socket closes.
    fn drop(&mut self) {
        if let Some(control) = self.control.take() {
            drop(control);
            reap_launcher_detached(self.pid, true);
        }
    }
}

impl Pool<LauncherConnection> {
    /// Fills every slot through `launcher` and starts the supervisor. Must run inside a tokio
    /// runtime with I/O and time enabled. `on_fatal` must exit the enclave immediately; it runs
    /// when the launcher fails or cannot reap a worker.
    ///
    /// # Errors
    /// Returns an error for invalid configuration or a worker that fails to start.
    pub async fn start(
        mut launcher: Launcher,
        pool_config: PoolConfig,
        on_fatal: fn(PoolError) -> !,
    ) -> Result<Self, PoolError> {
        let control = launcher
            .control
            .take()
            .expect("an unstarted launcher holds its control socket");
        let prepared = match pool_config.validate() {
            Ok(()) => AsyncSeqPacket::new(control).map_err(launcher_error),
            Err(error) => {
                drop(control);
                Err(error)
            }
        };
        let control = match prepared {
            Ok(control) => control,
            // The closed control socket makes the launcher exit; the pool no longer owns it.
            Err(error) => {
                reap_launcher_off_runtime(launcher.pid, true).await;
                return Err(error);
            }
        };
        let connection = LauncherConnection {
            control: Arc::new(tokio::sync::Mutex::new(Some(control))),
            pid: launcher.pid,
            connection: launcher.connection.clone(),
            output: launcher
                .capture
                .then(|| Drain::new(pool_config.output_capacity)),
            reaped: AtomicBool::new(false),
        };
        Self::new(connection, pool_config, on_fatal).await
    }

    /// Captured output of every worker, tagged by worker; `None` without
    /// [`WorkerOutput::Capture`] or once taken. The bytes may hold biometric diagnostics.
    /// Lines that arrive while the channel is full, or after the receiver is dropped, are lost.
    /// The receiver ends only after the pool, its leases and every worker are gone.
    pub fn take_output(&self) -> Option<tokio::sync::mpsc::Receiver<OutputLine>> {
        self.backend().output.as_ref()?.take_receiver()
    }

    /// Captured lines lost to a full or dropped receiver, for metrics.
    #[must_use]
    pub fn dropped_output_lines(&self) -> u64 {
        self.backend().output.as_ref().map_or(0, Drain::dropped)
    }
}

/// The pool's async side of the launcher; dropping it ends the launcher and its workers.
pub struct LauncherConnection {
    /// One round trip at a time; `None` once a round trip failed, since replies may no longer
    /// match requests.
    control: Arc<tokio::sync::Mutex<Option<AsyncSeqPacket>>>,
    pid: libc::pid_t,
    connection: ConnectionConfig,
    /// Present with captured output.
    output: Option<Drain>,
    /// Set once `shutdown` reaped the launcher.
    reaped: AtomicBool,
}

impl LauncherConnection {
    /// Sends one request to the launcher and returns the worker PID and any passed descriptors.
    async fn request(&self, request: Request) -> Result<(libc::pid_t, Vec<OwnedFd>), PoolError> {
        let control = Arc::clone(&self.control);
        // Its own task, so a cancelled launch or retire never cuts a round trip in half.
        let round_trip = tokio::spawn(async move {
            let mut control = control.lock().await;
            let channel = control
                .as_ref()
                .ok_or_else(|| PoolError::Launcher("launcher connection closed".into()))?;
            let mut reply = [0; REPLY_BYTES];
            let exchanged = tokio::time::timeout(CONTROL_TIMEOUT, async {
                channel.send(&request.encode()).await?;
                channel.recv(&mut reply).await
            })
            .await;
            match exchanged {
                Ok(Ok((length, passed))) if length >= REPLY_HEADER_BYTES => {
                    decode_reply(&request, &reply[..length], passed)
                }
                // A failed, short or timed-out round trip may leave a reply behind.
                failed => {
                    control.take();
                    Err(match failed {
                        Ok(Ok(_)) => PoolError::Launcher("truncated launcher reply".into()),
                        Ok(Err(error)) => launcher_error(error),
                        Err(_) => PoolError::Launcher("launcher timed out".into()),
                    })
                }
            }
        });
        round_trip
            .await
            .map_err(|error| PoolError::Launcher(format!("launcher round trip failed: {error}")))?
    }
}

/// Turns a launcher reply into a PID and socket, or the launcher's error.
fn decode_reply(
    request: &Request,
    reply: &[u8],
    passed: Vec<OwnedFd>,
) -> Result<(libc::pid_t, Vec<OwnedFd>), PoolError> {
    let pid =
        libc::pid_t::from_le_bytes(reply[1..REPLY_HEADER_BYTES].try_into().expect("four bytes"));
    if reply[0] == STATUS_OK {
        return Ok((pid, passed));
    }
    let message = String::from_utf8_lossy(&reply[REPLY_HEADER_BYTES..]).into_owned();
    Err(match request {
        Request::Spawn { .. } => PoolError::Launch(message),
        Request::Kill { .. } => PoolError::Launcher(message),
    })
}

impl Backend for LauncherConnection {
    type Worker = PooledWorker;

    /// Asks the launcher to fork a worker for `id`'s slot and waits for its readiness frame.
    async fn spawn(&self, id: WorkerId) -> Result<(PooledWorker, Vec<u8>), PoolError> {
        let slot =
            u32::try_from(id.slot).map_err(|_| PoolError::InvalidConfig("slot out of range"))?;
        let (pid, passed) = self.request(Request::Spawn { slot }).await?;
        let expected = if self.output.is_some() {
            MAX_PASSED_FDS
        } else {
            1
        };
        if passed.len() != expected {
            self.request(Request::Kill { pid }).await?;
            return Err(PoolError::Launcher(format!(
                "spawn reply passed {} descriptors, expected {expected}",
                passed.len()
            )));
        }
        let mut passed = passed.into_iter();
        let socket = UnixStream::from(passed.next().expect("length checked"));
        if let (Some(output), Some(stdout), Some(stderr)) =
            (&self.output, passed.next(), passed.next())
            && let Err(error) = output.add(id, stdout, stderr)
        {
            self.request(Request::Kill { pid }).await?;
            return Err(PoolError::Launch(format!(
                "cannot drain worker output: {error}"
            )));
        }
        match Connection::open(socket, self.connection.clone()).await {
            Ok((connection, ready)) => Ok((PooledWorker { pid, connection }, ready)),
            Err(error) => {
                self.request(Request::Kill { pid }).await?;
                Err(PoolError::Launch(error.to_string()))
            }
        }
    }

    /// Asks the launcher to kill and reap the worker.
    async fn kill(&self, worker: PooledWorker) -> Result<(), PoolError> {
        self.request(Request::Kill { pid: worker.pid })
            .await
            .map(drop)
    }

    /// A busy control socket is skipped: that round trip reports a dead launcher itself.
    fn is_alive(&self) -> bool {
        let Ok(control) = self.control.try_lock() else {
            return true;
        };
        control.as_ref().is_some_and(|fd| idle_open(fd.as_raw_fd()))
    }

    /// Closes the control socket, which makes the launcher kill its workers and exit, then reaps it.
    async fn shutdown(&self) {
        if self.reaped.swap(true, Ordering::SeqCst) {
            return;
        }
        // Closing the control socket makes the launcher kill and reap its workers, then exit.
        let answering = self.control.lock().await.take().is_some();
        reap_launcher_off_runtime(self.pid, answering).await;
    }
}

impl Drop for LauncherConnection {
    /// Reaps the launcher if `shutdown` did not, off the runtime's worker threads.
    fn drop(&mut self) {
        if self.reaped.swap(true, Ordering::SeqCst) {
            return;
        }
        // A round trip still in flight holds the lock and its own handle; the socket then closes
        // when that task ends, within `CONTROL_TIMEOUT`.
        let answering = self
            .control
            .try_lock()
            .map(|mut control| control.take().is_some())
            .unwrap_or(true);
        reap_launcher_detached(self.pid, answering);
    }
}

/// Runs `reap_launcher` on a blocking thread and waits for it.
async fn reap_launcher_off_runtime(pid: libc::pid_t, answering: bool) {
    if tokio::task::spawn_blocking(move || reap_launcher(pid, answering))
        .await
        .is_err()
    {
        tracing::error!(
            dependency = "worker_launcher",
            pid,
            "launcher reap task failed"
        );
    }
}

/// Runs `reap_launcher` without waiting, off the runtime's worker threads when inside one.
fn reap_launcher_detached(pid: libc::pid_t, answering: bool) {
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => drop(runtime.spawn_blocking(move || reap_launcher(pid, answering))),
        Err(_) => reap_launcher(pid, answering),
    }
}

/// Waits up to `CONTROL_TIMEOUT` for an answering launcher to exit, then kills it. A launcher
/// that already failed a round trip is killed at once; its orphaned workers exit once their IPC
/// sockets close.
fn reap_launcher(pid: libc::pid_t, answering: bool) {
    if answering && reaped_within(pid, CONTROL_TIMEOUT) {
        return;
    }
    tracing::error!(
        dependency = "worker_launcher",
        pid,
        answering,
        "killing unresponsive worker launcher"
    );
    kill_and_reap(pid);
}

/// Reaps the launcher if it exits within `timeout`.
fn reaped_within(pid: libc::pid_t, timeout: Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let mut status = 0;
        // SAFETY: The launcher is this process's own child and is reaped only here.
        match unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) } {
            0 if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            0 => return false,
            reaped if reaped > 0 => return true,
            _ if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => {}
            _ => return true,
        }
    }
}

/// A pool worker reached through its IPC socket; the launcher holds its PID.
pub struct PooledWorker {
    pid: libc::pid_t,
    connection: Connection,
}

impl Endpoint for PooledWorker {
    /// Sends one request over the worker's connection.
    fn exchange(
        &mut self,
        request: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, ConnectionError>> + Send {
        self.connection.exchange(request)
    }

    /// Waits until no exchange is in flight.
    fn idle(&mut self) -> impl Future<Output = Result<(), ConnectionError>> + Send {
        self.connection.idle()
    }

    /// An exchange is still running.
    fn in_flight(&self) -> bool {
        self.connection.in_flight()
    }

    /// The failure that closed the connection, if any.
    fn failure(&self) -> Option<&ConnectionError> {
        self.connection.failure()
    }

    /// Closes the connection for good with `error`.
    fn close(&mut self, error: ConnectionError) {
        self.connection.close(error);
    }

    /// The connection has not failed and an idle socket is still open.
    fn is_alive(&mut self) -> bool {
        self.connection.poll_in_flight();
        if self.connection.failure().is_some() {
            return false;
        }
        // A worker still finishing a dropped exchange reports its own failure.
        self.connection.raw_fd().is_none_or(idle_open)
    }
}

/// An idle peer never writes, so readability or hangup means it exited or broke protocol.
fn idle_open(fd: RawFd) -> bool {
    let mut poll = libc::pollfd {
        fd,
        events: libc::POLLIN | libc::POLLRDHUP,
        revents: 0,
    };
    // SAFETY: poll reads and writes only this one owned pollfd.
    match unsafe { libc::poll(&mut poll, 1, 0) } {
        0 => true,
        result if result > 0 => false,
        _ => io::Error::last_os_error().kind() == io::ErrorKind::Interrupted,
    }
}

/// The launcher's loop; it never returns and never logs, so it needs no subscriber threads.
fn serve(
    control: &SeqPacket,
    binary: &File,
    sandbox: &SandboxConfig<'_>,
    parent: libc::pid_t,
) -> ! {
    // SAFETY: These calls affect only this process. Exiting without unwinding avoids running
    // the parent's destructors in the copy.
    unsafe {
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
            || libc::getppid() != parent
        {
            libc::_exit(1);
        }
    }
    if close_inherited(&[control.as_raw_fd(), binary.as_raw_fd()]).is_err() {
        // SAFETY: See above.
        unsafe { libc::_exit(1) };
    }

    let mut live = HashSet::new();
    let mut request = [0; REQUEST_BYTES + 1];
    loop {
        let length = match control.recv(&mut request) {
            Ok((length, _)) => length,
            // EOF or a broken control socket: the pool is gone.
            Err(_) => break,
        };
        let sent = match Request::decode(&request[..length]) {
            Some(Request::Spawn { slot }) => {
                match launch(binary, sandbox, POOL_UID_BASE + slot) {
                    Ok(Launched {
                        pid,
                        rpc,
                        stdout,
                        stderr,
                    }) => {
                        live.insert(pid);
                        let mut pass = vec![rpc.as_fd()];
                        pass.extend(stdout.iter().chain(&stderr).map(AsFd::as_fd));
                        // The launcher's copies close here; the enclave now holds the only ones.
                        control.send(&reply(STATUS_OK, pid, ""), &pass)
                    }
                    Err(error) => control.send(&reply(STATUS_ERR, 0, &error.to_string()), &[]),
                }
            }
            Some(Request::Kill { pid }) if live.remove(&pid) => {
                kill_and_reap(pid);
                control.send(&reply(STATUS_OK, pid, ""), &[])
            }
            Some(Request::Kill { pid }) => {
                control.send(&reply(STATUS_ERR, pid, "unknown worker"), &[])
            }
            None => control.send(&reply(STATUS_ERR, 0, "malformed launcher request"), &[]),
        };
        if sent.is_err() {
            break;
        }
    }
    for pid in live {
        kill_and_reap(pid);
    }
    // SAFETY: See above.
    unsafe { libc::_exit(0) }
}

/// Builds a reply: status, PID, and the message cut to fit at a character boundary.
fn reply(status: u8, pid: libc::pid_t, message: &str) -> Vec<u8> {
    let mut reply = vec![status];
    reply.extend_from_slice(&pid.to_le_bytes());
    let mut end = message.len().min(REPLY_BYTES - REPLY_HEADER_BYTES);
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    reply.extend_from_slice(&message.as_bytes()[..end]);
    reply
}

/// SIGKILL ends namespace PID 1 and every descendant; waiting cannot outlive that.
/// The caller must own `pid` as an unreaped child so it cannot have been reused.
fn kill_and_reap(pid: libc::pid_t) {
    let mut status = 0;
    // SAFETY: `pid` is an unreaped child of this process, so it cannot have been reused.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
        while libc::waitpid(pid, &mut status, 0) < 0
            && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
        {}
    }
}

/// Closes every descriptor above stdio except `keep`, so the launcher holds no parent sockets.
fn close_inherited(keep: &[RawFd]) -> io::Result<()> {
    let mut keep: Vec<_> = keep
        .iter()
        .filter_map(|&fd| u32::try_from(fd).ok())
        .collect();
    keep.sort_unstable();
    let mut low = 3;
    for fd in keep.into_iter().chain([u32::MAX]) {
        if fd > low {
            close_range(low, fd - 1)?;
        }
        low = low.max(fd.saturating_add(1));
    }
    Ok(())
}

/// Closes every descriptor in `low..=high`.
fn close_range(low: u32, high: u32) -> io::Result<()> {
    // SAFETY: Closing descriptors owned only by this forked copy.
    if unsafe { libc::syscall(libc::SYS_close_range, low, high, 0) } == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(libc::ENOSYS) {
        return Err(error);
    }
    // Linux before 5.9 has no close_range; the Nitro Enclaves kernel is 4.14.
    close_listed(low, high)
}

/// Closes the open descriptors in `low..=high` that `/proc/self/fd` lists.
fn close_listed(low: u32, high: u32) -> io::Result<()> {
    // Collect first: the listing's own descriptor is closed before any other.
    let open: Vec<RawFd> = std::fs::read_dir("/proc/self/fd")?
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    for fd in open {
        if u32::try_from(fd).is_ok_and(|fd| (low..=high).contains(&fd)) {
            // SAFETY: Closing descriptors owned only by this forked copy. The listing's own
            // descriptor is already closed, so EBADF is expected for it.
            unsafe { libc::close(fd) };
        }
    }
    Ok(())
}

/// Wraps a control-socket error, naming timeouts as such.
fn launcher_error(error: io::Error) -> PoolError {
    let error = if matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        "launcher timed out".to_owned()
    } else {
        error.to_string()
    };
    PoolError::Launcher(error)
}

#[cfg(test)]
mod tests {
    use super::close_listed;

    /// Duplicates stdin onto the first free descriptor at or above `minimum`.
    fn duplicate_at(minimum: i32) -> i32 {
        // SAFETY: Duplicating an open descriptor has no other effect.
        let fd = unsafe { libc::fcntl(0, libc::F_DUPFD_CLOEXEC, minimum) };
        assert!(fd >= minimum);
        fd
    }

    fn is_open(fd: i32) -> bool {
        // SAFETY: Reading descriptor flags has no effect.
        unsafe { libc::fcntl(fd, libc::F_GETFD) != -1 }
    }

    #[test]
    fn the_fallback_for_kernels_without_close_range_closes_only_the_range() {
        // Far above any descriptor another test thread holds.
        let inside = [duplicate_at(900), duplicate_at(901)];
        let outside = duplicate_at(950);

        close_listed(900, 949).unwrap();

        assert!(inside.iter().all(|&fd| !is_open(fd)));
        assert!(is_open(outside));
        // SAFETY: This test owns the descriptor.
        unsafe { libc::close(outside) };
    }
}
