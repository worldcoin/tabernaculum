//! Framed request/response exchange with the worker; payloads stay opaque.

// Only the Linux worker drives the connection; elsewhere it is built for its tests.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Duration,
};

use tokio::{
    net::UnixStream,
    task::{JoinError, JoinHandle},
};

use crate::transport;

/// Payload-free errors; only [`ConnectionError::InvalidRequest`] leaves the connection usable.
#[derive(Debug, Clone, thiserror::Error)]
pub enum ConnectionError {
    /// The socket failed or the worker closed it.
    #[error("worker socket I/O failed: {0}")]
    Transport(Arc<io::Error>),
    /// Limits or timeouts cannot be used.
    #[error("invalid worker connection configuration")]
    InvalidConfig,
    /// The request is empty or over the byte limit; nothing was sent.
    #[error("worker request is empty or exceeds the byte limit")]
    InvalidRequest,
    /// The worker did not answer within the request deadline.
    #[error("worker request timed out")]
    RequestTimeout,
    /// The worker did not send its readiness frame in time.
    #[error("worker startup timed out")]
    StartupTimeout,
    /// The caller rejected a response, so the worker's state is untrusted.
    #[error("worker response violates the protocol")]
    Protocol,
}

/// Enclave-owned limits, sized by the caller for its operation.
#[derive(Debug, Clone)]
pub struct ConnectionConfig {
    /// Budget for the worker's readiness frame, which follows model initialization.
    pub startup_timeout: Duration,
    /// Budget for one request write plus its response read.
    pub request_timeout: Duration,
    /// Largest readiness frame accepted.
    pub max_ready_bytes: usize,
    /// Largest request the enclave sends.
    pub max_request_bytes: usize,
    /// Largest response the enclave reads, checked before allocating it.
    pub max_response_bytes: usize,
}

impl Default for ConnectionConfig {
    fn default() -> Self {
        Self {
            startup_timeout: Duration::from_secs(120),
            request_timeout: Duration::from_secs(10),
            max_ready_bytes: 64,
            max_request_bytes: 8 * 1024 * 1024,
            max_response_bytes: 256 * 1024,
        }
    }
}

impl ConnectionConfig {
    /// Checks that every limit is usable on the wire.
    ///
    /// # Errors
    /// Returns [`ConnectionError::InvalidConfig`] for zero or oversized limits and timeouts.
    pub fn validate(&self) -> Result<(), ConnectionError> {
        if !transport::valid_limit(self.max_ready_bytes)
            || !transport::valid_limit(self.max_request_bytes)
            || !transport::valid_limit(self.max_response_bytes)
            || !transport::valid_timeout(self.startup_timeout)
            || !transport::valid_timeout(self.request_timeout)
        {
            return Err(ConnectionError::InvalidConfig);
        }

        Ok(())
    }
}

/// The socket and response returned by a successful exchange task.
type Exchanged = Result<(UnixStream, Vec<u8>), ConnectionError>;

#[derive(Debug)]
enum State {
    Open(UnixStream),
    /// An exchange's task owns the socket; it may belong to a caller that stopped waiting.
    InFlight(JoinHandle<Exchanged>),
    Closed(ConnectionError),
}

/// One exclusive connection. A failure permanently closes it.
#[derive(Debug)]
pub(crate) struct Connection {
    state: State,
    config: ConnectionConfig,
}

/// Wraps an I/O error as a transport failure.
fn io_failure(error: io::Error) -> ConnectionError {
    ConnectionError::Transport(Arc::new(error))
}

impl Connection {
    /// Waits for the worker's readiness frame and returns it undecoded. Panics outside a tokio
    /// runtime with I/O enabled.
    pub(crate) async fn open(
        stream: std::os::unix::net::UnixStream,
        config: ConnectionConfig,
    ) -> Result<(Self, Vec<u8>), ConnectionError> {
        config.validate()?;
        stream.set_nonblocking(true).map_err(io_failure)?;
        let mut stream = UnixStream::from_std(stream).map_err(io_failure)?;
        let ready = tokio::time::timeout(
            config.startup_timeout,
            transport::read_frame(&mut stream, config.max_ready_bytes),
        )
        .await
        .map_err(|_| ConnectionError::StartupTimeout)?
        .map_err(io_failure)?;

        Ok((
            Self {
                state: State::Open(stream),
                config,
            },
            ready,
        ))
    }

    /// The first fatal error that closed this connection, if any; an in-flight exchange has none
    /// until it finishes.
    pub(crate) fn failure(&self) -> Option<&ConnectionError> {
        match &self.state {
            State::Open(_) | State::InFlight(_) => None,
            State::Closed(error) => Some(error),
        }
    }

    /// True while a dropped exchange still owns the socket.
    pub(crate) fn in_flight(&self) -> bool {
        matches!(self.state, State::InFlight(_))
    }

    /// The open socket's descriptor, for idle liveness probes; `None` while in flight or closed.
    pub(crate) fn raw_fd(&self) -> Option<std::os::fd::RawFd> {
        match &self.state {
            State::Open(stream) => Some(std::os::fd::AsRawFd::as_raw_fd(stream)),
            State::InFlight(_) | State::Closed(_) => None,
        }
    }

    /// Sends one request and reads one response under a fresh `request_timeout`.
    /// An empty or oversized request is rejected before touching the socket and leaves the
    /// connection usable; any I/O or timeout error permanently closes it. Dropping the future
    /// lets the exchange finish in the background; the next call waits for it first.
    pub(crate) async fn exchange(&mut self, request: Vec<u8>) -> Result<Vec<u8>, ConnectionError> {
        self.poll_in_flight();
        if let State::Closed(error) = &self.state {
            return Err(error.clone());
        }
        // Rejected before waiting or writing, so the stream stays in sync and reusable.
        if request.is_empty() || request.len() > self.config.max_request_bytes {
            return Err(ConnectionError::InvalidRequest);
        }
        self.idle().await?;
        // The placeholder is overwritten before the next await, so nothing observes it.
        let State::Open(stream) = std::mem::replace(
            &mut self.state,
            State::Closed(ConnectionError::RequestTimeout),
        ) else {
            unreachable!("idle leaves the connection open or returns its failure");
        };
        let task = exchange_on(
            stream,
            request,
            self.config.request_timeout,
            self.config.max_response_bytes,
        );
        self.state = State::InFlight(tokio::spawn(task));
        self.settle().await
    }

    /// Waits for a dropped exchange to finish and discards its response; cancel-safe.
    pub(crate) async fn idle(&mut self) -> Result<(), ConnectionError> {
        if matches!(self.state, State::InFlight(_)) {
            self.settle().await?;
        }
        match &self.state {
            State::Closed(error) => Err(error.clone()),
            _ => Ok(()),
        }
    }

    /// Awaits the in-flight task in place, so a cancelled wait leaves it for the next caller.
    async fn settle(&mut self) -> Result<Vec<u8>, ConnectionError> {
        let State::InFlight(task) = &mut self.state else {
            unreachable!("settle runs only while in flight");
        };
        let joined = task.await;
        self.finish(joined)
    }

    /// Reclaims a finished exchange without waiting, recording its failure if it had one.
    pub(crate) fn poll_in_flight(&mut self) {
        let State::InFlight(task) = &mut self.state else {
            return;
        };
        if !task.is_finished() {
            return;
        }
        let mut context = Context::from_waker(Waker::noop());
        if let Poll::Ready(joined) = Pin::new(task).poll(&mut context) {
            // The response belongs to a caller that stopped waiting; only the outcome counts.
            let _ = self.finish(joined);
        }
    }

    /// Restores the socket from a joined exchange task, or closes on its failure.
    fn finish(&mut self, joined: Result<Exchanged, JoinError>) -> Result<Vec<u8>, ConnectionError> {
        match joined {
            Ok(Ok((stream, response))) => {
                self.state = State::Open(stream);
                Ok(response)
            }
            Ok(Err(error)) => Err(self.closed(error)),
            // The task panicked or the runtime shut down, taking the socket with it.
            Err(error) => Err(self.closed(io_failure(io::Error::other(error)))),
        }
    }

    /// Closes the connection and returns `error` for the caller to report.
    fn closed(&mut self, error: ConnectionError) -> ConnectionError {
        self.close(error.clone());
        error
    }

    /// Closes the connection for good, keeping the first failure and ending any in-flight task.
    pub(crate) fn close(&mut self, error: ConnectionError) {
        match &self.state {
            State::Closed(_) => {}
            State::InFlight(task) => {
                task.abort();
                self.state = State::Closed(error);
            }
            State::Open(_) => self.state = State::Closed(error),
        }
    }
}

impl Drop for Connection {
    /// A dropped connection ends its exchange too, instead of leaving it until the timeout.
    fn drop(&mut self) {
        if let State::InFlight(task) = &self.state {
            task.abort();
        }
    }
}

/// One exchange on a task that owns the socket, so a dropped caller cannot desync it.
/// Dropping `stream` on failure closes the socket right away rather than waiting for the caller.
async fn exchange_on(
    mut stream: UnixStream,
    request: Vec<u8>,
    timeout: Duration,
    limit: usize,
) -> Exchanged {
    let exchanged = tokio::time::timeout(timeout, async {
        transport::write_frame(&mut stream, &request).await?;
        transport::read_frame(&mut stream, limit).await
    })
    .await;
    match exchanged {
        Ok(Ok(response)) => Ok((stream, response)),
        Ok(Err(error)) => Err(io_failure(error)),
        Err(_) => Err(ConnectionError::RequestTimeout),
    }
}

#[cfg(test)]
mod tests {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::{sleep, timeout},
    };

    use super::*;

    fn config() -> ConnectionConfig {
        ConnectionConfig {
            startup_timeout: Duration::from_millis(200),
            request_timeout: Duration::from_millis(200),
            max_ready_bytes: 16,
            max_request_bytes: 64,
            max_response_bytes: 64,
        }
    }

    fn frame(payload: &[u8]) -> Vec<u8> {
        let mut bytes = (payload.len() as u32).to_be_bytes().to_vec();
        bytes.extend_from_slice(payload);
        bytes
    }

    /// Reads one framed request from the worker side of the pair.
    async fn read_request(worker: &mut UnixStream) -> Vec<u8> {
        let mut length = [0; 4];
        worker.read_exact(&mut length).await.unwrap();
        let mut body = vec![0; u32::from_be_bytes(length) as usize];
        worker.read_exact(&mut body).await.unwrap();
        body
    }

    /// Answers each of `count` requests with itself after `delay`.
    fn echo(mut worker: UnixStream, count: usize, delay: Duration) -> JoinHandle<UnixStream> {
        tokio::spawn(async move {
            for _ in 0..count {
                let request = read_request(&mut worker).await;
                sleep(delay).await;
                worker.write_all(&frame(&request)).await.unwrap();
            }
            worker
        })
    }

    /// A connected pair: the enclave's std end and the worker's tokio end.
    async fn pair() -> (std::os::unix::net::UnixStream, UnixStream) {
        let (enclave, worker) = UnixStream::pair().unwrap();
        (enclave.into_std().unwrap(), worker)
    }

    /// An open connection under `config` whose worker already sent readiness.
    async fn opened_with(config: ConnectionConfig) -> (Connection, UnixStream) {
        let (enclave, mut worker) = pair().await;
        worker.write_all(&frame(b"ready")).await.unwrap();
        let (connection, ready) = Connection::open(enclave, config).await.unwrap();
        assert_eq!(ready, b"ready");
        (connection, worker)
    }

    /// An open connection under the default test config.
    async fn opened() -> (Connection, UnixStream) {
        opened_with(config()).await
    }

    /// Starts an exchange and gives up on it after 10 ms, leaving it in flight.
    async fn abandon(connection: &mut Connection, request: &[u8]) {
        let cancelled = timeout(
            Duration::from_millis(10),
            connection.exchange(request.to_vec()),
        )
        .await;
        assert!(
            cancelled.is_err(),
            "the exchange finished before it was cancelled"
        );
        assert!(matches!(connection.state, State::InFlight(_)));
    }

    #[tokio::test]
    async fn exchanges_opaque_frames() {
        let (mut connection, worker) = opened().await;
        let echo = echo(worker, 1, Duration::ZERO);

        assert_eq!(
            connection.exchange(b"payload".to_vec()).await.unwrap(),
            b"payload"
        );
        drop(echo.await.unwrap());
        assert!(connection.failure().is_none());
    }

    #[tokio::test]
    async fn invalid_requests_are_rejected_without_closing() {
        let (mut connection, _worker) = opened().await;

        assert!(matches!(
            connection.exchange(Vec::new()).await,
            Err(ConnectionError::InvalidRequest)
        ));
        assert!(matches!(
            connection.exchange(vec![0; 65]).await,
            Err(ConnectionError::InvalidRequest)
        ));
        assert!(connection.failure().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_worker_times_out_and_closes_the_connection() {
        let (mut connection, _worker) = opened().await;

        assert!(matches!(
            connection.exchange(b"payload".to_vec()).await,
            Err(ConnectionError::RequestTimeout)
        ));
        assert!(matches!(
            connection.exchange(b"payload".to_vec()).await,
            Err(ConnectionError::RequestTimeout)
        ));
    }

    #[tokio::test]
    async fn an_oversized_response_is_refused_before_allocation() {
        let (mut connection, mut worker) = opened().await;
        let reply = tokio::spawn(async move {
            read_request(&mut worker).await;
            worker.write_all(&65_u32.to_be_bytes()).await.unwrap();
            worker
        });

        assert!(matches!(
            connection.exchange(b"payload".to_vec()).await,
            Err(ConnectionError::Transport(_))
        ));
        drop(reply.await.unwrap());
        assert!(connection.failure().is_some());
    }

    #[tokio::test]
    async fn a_truncated_frame_is_a_transport_error() {
        let (mut connection, mut worker) = opened().await;
        let reply = tokio::spawn(async move {
            read_request(&mut worker).await;
            worker.write_all(&[0, 0]).await.unwrap();
        });

        assert!(matches!(
            connection.exchange(b"payload".to_vec()).await,
            Err(ConnectionError::Transport(_))
        ));
        reply.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_missing_readiness_frame_is_a_startup_timeout() {
        let (enclave, _worker) = pair().await;

        assert!(matches!(
            Connection::open(enclave, config()).await,
            Err(ConnectionError::StartupTimeout)
        ));
    }

    #[tokio::test]
    async fn an_oversized_readiness_frame_is_refused() {
        let (enclave, mut worker) = pair().await;
        worker.write_all(&frame(&[0; 17])).await.unwrap();

        assert!(matches!(
            Connection::open(enclave, config()).await,
            Err(ConnectionError::Transport(_))
        ));
    }

    #[tokio::test]
    async fn a_closed_connection_keeps_its_first_failure() {
        let (mut connection, _worker) = opened().await;
        connection.close(ConnectionError::Protocol);
        connection.close(ConnectionError::RequestTimeout);

        assert!(matches!(
            connection.exchange(b"payload".to_vec()).await,
            Err(ConnectionError::Protocol)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancelled_exchange_finishes_in_the_background() {
        let (mut connection, worker) = opened().await;
        let echo = echo(worker, 2, Duration::from_millis(50));

        abandon(&mut connection, b"first").await;
        assert!(connection.failure().is_none());
        // The stale response to "first" is discarded, never returned here.
        assert_eq!(
            connection.exchange(b"second".to_vec()).await.unwrap(),
            b"second"
        );
        drop(echo.await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancelled_wait_keeps_the_leftover_exchange() {
        let (mut connection, worker) = opened().await;
        // Only "first" and "third" reach the worker: "second" is cancelled before it is sent.
        let echo = echo(worker, 2, Duration::from_millis(100));

        abandon(&mut connection, b"first").await;
        abandon(&mut connection, b"second").await;
        assert_eq!(
            connection.exchange(b"third".to_vec()).await.unwrap(),
            b"third"
        );
        drop(echo.await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn the_next_exchange_gets_its_own_timeout() {
        let (mut connection, worker) = opened().await;
        // Both answers take 150 ms of the 200 ms budget: together they exceed one budget.
        let echo = echo(worker, 2, Duration::from_millis(150));

        abandon(&mut connection, b"first").await;
        assert_eq!(
            connection.exchange(b"second".to_vec()).await.unwrap(),
            b"second"
        );
        drop(echo.await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_leftover_is_seen_by_poll_in_flight() {
        let (mut connection, _worker) = opened().await;

        abandon(&mut connection, b"payload").await;
        connection.poll_in_flight();
        assert!(
            connection.failure().is_none(),
            "the leftover is still running"
        );
        sleep(Duration::from_millis(300)).await;
        connection.poll_in_flight();
        assert!(matches!(
            connection.failure(),
            Some(ConnectionError::RequestTimeout)
        ));
    }

    #[tokio::test]
    async fn dropping_the_connection_aborts_its_exchange() {
        let (mut connection, mut worker) = opened().await;

        abandon(&mut connection, b"payload").await;
        assert_eq!(read_request(&mut worker).await, b"payload");
        drop(connection);
        let mut byte = [0];
        assert_eq!(worker.read(&mut byte).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_waits_for_a_cancelled_exchange() {
        let (mut connection, worker) = opened().await;
        let echo = echo(worker, 1, Duration::from_millis(50));

        abandon(&mut connection, b"payload").await;
        connection.idle().await.unwrap();
        assert!(matches!(connection.state, State::Open(_)));
        drop(echo.await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancelled_idle_keeps_the_leftover_exchange() {
        let (mut connection, worker) = opened().await;
        let echo = echo(worker, 1, Duration::from_millis(100));

        abandon(&mut connection, b"payload").await;
        assert!(
            timeout(Duration::from_millis(10), connection.idle())
                .await
                .is_err()
        );
        assert!(matches!(connection.state, State::InFlight(_)));
        connection.idle().await.unwrap();
        assert!(matches!(connection.state, State::Open(_)));
        drop(echo.await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn idle_reports_a_failed_leftover() {
        let (mut connection, _worker) = opened().await;

        abandon(&mut connection, b"payload").await;
        assert!(matches!(
            connection.idle().await,
            Err(ConnectionError::RequestTimeout)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_leftover_closes_the_socket_immediately() {
        let (mut connection, mut worker) = opened().await;

        abandon(&mut connection, b"payload").await;
        assert_eq!(read_request(&mut worker).await, b"payload");
        // Without polling or dropping `connection`, the worker sees EOF once the timeout fires.
        let mut byte = [0];
        assert_eq!(worker.read(&mut byte).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn an_invalid_request_returns_while_in_flight() {
        let (mut connection, _worker) = opened().await;

        abandon(&mut connection, b"payload").await;
        // A zero timeout still polls once, so this only passes if nothing waits.
        assert!(matches!(
            timeout(Duration::ZERO, connection.exchange(Vec::new())).await,
            Ok(Err(ConnectionError::InvalidRequest))
        ));
        assert!(matches!(connection.state, State::InFlight(_)));
        // Once the leftover fails, even an invalid request surfaces that fatal error.
        sleep(Duration::from_millis(300)).await;
        assert!(matches!(
            connection.exchange(Vec::new()).await,
            Err(ConnectionError::RequestTimeout)
        ));
    }

    #[test]
    fn zero_limits_and_timeouts_are_invalid() {
        for invalid in [
            ConnectionConfig {
                max_ready_bytes: 0,
                ..config()
            },
            ConnectionConfig {
                max_request_bytes: 0,
                ..config()
            },
            ConnectionConfig {
                max_response_bytes: 0,
                ..config()
            },
            ConnectionConfig {
                request_timeout: Duration::ZERO,
                ..config()
            },
            ConnectionConfig {
                startup_timeout: Duration::ZERO,
                ..config()
            },
        ] {
            assert!(matches!(
                invalid.validate(),
                Err(ConnectionError::InvalidConfig)
            ));
        }
        ConnectionConfig::default().validate().unwrap();
    }
}
