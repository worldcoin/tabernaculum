//! Pool state machine against a socket-backed fake; the launcher is covered by
//! `tests/sandbox.rs`. Each fake worker is a task behind a real `Connection`, so cancellation,
//! draining and timeouts behave as in production. Most tests run in paused time.

use std::{
    future::Future,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};

use super::{
    core::{Backend, Endpoint, Pool, lock},
    one_shot::OneShotPool,
    *,
};
use crate::{ConnectionConfig, connection::Connection};

/// Request bytes selecting fake worker behavior.
const CRASH: &[u8] = &[0xff];
/// Answers after `SLOW_FOR`.
const SLOW: &[u8] = &[0xfe];
/// Never answers.
const HANG: &[u8] = &[0xfd];
const SLOW_FOR: Duration = Duration::from_millis(100);
const REQUEST_TIMEOUT: Duration = Duration::from_millis(200);

/// Socket-backed pool backend with counters and failure knobs for state-machine tests.
struct FakeBackend {
    spawned: AtomicUsize,
    /// Launch attempts so far, including failed and held ones.
    attempts: AtomicUsize,
    /// The next this many launches fail.
    failing_spawns: AtomicUsize,
    /// Launches of this slot fail.
    failing_slot: Mutex<Option<usize>>,
    /// Each launch takes this long before readiness.
    spawn_delay: Mutex<Duration>,
    /// Launch attempts from this index on wait while `hold` is set.
    hold_from: AtomicUsize,
    hold: AtomicBool,
    held: AtomicUsize,
    peak_held: AtomicUsize,
    /// Kills wait while set.
    hold_kills: AtomicBool,
    killing: AtomicUsize,
    reaped: AtomicUsize,
    /// Kills fail from now on, as if the launcher were gone.
    failing_kills: AtomicBool,
    kill_failures: AtomicUsize,
    launcher_dead: AtomicBool,
    shut_down: AtomicBool,
    /// Liveness switches of every launched worker, by launch order.
    alive: Mutex<Vec<Arc<AtomicBool>>>,
}

impl Default for FakeBackend {
    /// No failures, no delays, and launches never held.
    fn default() -> Self {
        Self {
            spawned: AtomicUsize::new(0),
            attempts: AtomicUsize::new(0),
            failing_spawns: AtomicUsize::new(0),
            failing_slot: Mutex::new(None),
            spawn_delay: Mutex::new(Duration::ZERO),
            hold_from: AtomicUsize::new(usize::MAX),
            hold: AtomicBool::new(true),
            held: AtomicUsize::new(0),
            peak_held: AtomicUsize::new(0),
            hold_kills: AtomicBool::new(false),
            killing: AtomicUsize::new(0),
            reaped: AtomicUsize::new(0),
            failing_kills: AtomicBool::new(false),
            kill_failures: AtomicUsize::new(0),
            launcher_dead: AtomicBool::new(false),
            shut_down: AtomicBool::new(false),
            alive: Mutex::new(Vec::new()),
        }
    }
}

struct FakeWorker {
    connection: Connection,
    alive: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

impl Drop for FakeWorker {
    /// Stops the fake worker's task with the worker.
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Length-prefixes `payload` as the transport does.
fn frame(payload: &[u8]) -> Vec<u8> {
    let mut bytes = (payload.len() as u32).to_be_bytes().to_vec();
    bytes.extend_from_slice(payload);
    bytes
}

/// The fake worker process: readiness, then one answer per request by its first byte.
async fn serve(mut socket: UnixStream) {
    if socket.write_all(&frame(b"ready")).await.is_err() {
        return;
    }
    loop {
        let mut length = [0; 4];
        if socket.read_exact(&mut length).await.is_err() {
            return;
        }
        let mut request = vec![0; u32::from_be_bytes(length) as usize];
        if socket.read_exact(&mut request).await.is_err() {
            return;
        }
        match request.as_slice() {
            CRASH => return,
            HANG => std::future::pending::<()>().await,
            SLOW => sleep(SLOW_FOR).await,
            _ => {}
        }
        if socket.write_all(&frame(&request)).await.is_err() {
            return;
        }
    }
}

/// Waits while `flag` is set, failing after a minute of (usually virtual) time.
async fn wait_while(flag: &AtomicBool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while flag.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline, "fake backend held forever");
        sleep(Duration::from_millis(1)).await;
    }
}

impl Endpoint for FakeWorker {
    /// Sends one request over the fake worker's connection.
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

    /// Alive until killed or its connection fails.
    fn is_alive(&mut self) -> bool {
        self.connection.poll_in_flight();
        self.alive.load(Ordering::SeqCst) && self.connection.failure().is_none()
    }
}

impl Backend for Arc<FakeBackend> {
    type Worker = FakeWorker;

    /// Starts a fake worker task behind a real connection, honoring the failure and hold knobs.
    async fn spawn(&self, id: WorkerId) -> Result<(FakeWorker, Vec<u8>), PoolError> {
        let attempt = self.attempts.fetch_add(1, Ordering::SeqCst);
        if attempt >= self.hold_from.load(Ordering::SeqCst) {
            let held = self.held.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak_held.fetch_max(held, Ordering::SeqCst);
            wait_while(&self.hold).await;
            self.held.fetch_sub(1, Ordering::SeqCst);
        }
        let delay = *lock(&self.spawn_delay);
        sleep(delay).await;
        let failing_slot = *lock(&self.failing_slot) == Some(id.slot);
        if failing_slot {
            // Fails after the other slots are up, so their reaping is observable.
            sleep(Duration::from_millis(50)).await;
        }
        if self
            .failing_spawns
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
            || failing_slot
        {
            return Err(PoolError::Launch("fixture launch failure".into()));
        }
        let (enclave, worker) = UnixStream::pair().expect("socket pair");
        let task = tokio::spawn(serve(worker));
        let config = ConnectionConfig {
            startup_timeout: Duration::from_secs(1),
            request_timeout: REQUEST_TIMEOUT,
            ..ConnectionConfig::default()
        };
        let (connection, ready) = Connection::open(enclave.into_std().expect("std socket"), config)
            .await
            .map_err(|error| PoolError::Launch(error.to_string()))?;
        self.spawned.fetch_add(1, Ordering::SeqCst);
        let alive = Arc::new(AtomicBool::new(true));
        lock(&self.alive).push(Arc::clone(&alive));
        Ok((
            FakeWorker {
                connection,
                alive,
                task,
            },
            ready,
        ))
    }

    /// Stops the fake worker; fails once the backend is stopped or kills are set to fail.
    async fn kill(&self, worker: FakeWorker) -> Result<(), PoolError> {
        self.killing.fetch_add(1, Ordering::SeqCst);
        wait_while(&self.hold_kills).await;
        worker.alive.store(false, Ordering::SeqCst);
        drop(worker);
        // A stopped launcher, like a dead one, can no longer reap.
        if self.failing_kills.load(Ordering::SeqCst) || self.shut_down.load(Ordering::SeqCst) {
            self.kill_failures.fetch_add(1, Ordering::SeqCst);
            return Err(PoolError::Launcher("fixture kill failure".into()));
        }
        self.reaped.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    /// Like the launcher, a stopped backend reports itself dead.
    fn is_alive(&self) -> bool {
        !self.launcher_dead.load(Ordering::SeqCst) && !self.shut_down.load(Ordering::SeqCst)
    }

    /// Marks the backend stopped.
    async fn shutdown(&self) {
        self.shut_down.store(true, Ordering::SeqCst);
    }
}

/// Fails the test on any fatal pool error.
fn unexpected_fatal(error: PoolError) -> ! {
    panic!("unexpected fatal pool error: {error}");
}

/// A pool of `size` with fast health checks and millisecond backoff.
fn config(size: usize) -> PoolConfig {
    PoolConfig {
        size,
        health_interval: Duration::from_millis(10),
        restart: RestartPolicy {
            initial_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(20),
            max_failures: 10,
            window: Duration::from_secs(60),
        },
        ready: |ready| ready == DEFAULT_READY_FRAME,
        output_capacity: 16,
    }
}

/// Starts a pool on `fake` that treats any fatal error as a test failure.
async fn start(fake: &Arc<FakeBackend>, config: PoolConfig) -> Pool<Arc<FakeBackend>> {
    Pool::new(Arc::clone(fake), config, unexpected_fatal)
        .await
        .unwrap()
}

/// Polls until `done` holds, failing after ten seconds of (usually virtual) time.
async fn eventually(mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "condition not reached");
        sleep(Duration::from_millis(1)).await;
    }
}

/// Parks the calling thread for good, standing in for exiting the enclave.
fn park_forever() -> ! {
    // Hands this worker's tasks and drivers to another thread before parking.
    tokio::task::block_in_place(|| {
        loop {
            std::thread::park();
        }
    })
}

/// Runs a fatal-path test on a multi-threaded runtime that is never dropped: a fatal handler
/// parks one of its threads for good, and dropping the runtime would wait for it.
fn run_leaked<F: Future<Output = ()>>(test: F) {
    let runtime = Box::leak(Box::new(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("test runtime"),
    ));
    runtime.block_on(test);
}

#[tokio::test(start_paused = true)]
async fn requests_use_every_worker_in_parallel() {
    let fake = Arc::new(FakeBackend::default());
    let pool = start(&fake, config(3)).await;
    let started = Instant::now();
    let (a, b, c) = tokio::join!(
        pool.exchange(SLOW.to_vec()),
        pool.exchange(SLOW.to_vec()),
        pool.exchange(SLOW.to_vec())
    );
    assert_eq!(
        (a.unwrap(), b.unwrap(), c.unwrap()),
        (SLOW.to_vec(), SLOW.to_vec(), SLOW.to_vec())
    );
    assert!(
        started.elapsed() < 2 * SLOW_FOR,
        "requests ran one at a time"
    );
    assert_eq!(pool.status().idle, 3);
}

#[tokio::test(start_paused = true)]
async fn acquire_waits_until_a_worker_is_free() {
    let fake = Arc::new(FakeBackend::default());
    let pool = start(&fake, config(1)).await;
    let lease = pool.acquire().await.unwrap();
    let id = lease.id();
    // Shedding is the caller's own deadline.
    assert!(
        timeout(Duration::from_millis(50), pool.acquire())
            .await
            .is_err()
    );
    let (waiter, ()) = tokio::join!(pool.acquire(), async {
        sleep(Duration::from_millis(10)).await;
        drop(lease);
    });
    assert_eq!(waiter.unwrap().id(), id);
}

#[tokio::test(start_paused = true)]
async fn acquire_is_fifo() {
    let fake = Arc::new(FakeBackend::default());
    let pool = Arc::new(start(&fake, config(1)).await);
    let lease = pool.acquire().await.unwrap();
    let order = Arc::new(Mutex::new(Vec::new()));
    let mut waiters = Vec::new();
    for index in 0..3 {
        let (pool, order) = (Arc::clone(&pool), Arc::clone(&order));
        waiters.push(tokio::spawn(async move {
            let lease = pool.acquire().await.unwrap();
            lock(&order).push(index);
            sleep(Duration::from_millis(1)).await;
            drop(lease);
        }));
        // Lets each waiter queue before the next one.
        sleep(Duration::from_millis(1)).await;
    }
    drop(lease);
    for waiter in waiters {
        waiter.await.unwrap();
    }
    assert_eq!(*lock(&order), [0, 1, 2]);
}

#[tokio::test(start_paused = true)]
async fn a_cancelled_acquire_holds_no_permit() {
    let fake = Arc::new(FakeBackend::default());
    let pool = start(&fake, config(1)).await;
    let lease = pool.acquire().await.unwrap();
    assert!(
        timeout(Duration::from_millis(10), pool.acquire())
            .await
            .is_err()
    );
    drop(lease);
    assert!(timeout(Duration::ZERO, pool.acquire()).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn failed_workers_are_retired_and_replaced() {
    let fake = Arc::new(FakeBackend::default());
    let pool = start(&fake, config(1)).await;
    let mut lease = pool.acquire().await.unwrap();
    let id = lease.id();
    assert!(matches!(
        lease.exchange(CRASH.to_vec()).await,
        Err(PoolError::Worker(_))
    ));
    drop(lease);
    eventually(|| pool.status().is_full() && !pool.workers().contains(&id)).await;
    // The request may have caused the crash, so it is not counted.
    assert_eq!(pool.status().recent_failures, 0);
    assert_eq!(fake.reaped.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn rejected_responses_retire_the_worker() {
    let fake = Arc::new(FakeBackend::default());
    let pool = start(&fake, config(1)).await;
    let mut lease = pool.acquire().await.unwrap();
    let id = lease.id();
    assert_eq!(lease.exchange(b"x".to_vec()).await.unwrap(), b"x");
    lease.fail();
    eventually(|| pool.status().is_full() && pool.workers() != [id]).await;
    assert_eq!(pool.status().recent_failures, 0);
}

#[tokio::test(start_paused = true)]
async fn killed_workers_are_replaced_without_counting_as_failures() {
    let fake = Arc::new(FakeBackend::default());
    let pool = start(&fake, config(1)).await;
    let idle = pool.workers()[0];
    pool.kill(idle).unwrap();
    assert!(matches!(pool.kill(idle), Err(PoolError::UnknownWorker)));
    eventually(|| pool.status().is_full()).await;

    let mut lease = pool.acquire().await.unwrap();
    let busy = lease.id();
    pool.kill(busy).unwrap();
    // A kill waits for the lease, which keeps working until it ends.
    assert_eq!(lease.exchange(b"x".to_vec()).await.unwrap(), b"x");
    drop(lease);
    eventually(|| pool.status().is_full() && !pool.workers().contains(&busy)).await;
    assert_eq!(pool.status().recent_failures, 0);
    assert_eq!(fake.reaped.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn retired_leases_never_serve_another_request() {
    let fake = Arc::new(FakeBackend::default());
    let pool = start(&fake, config(1)).await;
    let mut lease = pool.acquire().await.unwrap();
    let used = lease.id();
    assert_eq!(lease.exchange(b"x".to_vec()).await.unwrap(), b"x");
    lease.retire();
    let next = pool.acquire().await.unwrap();
    assert_ne!(next.id(), used);
    assert_eq!(pool.status().recent_failures, 0);
}

#[tokio::test(start_paused = true)]
async fn a_cancelled_exchange_drains_before_reuse() {
    let fake = Arc::new(FakeBackend::default());
    let pool = start(&fake, config(1)).await;
    let id = pool.workers()[0];
    let started = Instant::now();
    assert!(
        timeout(Duration::from_millis(10), pool.exchange(SLOW.to_vec()))
            .await
            .is_err()
    );
    let status = pool.status();
    assert_eq!((status.idle, status.draining), (0, 1));
    assert!(status.is_full());
    // `acquire` waits for the drain, then gets the same worker back.
    let lease = pool.acquire().await.unwrap();
    assert!(started.elapsed() >= SLOW_FOR);
    assert_eq!(lease.id(), id);
    assert_eq!(pool.status().recent_failures, 0);
}

#[tokio::test(start_paused = true)]
async fn a_failed_drain_retires_without_counting() {
    let fake = Arc::new(FakeBackend::default());
    let pool = start(&fake, config(1)).await;
    let id = pool.workers()[0];
    assert!(
        timeout(Duration::from_millis(10), pool.exchange(HANG.to_vec()))
            .await
            .is_err()
    );
    eventually(|| pool.status().is_full() && !pool.workers().contains(&id)).await;
    assert_eq!(pool.status().recent_failures, 0);
}

#[tokio::test(start_paused = true)]
async fn kill_while_draining_does_not_wait() {
    let fake = Arc::new(FakeBackend::default());
    let pool = start(&fake, config(1)).await;
    let id = pool.workers()[0];
    let started = Instant::now();
    assert!(
        timeout(Duration::from_millis(10), pool.exchange(HANG.to_vec()))
            .await
            .is_err()
    );
    pool.kill(id).unwrap();
    eventually(|| pool.status().is_full() && !pool.workers().contains(&id)).await;
    assert!(
        started.elapsed() < REQUEST_TIMEOUT,
        "kill waited for the leftover"
    );
    assert_eq!(pool.status().recent_failures, 0);
}

#[tokio::test(start_paused = true)]
async fn a_lease_dropped_outside_the_runtime_cleans_up() {
    let fake = Arc::new(FakeBackend::default());
    let pool = start(&fake, config(1)).await;
    let lease = pool.acquire().await.unwrap();
    let id = lease.id();
    std::thread::spawn(move || lease.retire()).join().unwrap();
    eventually(|| pool.status().is_full() && !pool.workers().contains(&id)).await;
    assert_eq!(fake.reaped.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn shutdown_reaps_idle_and_released_workers() {
    let fake = Arc::new(FakeBackend::default());
    let pool = start(&fake, config(2)).await;
    let mut lease = pool.acquire().await.unwrap();
    pool.shutdown().await;
    assert_eq!(fake.reaped.load(Ordering::SeqCst), 1);
    // A lease held through shutdown keeps working and keeps the backend running; its worker
    // is killed when it ends, and the last reference to the backend goes with it.
    assert!(!fake.shut_down.load(Ordering::SeqCst));
    assert_eq!(lease.exchange(b"x".to_vec()).await.unwrap(), b"x");
    drop(lease);
    eventually(|| Arc::strong_count(&fake) == 1).await;
    assert_eq!(fake.reaped.load(Ordering::SeqCst), 2);
    assert_eq!(fake.kill_failures.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn dropping_the_pool_reaps_idle_workers_before_the_backend() {
    let fake = Arc::new(FakeBackend::default());
    drop(start(&fake, config(2)).await);
    eventually(|| Arc::strong_count(&fake) == 1).await;
    assert_eq!(fake.reaped.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn shutdown_stops_launches_and_drains() {
    let fake = Arc::new(FakeBackend::default());
    fake.hold_from.store(2, Ordering::SeqCst);
    let pool = start(&fake, config(2)).await;
    pool.acquire().await.unwrap().retire();
    eventually(|| fake.held.load(Ordering::SeqCst) == 1).await;
    assert!(
        timeout(Duration::from_millis(10), pool.exchange(HANG.to_vec()))
            .await
            .is_err()
    );
    assert_eq!(pool.status().draining, 1);
    let started = Instant::now();
    pool.shutdown().await;
    assert!(
        started.elapsed() < REQUEST_TIMEOUT,
        "shutdown waited for a task"
    );
    assert!(fake.shut_down.load(Ordering::SeqCst));
    assert_eq!(fake.spawned.load(Ordering::SeqCst), 2);
}

/// A one-shot pool with one slot on `fake`.
async fn one_shot(fake: &Arc<FakeBackend>) -> OneShotPool<Arc<FakeBackend>> {
    OneShotPool::from_pool(start(fake, config(1)).await)
}

#[tokio::test(start_paused = true)]
async fn one_shot_exchanges_never_reuse_a_worker() {
    let fake = Arc::new(FakeBackend::default());
    let pool = one_shot(&fake).await;
    for _ in 0..3 {
        assert_eq!(pool.exchange(b"x".to_vec()).await.unwrap(), b"x");
        eventually(|| pool.status().is_full()).await;
    }
    assert_eq!(fake.spawned.load(Ordering::SeqCst), 4);
    assert_eq!(fake.reaped.load(Ordering::SeqCst), 3);
    assert_eq!(pool.status().recent_failures, 0);
}

#[tokio::test(start_paused = true)]
async fn one_shot_failures_rejections_and_panics_retire_the_worker() {
    let fake = Arc::new(FakeBackend::default());
    let pool = Arc::new(one_shot(&fake).await);
    assert!(matches!(
        pool.exchange(CRASH.to_vec()).await,
        Err(PoolError::Worker(_))
    ));
    eventually(|| pool.status().is_full()).await;
    assert!(matches!(
        pool.exchange_checked(b"x".to_vec(), |_| false).await,
        Err(PoolError::Worker(ConnectionError::Protocol))
    ));
    eventually(|| pool.status().is_full()).await;
    assert_eq!(pool.status().recent_failures, 0);

    let panicking = Arc::clone(&pool);
    let panicked = tokio::spawn(async move {
        panicking
            .exchange_checked(b"x".to_vec(), |_| panic!("check panicked"))
            .await
    });
    assert!(panicked.await.is_err());
    eventually(|| pool.status().is_full()).await;
    assert_eq!(fake.reaped.load(Ordering::SeqCst), 3);

    // A request rejected before sending never reached the worker, so it stays.
    let spawned = fake.spawned.load(Ordering::SeqCst);
    assert!(matches!(
        pool.exchange(Vec::new()).await,
        Err(PoolError::Request(_))
    ));
    assert_eq!(fake.spawned.load(Ordering::SeqCst), spawned);
    assert_eq!(fake.reaped.load(Ordering::SeqCst), 3);
}

#[tokio::test(start_paused = true)]
async fn a_cancelled_one_shot_exchange_retires() {
    let fake = Arc::new(FakeBackend::default());
    let pool = one_shot(&fake).await;
    assert!(
        timeout(Duration::from_millis(10), pool.exchange(SLOW.to_vec()))
            .await
            .is_err()
    );
    // The worker never returns to `Idle`: it is killed and replaced.
    eventually(|| fake.reaped.load(Ordering::SeqCst) == 1 && pool.status().is_full()).await;
    assert_eq!(fake.spawned.load(Ordering::SeqCst), 2);
    assert_eq!(pool.status().recent_failures, 0);
}

#[tokio::test(start_paused = true)]
async fn staggered_retirements_launch_concurrently() {
    let fake = Arc::new(FakeBackend::default());
    fake.hold_from.store(3, Ordering::SeqCst);
    let pool = start(&fake, config(3)).await;
    let mut leases = Vec::new();
    for _ in 0..3 {
        leases.push(pool.acquire().await.unwrap());
    }
    for lease in leases {
        lease.retire();
        sleep(Duration::from_millis(10)).await;
    }
    // Every replacement is held, so all three only overlap if none waits for another.
    eventually(|| fake.peak_held.load(Ordering::SeqCst) == 3).await;
    fake.hold.store(false, Ordering::SeqCst);
    eventually(|| pool.status().is_full()).await;
}

#[tokio::test(start_paused = true)]
async fn initial_workers_launch_concurrently() {
    let fake = Arc::new(FakeBackend::default());
    *lock(&fake.spawn_delay) = Duration::from_millis(100);
    let started = Instant::now();
    let pool = start(&fake, config(3)).await;
    assert!(pool.status().is_full());
    assert!(
        started.elapsed() < Duration::from_millis(200),
        "launches ran one at a time"
    );
}

#[tokio::test(start_paused = true)]
async fn idle_exits_are_found_by_the_health_check() {
    let fake = Arc::new(FakeBackend::default());
    let pool = start(&fake, config(2)).await;
    lock(&fake.alive)[1].store(false, Ordering::SeqCst);
    eventually(|| fake.spawned.load(Ordering::SeqCst) == 3 && pool.status().is_full()).await;
    assert_eq!(pool.status().recent_failures, 1);
}

#[tokio::test(start_paused = true)]
async fn replacement_launch_failures_back_off_and_retry() {
    let fake = Arc::new(FakeBackend::default());
    let pool = start(&fake, config(1)).await;
    fake.failing_spawns.store(2, Ordering::SeqCst);
    pool.acquire().await.unwrap().fail();
    eventually(|| pool.status().is_full()).await;
    // Only the two failed launches count, not the rejected response.
    assert_eq!(pool.status().recent_failures, 2);
}

#[tokio::test(start_paused = true)]
async fn healthy_retirements_skip_the_failure_backoff() {
    let fake = Arc::new(FakeBackend::default());
    let mut config = config(2);
    config.restart.initial_backoff = Duration::from_secs(10);
    config.restart.max_backoff = Duration::from_secs(10);
    let pool = start(&fake, config).await;
    let healthy = pool.acquire().await.unwrap();
    // The other worker exits while idle, which counts and backs off.
    lock(&fake.alive)[1].store(false, Ordering::SeqCst);
    eventually(|| pool.status().starting == 1).await;
    healthy.retire();
    eventually(|| fake.spawned.load(Ordering::SeqCst) == 3).await;
    let started = Instant::now();
    assert!(!pool.status().is_full());
    eventually(|| pool.status().is_full()).await;
    // The failed slot waits out its backoff of at least half the ceiling.
    assert!(started.elapsed() >= Duration::from_secs(4));
}

#[tokio::test(start_paused = true)]
async fn workers_being_reaped_are_no_longer_running() {
    let fake = Arc::new(FakeBackend::default());
    fake.hold_kills.store(true, Ordering::SeqCst);
    let pool = start(&fake, config(1)).await;
    let id = pool.workers()[0];
    pool.kill(id).unwrap();
    eventually(|| fake.killing.load(Ordering::SeqCst) == 1).await;
    assert!(matches!(pool.kill(id), Err(PoolError::UnknownWorker)));
    assert!(pool.workers().is_empty());
    let status = pool.status();
    assert_eq!((status.idle, status.busy, status.draining), (0, 0, 0));
    assert_eq!(status.starting, 1);
    assert!(!status.is_full());
    fake.hold_kills.store(false, Ordering::SeqCst);
    eventually(|| pool.status().is_full()).await;
    assert_eq!(fake.reaped.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn start_fails_cleanly_on_invalid_configuration_or_launch() {
    let fake = Arc::new(FakeBackend::default());
    for config in [
        config(0),
        config(MAX_POOL_SIZE + 1),
        PoolConfig {
            health_interval: Duration::ZERO,
            ..config(1)
        },
        PoolConfig {
            output_capacity: 0,
            ..config(1)
        },
        PoolConfig {
            output_capacity: usize::MAX,
            ..config(1)
        },
        PoolConfig {
            restart: RestartPolicy {
                max_failures: 0,
                ..RestartPolicy::default()
            },
            ..config(1)
        },
        // Valid on their own, but they overflow a deadline.
        PoolConfig {
            health_interval: Duration::MAX,
            ..config(1)
        },
        PoolConfig {
            restart: RestartPolicy {
                max_backoff: Duration::MAX,
                ..RestartPolicy::default()
            },
            ..config(1)
        },
    ] {
        assert!(matches!(
            Pool::new(Arc::clone(&fake), config, unexpected_fatal).await,
            Err(PoolError::InvalidConfig(_))
        ));
    }
    assert_eq!(fake.attempts.load(Ordering::SeqCst), 0);

    // Two launches succeed, the third fails: both started workers are reaped.
    *lock(&fake.failing_slot) = Some(2);
    assert!(matches!(
        Pool::new(Arc::clone(&fake), config(3), unexpected_fatal).await,
        Err(PoolError::Launch(_))
    ));
    assert_eq!(fake.reaped.load(Ordering::SeqCst), 2);
    assert!(fake.shut_down.swap(false, Ordering::SeqCst));
    *lock(&fake.failing_slot) = None;

    let mut rejecting = config(1);
    rejecting.ready = |ready| ready == b"other";
    assert!(matches!(
        Pool::new(Arc::clone(&fake), rejecting, unexpected_fatal).await,
        Err(PoolError::Launch(_))
    ));
    assert_eq!(fake.reaped.load(Ordering::SeqCst), 3);

    // A worker that cannot be reaped during start fails the start instead of the enclave.
    fake.failing_kills.store(true, Ordering::SeqCst);
    assert!(matches!(
        Pool::new(Arc::clone(&fake), rejecting, unexpected_fatal).await,
        Err(PoolError::Launcher(_))
    ));
}

static LAUNCHER_DIED: AtomicBool = AtomicBool::new(false);

/// Records a launcher failure, then parks as an exiting enclave would.
fn launcher_fatal(error: PoolError) -> ! {
    assert!(matches!(error, PoolError::Launcher(_)), "{error}");
    LAUNCHER_DIED.store(true, Ordering::SeqCst);
    park_forever()
}

#[test]
fn a_dead_launcher_is_fatal_while_workers_idle() {
    run_leaked(async {
        let fake = Arc::new(FakeBackend::default());
        let pool = Pool::new(Arc::clone(&fake), config(1), launcher_fatal)
            .await
            .unwrap();
        fake.launcher_dead.store(true, Ordering::SeqCst);
        eventually(|| LAUNCHER_DIED.load(Ordering::SeqCst)).await;
        // A parked fatal handler holds a runtime thread; never shut the pool down.
        std::mem::forget(pool);
    });
}

static HELD_LAUNCHER_DIED: AtomicBool = AtomicBool::new(false);

/// Records a launcher failure during a held launch, then parks.
fn held_launcher_fatal(error: PoolError) -> ! {
    assert!(matches!(error, PoolError::Launcher(_)), "{error}");
    HELD_LAUNCHER_DIED.store(true, Ordering::SeqCst);
    park_forever()
}

#[test]
fn a_dead_launcher_is_fatal_while_a_replacement_hangs() {
    run_leaked(async {
        let fake = Arc::new(FakeBackend::default());
        fake.hold_from.store(2, Ordering::SeqCst);
        let pool = Pool::new(Arc::clone(&fake), config(2), held_launcher_fatal)
            .await
            .unwrap();
        pool.acquire().await.unwrap().retire();
        eventually(|| fake.held.load(Ordering::SeqCst) == 1).await;
        fake.launcher_dead.store(true, Ordering::SeqCst);
        eventually(|| HELD_LAUNCHER_DIED.load(Ordering::SeqCst)).await;
        std::mem::forget(pool);
    });
}

static SHUTDOWN_FATAL: AtomicBool = AtomicBool::new(false);

/// Records any fatal error during shutdown, then parks.
fn shutdown_fatal(_: PoolError) -> ! {
    SHUTDOWN_FATAL.store(true, Ordering::SeqCst);
    park_forever()
}

#[test]
fn a_failed_reap_during_shutdown_is_not_fatal() {
    run_leaked(async {
        let fake = Arc::new(FakeBackend::default());
        fake.hold_kills.store(true, Ordering::SeqCst);
        let pool = Pool::new(Arc::clone(&fake), config(2), shutdown_fatal)
            .await
            .unwrap();
        pool.acquire().await.unwrap().retire();
        eventually(|| fake.killing.load(Ordering::SeqCst) == 1).await;
        fake.failing_kills.store(true, Ordering::SeqCst);
        let shutdown = tokio::spawn(pool.shutdown());
        // Shutdown has begun once its own kill of the idle worker waits too.
        eventually(|| fake.killing.load(Ordering::SeqCst) == 2).await;
        fake.hold_kills.store(false, Ordering::SeqCst);
        shutdown.await.unwrap();
        assert_eq!(fake.kill_failures.load(Ordering::SeqCst), 2);
        sleep(Duration::from_millis(20)).await;
        assert!(!SHUTDOWN_FATAL.load(Ordering::SeqCst));
    });
}

static CRASH_LOOP: AtomicUsize = AtomicUsize::new(0);

/// Records the crash-loop failure count, then parks.
fn crash_loop_fatal(error: PoolError) -> ! {
    let PoolError::CrashLoop { failures } = error else {
        panic!("unexpected fatal pool error: {error}");
    };
    CRASH_LOOP.store(failures, Ordering::SeqCst);
    park_forever()
}

#[test]
fn a_crash_loop_is_fatal() {
    run_leaked(async {
        let fake = Arc::new(FakeBackend::default());
        let mut config = config(1);
        config.restart.max_failures = 2;
        let pool = Pool::new(Arc::clone(&fake), config, crash_loop_fatal)
            .await
            .unwrap();
        // Each worker exits while idle; the third exit pushes the window over the limit.
        for launched in 1..=3 {
            eventually(|| lock(&fake.alive).len() == launched).await;
            lock(&fake.alive)[launched - 1].store(false, Ordering::SeqCst);
        }
        eventually(|| CRASH_LOOP.load(Ordering::SeqCst) == 3).await;
        std::mem::forget(pool);
    });
}

static REQUEST_FATAL: AtomicBool = AtomicBool::new(false);

fn request_fatal(_: PoolError) -> ! {
    REQUEST_FATAL.store(true, Ordering::SeqCst);
    park_forever()
}

#[test]
fn request_failures_never_trigger_the_crash_loop() {
    run_leaked(async {
        let fake = Arc::new(FakeBackend::default());
        let mut config = config(1);
        config.restart.max_failures = 2;
        let pool = Pool::new(Arc::clone(&fake), config, request_fatal)
            .await
            .unwrap();
        for _ in 0..5 {
            let mut lease = pool.acquire().await.unwrap();
            assert!(matches!(
                lease.exchange(CRASH.to_vec()).await,
                Err(PoolError::Worker(_))
            ));
            drop(lease);
            eventually(|| pool.status().is_full()).await;
            pool.acquire().await.unwrap().fail();
            eventually(|| pool.status().is_full()).await;
        }
        assert_eq!(pool.status().recent_failures, 0);
        let pool = OneShotPool::from_pool(pool);
        for _ in 0..5 {
            assert!(matches!(
                pool.exchange(CRASH.to_vec()).await,
                Err(PoolError::Worker(_))
            ));
            eventually(|| pool.status().is_full()).await;
            assert!(matches!(
                pool.exchange_checked(b"x".to_vec(), |_| false).await,
                Err(PoolError::Worker(ConnectionError::Protocol))
            ));
            eventually(|| pool.status().is_full()).await;
        }
        assert_eq!(pool.status().recent_failures, 0);
        assert!(!REQUEST_FATAL.load(Ordering::SeqCst));
        std::mem::forget(pool);
    });
}

static ONE_SHOT_LAUNCH_FATAL: AtomicUsize = AtomicUsize::new(0);

fn one_shot_launch_fatal(error: PoolError) -> ! {
    let PoolError::CrashLoop { failures } = error else {
        panic!("unexpected fatal pool error: {error}");
    };
    ONE_SHOT_LAUNCH_FATAL.store(failures, Ordering::SeqCst);
    park_forever()
}

#[test]
fn one_shot_launch_failures_still_trigger_the_crash_loop() {
    run_leaked(async {
        let fake = Arc::new(FakeBackend::default());
        let mut config = config(1);
        config.restart.max_failures = 2;
        let pool = OneShotPool::from_pool(
            Pool::new(Arc::clone(&fake), config, one_shot_launch_fatal)
                .await
                .unwrap(),
        );
        fake.failing_spawns.store(usize::MAX, Ordering::SeqCst);
        // A healthy exchange retires its worker; every replacement then fails to launch.
        assert_eq!(pool.exchange(b"x".to_vec()).await.unwrap(), b"x");
        eventually(|| ONE_SHOT_LAUNCH_FATAL.load(Ordering::SeqCst) == 3).await;
        std::mem::forget(pool);
    });
}

#[test]
fn the_default_readiness_check_accepts_only_the_default_frame() {
    let ready = PoolConfig::default().ready;
    assert!(ready(DEFAULT_READY_FRAME));
    assert!(!ready(b""));
    assert!(!ready(b"ready\n"));
}

#[test]
fn backoff_grows_with_recent_failures_up_to_its_ceiling() {
    let policy = RestartPolicy::default();
    assert_eq!(policy.delay(0), Duration::ZERO);
    for failures in [1, 2, 5, 20, usize::MAX] {
        let ceiling = policy
            .initial_backoff
            .saturating_mul(1 << (failures - 1).min(16))
            .min(policy.max_backoff);
        let delay = policy.delay(failures);
        assert!(
            delay >= ceiling / 2 && delay <= ceiling,
            "{failures}: {delay:?}"
        );
    }
    // Jitter never overflows, even for a ceiling no validated pool allows.
    let huge = RestartPolicy {
        initial_backoff: Duration::MAX,
        max_backoff: Duration::MAX,
        ..policy
    };
    assert!(huge.delay(3) >= Duration::MAX / 2);
}
