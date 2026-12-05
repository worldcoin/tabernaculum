//! The pool's state machine, generic over the backend that starts workers so tests can fake it.
//!
//! State lives in a `std` mutex held only for short sections and never across an `.await`.
//! Waiting uses tokio: a FIFO semaphore with one permit per idle slot, a `Notify` that wakes the
//! supervisor, and a `watch` channel that signals shutdown to every background task.

use std::{
    collections::VecDeque,
    future::Future,
    io,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use tokio::{
    runtime::Handle,
    sync::{Notify, Semaphore, mpsc, oneshot, watch},
    time::{Instant, MissedTickBehavior},
};

use super::{PoolConfig, PoolError, PoolStatus, WorkerId};
use crate::ConnectionError;

/// Longest `Pool::shutdown` waits for background tasks before closing the backend.
const SHUTDOWN_WAIT: Duration = Duration::from_secs(10);

/// One launched worker as the pool sees it.
/// Internal to `pool`: `core` is private, so only this crate's pool code can implement it.
pub trait Endpoint: Send + 'static {
    /// Sends one request and waits for its response; cancel-safe.
    fn exchange(
        &mut self,
        request: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, ConnectionError>> + Send;
    /// Waits for a dropped exchange to finish; cancel-safe.
    fn idle(&mut self) -> impl Future<Output = Result<(), ConnectionError>> + Send;
    /// True while a dropped exchange still owns the connection.
    fn in_flight(&self) -> bool;
    /// The error that ended the connection, if any.
    fn failure(&self) -> Option<&ConnectionError>;
    /// Ends the connection with `error` unless it already failed.
    fn close(&mut self, error: ConnectionError);
    /// False once the worker exited, or sent bytes while idle.
    fn is_alive(&mut self) -> bool;
}

/// Starts and reaps workers; the launcher process in production.
/// Internal to `pool`: `core` is private, so only this crate's pool code can implement it.
pub trait Backend: Send + Sync + 'static {
    /// The handle to one running worker.
    type Worker: Endpoint;
    /// Starts the worker `id` in its slot and returns it with its readiness frame.
    fn spawn(
        &self,
        id: WorkerId,
    ) -> impl Future<Output = Result<(Self::Worker, Vec<u8>), PoolError>> + Send;
    /// Terminates and reaps the worker. An error means reaping is no longer possible.
    fn kill(&self, worker: Self::Worker) -> impl Future<Output = Result<(), PoolError>> + Send;
    /// False once workers can no longer be started or reaped; never waits.
    fn is_alive(&self) -> bool;
    /// Stops the backend for good and waits until it has reaped every worker. Dropping the
    /// backend must stop it too.
    fn shutdown(&self) -> impl Future<Output = ()> + Send;
}

enum SlotState<W> {
    /// `kill` marks a worker whose permit was already granted to an acquirer.
    Idle {
        worker: W,
        kill: bool,
    },
    /// `kill` retires the worker when its lease ends.
    Busy {
        kill: bool,
    },
    /// A dropped lease left an exchange in flight; the drain task owns the worker. `kill` is
    /// taken by `Pool::kill`.
    Draining {
        kill: Option<oneshot::Sender<()>>,
    },
    /// Taken out and being reaped; no longer a running worker.
    Retiring,
    Starting,
}

struct Slot<W> {
    /// The current or most recent worker's generation.
    generation: u64,
    state: SlotState<W>,
}

/// A slot waiting for a replacement launch.
struct Pending {
    slot: usize,
    /// Now for a healthy retirement; the failure backoff otherwise.
    at: Instant,
}

struct State<W> {
    slots: Vec<Slot<W>>,
    /// Slots waiting for a replacement, oldest first.
    pending: VecDeque<Pending>,
    failures: VecDeque<Instant>,
    /// Earliest launch after a failure; only moves forward.
    backoff_until: Instant,
    next_generation: u64,
    shutdown: bool,
}

impl<W> State<W> {
    /// Takes the first idle worker and marks its slot busy. The caller holds its permit.
    fn take_idle(&mut self) -> Option<(WorkerId, W)> {
        let (slot, entry) = self
            .slots
            .iter_mut()
            .enumerate()
            .find(|(_, entry)| matches!(entry.state, SlotState::Idle { .. }))?;
        let SlotState::Idle { worker, kill } =
            std::mem::replace(&mut entry.state, SlotState::Busy { kill: false })
        else {
            unreachable!("found an idle slot");
        };
        entry.state = SlotState::Busy { kill };
        let id = WorkerId {
            slot,
            generation: entry.generation,
        };
        Some((id, worker))
    }
}

enum Retirement {
    Failed(ConnectionError),
    /// A one-shot worker failed after it took its request; the request, not the worker, may be
    /// the cause, so this is not counted toward the crash-loop limit.
    Delivered(ConnectionError),
    Killed,
}

/// Pool state and logic, shared by the pool, its leases and its background tasks.
struct Core<B: Backend> {
    backend: B,
    config: PoolConfig,
    on_fatal: fn(PoolError) -> !,
    /// Spawns cleanup from `Lease::drop`, which can run on any thread.
    runtime: Handle,
    state: Mutex<State<B::Worker>>,
    /// One permit per `Idle` slot, minus permits granted to acquirers not yet holding the lock.
    idle: Semaphore,
    /// Wakes the supervisor for replacements; every waker uses `notify_one`.
    wake: Notify,
    /// Turns `true` once at shutdown; background tasks stop on it.
    shutdown: watch::Sender<bool>,
    /// Cloned into every background task; `None` after shutdown, so the receiver learns when
    /// the last task ended.
    task_guard: Mutex<Option<mpsc::Sender<()>>>,
}

/// Locks `mutex`, ignoring poisoning.
pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // State updates never panic midway, so a poisoned state is still consistent.
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl<B: Backend> Core<B> {
    /// Runs `task` on the pool's runtime, holding a task guard while it runs.
    fn spawn_task(&self, task: impl Future<Output = ()> + Send + 'static) {
        let guard = lock(&self.task_guard).clone();
        self.runtime.spawn(async move {
            let _guard = guard;
            task.await;
        });
    }

    /// Reserves the next generation for `slot`, so a backend can tag the worker from its start.
    fn next_id(&self, slot: usize) -> WorkerId {
        let mut state = lock(&self.state);
        let generation = state.next_generation;
        state.next_generation += 1;
        state.slots[slot].generation = generation;
        WorkerId { slot, generation }
    }

    /// Launches into a slot already marked `Starting`.
    async fn launch(self: &Arc<Self>, slot: usize) -> Result<WorkerId, PoolError> {
        let id = self.next_id(slot);
        let mut shutdown = self.shutdown.subscribe();
        let spawned = tokio::select! {
            spawned = self.backend.spawn(id) => spawned,
            // A started worker is reaped by the backend's shutdown.
            _ = shutdown.wait_for(|down| *down) => return Err(PoolError::ShutDown),
        };
        let (worker, ready) = spawned?;
        if !(self.config.ready)(&ready) {
            // A failed kill is returned like any launcher failure, so a failing start reports it.
            self.backend.kill(worker).await?;
            return Err(PoolError::Launch("rejected readiness frame".into()));
        }
        let rejected = {
            let mut state = lock(&self.state);
            if state.shutdown {
                Some(worker)
            } else {
                state.slots[slot].state = SlotState::Idle {
                    worker,
                    kill: false,
                };
                None
            }
        };
        if let Some(worker) = rejected {
            self.reap(worker).await;
            return Err(PoolError::ShutDown);
        }
        self.idle.add_permits(1);
        Ok(id)
    }

    /// Kills a worker through the backend; failing to reap is fatal unless shutting down.
    async fn reap(&self, worker: B::Worker) {
        if let Err(error) = self.backend.kill(worker).await {
            tracing::error!(dependency = "worker_launcher", %error, "pooled worker could not be reaped");
            // A shutting-down pool closes the backend next, which ends every worker anyway.
            if !lock(&self.state).shutdown {
                (self.on_fatal)(error);
            }
        }
    }

    /// Waits for an idle worker in arrival order and leases it.
    async fn acquire(self: &Arc<Self>) -> Result<Lease<B>, PoolError> {
        // Cancel-safe: a dropped acquire gives up its place and holds no permit.
        self.idle
            .acquire()
            .await
            .map_err(|_| PoolError::ShutDown)?
            .forget();
        let mut state = lock(&self.state);
        // Shutdown may have taken every idle worker between the permit and the lock.
        if state.shutdown {
            return Err(PoolError::ShutDown);
        }
        let (id, worker) = state.take_idle().expect("a permit stands for an idle slot");
        Ok(Lease {
            core: Arc::clone(self),
            id,
            worker: Some(worker),
            one_shot: false,
            delivered: false,
        })
    }

    /// Returns a lease's worker: to `Idle`, to a drain task, or to retirement. A one-shot
    /// lease always retires, also after a cancelled exchange.
    fn release(self: &Arc<Self>, id: WorkerId, worker: B::Worker, one_shot: bool, delivered: bool) {
        if let Some(error) = worker.failure().cloned() {
            let reason = if delivered {
                Retirement::Delivered(error)
            } else {
                Retirement::Failed(error)
            };
            return self.retire(id, worker, reason);
        }
        if one_shot {
            return self.retire(id, worker, Retirement::Killed);
        }
        let mut state = lock(&self.state);
        let shutdown = state.shutdown;
        let entry = &mut state.slots[id.slot];
        if shutdown || matches!(entry.state, SlotState::Busy { kill: true }) {
            drop(state);
            return self.retire(id, worker, Retirement::Killed);
        }
        if worker.in_flight() {
            let (kill, killed) = oneshot::channel();
            entry.state = SlotState::Draining { kill: Some(kill) };
            drop(state);
            let core = Arc::clone(self);
            self.spawn_task(async move { core.drain(id, worker, killed).await });
            return;
        }
        entry.state = SlotState::Idle {
            worker,
            kill: false,
        };
        drop(state);
        self.idle.add_permits(1);
    }

    /// Waits for a dropped exchange so the worker returns to `Idle` only once it is free.
    async fn drain(
        self: Arc<Self>,
        id: WorkerId,
        mut worker: B::Worker,
        mut killed: oneshot::Receiver<()>,
    ) {
        let mut shutdown = self.shutdown.subscribe();
        let settled = tokio::select! {
            biased;
            _ = &mut killed => None,
            _ = shutdown.wait_for(|down| *down) => None,
            settled = worker.idle() => Some(settled),
        };
        match settled {
            Some(Ok(())) => {
                let mut state = lock(&self.state);
                let shutdown = state.shutdown;
                let entry = &mut state.slots[id.slot];
                // `Pool::kill` takes the sender; a taken sender means a kill raced the settle.
                let kill_requested = matches!(entry.state, SlotState::Draining { kill: None });
                if kill_requested || shutdown {
                    drop(state);
                    self.retire(id, worker, Retirement::Killed);
                } else {
                    entry.state = SlotState::Idle {
                        worker,
                        kill: false,
                    };
                    drop(state);
                    self.idle.add_permits(1);
                }
            }
            Some(Err(error)) => {
                tracing::warn!(dependency = "worker", worker = %id, %error, "drained pooled exchange failed");
                self.retire(id, worker, Retirement::Failed(error));
            }
            None => self.retire(id, worker, Retirement::Killed),
        }
    }

    /// Marks the slot `Retiring` and reaps the worker on a task, then schedules a replacement.
    fn retire(self: &Arc<Self>, id: WorkerId, worker: B::Worker, reason: Retirement) {
        match &reason {
            Retirement::Failed(error) => {
                tracing::error!(dependency = "worker", worker = %id, %error, "pooled worker failed; retiring");
            }
            Retirement::Delivered(error) => {
                tracing::warn!(dependency = "worker", worker = %id, %error, "one-shot worker failed after its request; retiring");
            }
            Retirement::Killed => {}
        }
        lock(&self.state).slots[id.slot].state = SlotState::Retiring;
        let core = Arc::clone(self);
        self.spawn_task(async move { core.finish_retire(id, worker, reason).await });
    }

    /// Reaps the worker, counts a failure, and queues the slot for a replacement.
    async fn finish_retire(self: Arc<Self>, id: WorkerId, worker: B::Worker, reason: Retirement) {
        self.reap(worker).await;
        let failures = {
            let mut state = lock(&self.state);
            // A worker taken out at shutdown is not a failure to count or a slot to refill.
            if state.shutdown {
                return;
            }
            let failures =
                matches!(reason, Retirement::Failed(_)).then(|| self.record_failure(&mut state));
            // A healthy retirement is replaced at once, even while failures back off.
            let at = if failures.is_some() {
                state.backoff_until
            } else {
                Instant::now()
            };
            state.slots[id.slot].state = SlotState::Starting;
            state.pending.push_back(Pending { slot: id.slot, at });
            failures
        };
        self.wake.notify_one();
        if let Some(failures) =
            failures.filter(|&failures| failures > self.config.restart.max_failures)
        {
            self.crash_loop(failures);
        }
    }

    /// Counts a failure, delays the next replacement, and returns the failures in the window.
    fn record_failure(&self, state: &mut State<B::Worker>) -> usize {
        let now = Instant::now();
        let window = self.config.restart.window;
        state.failures.push_back(now);
        while state
            .failures
            .front()
            .is_some_and(|&at| now.duration_since(at) > window)
        {
            state.failures.pop_front();
        }
        let failures = state.failures.len();
        // Jitter may draw a shorter delay than an earlier failure did.
        state.backoff_until = state
            .backoff_until
            .max(now + self.config.restart.delay(failures));
        failures
    }

    /// Ends the enclave once failures exceed the crash-loop limit.
    fn crash_loop(&self, failures: usize) -> ! {
        tracing::error!(dependency = "worker", failures, "pooled worker crash loop");
        (self.on_fatal)(PoolError::CrashLoop { failures });
    }

    /// Kills an idle or draining worker now, or a busy one when its lease ends.
    fn kill(self: &Arc<Self>, id: WorkerId) -> Result<(), PoolError> {
        let mut state = lock(&self.state);
        let entry = state
            .slots
            .get_mut(id.slot)
            .filter(|entry| entry.generation == id.generation)
            .ok_or(PoolError::UnknownWorker)?;
        match &mut entry.state {
            SlotState::Idle { kill, .. } => {
                // Every permit may already be promised to an acquirer; then that lease retires.
                let Ok(permit) = self.idle.try_acquire() else {
                    *kill = true;
                    return Ok(());
                };
                permit.forget();
                let SlotState::Idle { worker, .. } =
                    std::mem::replace(&mut entry.state, SlotState::Retiring)
                else {
                    unreachable!("matched an idle slot");
                };
                drop(state);
                self.retire(id, worker, Retirement::Killed);
            }
            SlotState::Busy { kill } => *kill = true,
            SlotState::Draining { kill } => {
                if let Some(kill) = kill.take() {
                    let _ = kill.send(());
                }
            }
            SlotState::Retiring | SlotState::Starting => return Err(PoolError::UnknownWorker),
        }
        Ok(())
    }

    /// IDs of the slots holding a running worker.
    fn workers(&self) -> Vec<WorkerId> {
        lock(&self.state)
            .slots
            .iter()
            .enumerate()
            .filter(|(_, slot)| {
                matches!(
                    slot.state,
                    SlotState::Idle { .. } | SlotState::Busy { .. } | SlotState::Draining { .. }
                )
            })
            .map(|(index, slot)| WorkerId {
                slot: index,
                generation: slot.generation,
            })
            .collect()
    }

    /// Counts slots by state, plus failures inside the restart window.
    fn status(&self) -> PoolStatus {
        let state = lock(&self.state);
        let count = |pred: fn(&SlotState<B::Worker>) -> bool| {
            state.slots.iter().filter(|slot| pred(&slot.state)).count()
        };
        let window = self.config.restart.window;
        PoolStatus {
            size: self.config.size,
            idle: count(|state| matches!(state, SlotState::Idle { .. })),
            busy: count(|state| matches!(state, SlotState::Busy { .. })),
            draining: count(|state| matches!(state, SlotState::Draining { .. })),
            // A slot being reaped is already on its way to a replacement.
            starting: count(|state| matches!(state, SlotState::Starting | SlotState::Retiring)),
            recent_failures: state
                .failures
                .iter()
                .filter(|at| at.elapsed() <= window)
                .count(),
        }
    }

    /// Ends the enclave if the backend died; retires idle workers that exited, while busy and
    /// draining ones report their own failure.
    fn check_alive(self: &Arc<Self>) {
        // A backend stopped by shutdown is not a failure.
        if !self.backend.is_alive() && !lock(&self.state).shutdown {
            let error = PoolError::Launcher("worker launcher exited".into());
            tracing::error!(dependency = "worker_launcher", %error, "worker launcher failed");
            (self.on_fatal)(error);
        }
        let mut dead = Vec::new();
        {
            let mut state = lock(&self.state);
            for (slot, entry) in state.slots.iter_mut().enumerate() {
                let SlotState::Idle { worker, .. } = &mut entry.state else {
                    continue;
                };
                if worker.is_alive() {
                    continue;
                }
                // A granted permit means an acquirer takes this worker; its exchange will fail.
                let Ok(permit) = self.idle.try_acquire() else {
                    continue;
                };
                permit.forget();
                let SlotState::Idle { worker, .. } =
                    std::mem::replace(&mut entry.state, SlotState::Retiring)
                else {
                    unreachable!("matched an idle slot");
                };
                let id = WorkerId {
                    slot,
                    generation: entry.generation,
                };
                dead.push((id, worker));
            }
        }
        for (id, worker) in dead {
            let error = io::Error::new(io::ErrorKind::BrokenPipe, "worker exited while idle");
            self.retire(
                id,
                worker,
                Retirement::Failed(ConnectionError::Transport(Arc::new(error))),
            );
        }
    }

    /// The next replacement launch, if any slot is pending.
    fn next_launch(&self) -> Option<Instant> {
        lock(&self.state)
            .pending
            .iter()
            .map(|pending| pending.at)
            .min()
    }

    /// Runs health checks and paced replacements until shutdown, never awaiting a launch.
    async fn supervise(self: Arc<Self>) {
        let mut shutdown = self.shutdown.subscribe();
        let period = self.config.health_interval;
        // The first check runs one interval after start, not at once.
        let mut health = tokio::time::interval_at(Instant::now() + period, period);
        health.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            let next = self.next_launch();
            let launch = async move {
                match next {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = shutdown.wait_for(|down| *down) => return,
                _ = health.tick() => self.check_alive(),
                () = launch => self.launch_pending(),
                // `notify_one` stores a permit when nobody waits, so no wake is lost.
                () = self.wake.notified() => {}
            }
        }
    }

    /// Starts one launch task per pending slot whose launch time has passed.
    fn launch_pending(self: &Arc<Self>) {
        let slots: Vec<_> = {
            let mut state = lock(&self.state);
            if state.shutdown {
                return;
            }
            let now = Instant::now();
            let (due, waiting) = state
                .pending
                .drain(..)
                .partition(|pending| pending.at <= now);
            state.pending = waiting;
            due.into_iter()
                .map(|pending: Pending| pending.slot)
                .collect()
        };
        for slot in slots {
            let core = Arc::clone(self);
            self.spawn_task(async move {
                if let Err(error) = core.launch(slot).await {
                    core.replacement_failed(slot, error);
                }
            });
        }
    }

    /// Requeues a slot whose replacement failed, behind the failure backoff.
    fn replacement_failed(&self, slot: usize, error: PoolError) {
        let mut state = lock(&self.state);
        if state.shutdown {
            return;
        }
        // Without a launcher no slot can be refilled or reaped.
        if let PoolError::Launcher(_) = error {
            drop(state);
            tracing::error!(dependency = "worker_launcher", %error, "worker launcher failed");
            (self.on_fatal)(error);
        }
        let failures = self.record_failure(&mut state);
        let at = state.backoff_until;
        state.pending.push_front(Pending { slot, at });
        drop(state);
        self.wake.notify_one();
        tracing::error!(dependency = "worker", slot, recent_failures = failures, %error, "pooled worker replacement failed");
        if failures > self.config.restart.max_failures {
            self.crash_loop(failures);
        }
    }

    /// Stops handing out workers and launching new ones; idempotent.
    fn begin_shutdown(&self) {
        lock(&self.state).shutdown = true;
        self.shutdown.send_replace(true);
        self.idle.close();
    }

    /// Shuts down and returns every idle worker; idempotent.
    fn close(&self) -> Vec<B::Worker> {
        self.begin_shutdown();
        lock(&self.state)
            .slots
            .iter_mut()
            .filter_map(|slot| {
                if !matches!(slot.state, SlotState::Idle { .. }) {
                    return None;
                }
                match std::mem::replace(&mut slot.state, SlotState::Retiring) {
                    SlotState::Idle { worker, .. } => Some(worker),
                    _ => unreachable!("matched an idle slot"),
                }
            })
            .collect()
    }
}

/// A fixed-capacity pool of sandboxed workers; callers use the [`crate::Pool`] alias.
pub struct Pool<B: Backend> {
    core: Arc<Core<B>>,
    /// Yields `None` once every background task has ended; taken by `shutdown`.
    tasks: Option<mpsc::Receiver<()>>,
}

impl<B: Backend> Pool<B> {
    /// The backend, for backend-specific methods such as captured output.
    pub(super) fn backend(&self) -> &B {
        &self.core.backend
    }
}

impl<B: Backend> Pool<B> {
    /// Fills every slot through `backend` concurrently, then starts the supervisor. Must run
    /// inside a tokio runtime with I/O and time enabled.
    pub(super) async fn new(
        backend: B,
        config: PoolConfig,
        on_fatal: fn(PoolError) -> !,
    ) -> Result<Self, PoolError> {
        config.validate()?;
        let (task_guard, tasks) = mpsc::channel(1);
        let core = Arc::new(Core {
            backend,
            config,
            on_fatal,
            runtime: Handle::current(),
            state: Mutex::new(State {
                slots: (0..config.size)
                    .map(|_| Slot {
                        generation: 0,
                        state: SlotState::Starting,
                    })
                    .collect(),
                pending: VecDeque::new(),
                failures: VecDeque::new(),
                backoff_until: Instant::now(),
                next_generation: 0,
                shutdown: false,
            }),
            idle: Semaphore::new(0),
            wake: Notify::new(),
            shutdown: watch::Sender::new(false),
            task_guard: Mutex::new(Some(task_guard)),
        });
        let pool = Self {
            core,
            tasks: Some(tasks),
        };
        // Readiness waits overlap, so boot takes one startup time rather than `size` of them.
        let mut launches = tokio::task::JoinSet::new();
        for slot in 0..config.size {
            let core = Arc::clone(&pool.core);
            launches.spawn(async move { core.launch(slot).await });
        }
        let mut failure = None;
        while let Some(launched) = launches.join_next().await {
            let launched =
                launched.unwrap_or_else(|error| std::panic::resume_unwind(error.into_panic()));
            if let Err(error) = launched
                && failure.is_none()
            {
                // Stops the other launches; the shutdown below reaps what already started.
                pool.core.begin_shutdown();
                failure = Some(error);
            }
        }
        if let Some(error) = failure {
            pool.shutdown().await;
            return Err(error);
        }
        let core = Arc::clone(&pool.core);
        pool.core.spawn_task(core.supervise());
        Ok(pool)
    }

    /// Waits for an idle worker, in arrival order. There is no built-in timeout: bound the wait
    /// with the caller's own deadline.
    ///
    /// # Cancel safety
    /// Dropping this future gives up its place in the queue and takes no worker.
    ///
    /// # Errors
    /// Returns [`PoolError::ShutDown`] once shutdown started.
    pub async fn acquire(&self) -> Result<Lease<B>, PoolError> {
        self.core.acquire().await
    }

    /// Like `acquire`, but every release path retires the worker.
    pub(super) async fn acquire_one_shot(&self) -> Result<Lease<B>, PoolError> {
        let mut lease = self.core.acquire().await?;
        lease.one_shot = true;
        Ok(lease)
    }

    /// Sends one request to an idle worker and returns the response undecoded.
    ///
    /// # Cancel safety
    /// Dropping this future discards the response. A started exchange finishes in the
    /// background, and its worker returns to the pool only afterwards.
    ///
    /// # Errors
    /// Returns [`PoolError::Request`] for an invalid request, [`PoolError::Worker`] when the
    /// worker failed and was retired, or [`PoolError::ShutDown`].
    pub async fn exchange(&self, request: Vec<u8>) -> Result<Vec<u8>, PoolError> {
        self.acquire().await?.exchange(request).await
    }

    /// Kills a worker now, or when its lease ends if it is leased. The pool replaces it;
    /// kills do not count towards the crash-loop limit, but a failure the worker hits before
    /// the kill takes effect still does.
    ///
    /// # Errors
    /// Returns [`PoolError::UnknownWorker`] if the ID is not running.
    pub fn kill(&self, id: WorkerId) -> Result<(), PoolError> {
        self.core.kill(id)
    }

    /// Running workers: idle, busy or draining.
    #[must_use]
    pub fn workers(&self) -> Vec<WorkerId> {
        self.core.workers()
    }

    /// Slot counts for readiness and metrics.
    #[must_use]
    pub fn status(&self) -> PoolStatus {
        self.core.status()
    }

    /// Stops the pool: no more workers are handed out, idle workers are killed, background
    /// tasks end, and the backend reaps every worker. Leases still held stay usable; each
    /// worker is killed when its lease drops, and the backend stops after the last one.
    pub async fn shutdown(mut self) {
        for worker in self.core.close() {
            self.core.reap(worker).await;
        }
        lock(&self.core.task_guard).take();
        if let Some(mut tasks) = self.tasks.take()
            && tokio::time::timeout(SHUTDOWN_WAIT, tasks.recv())
                .await
                .is_err()
        {
            tracing::warn!(
                dependency = "worker",
                "pool tasks still running at shutdown"
            );
        }
        // Leases and stuck tasks still need the backend; the last of them to drop stops it.
        let holders = Arc::strong_count(&self.core) - 1;
        if holders == 0 {
            self.core.backend.shutdown().await;
        } else {
            tracing::warn!(
                dependency = "worker",
                holders,
                "pool shut down with leases or tasks still held"
            );
        }
    }
}

impl<B: Backend> Drop for Pool<B> {
    /// Does what `shutdown` does without waiting; skipped after `shutdown`. The backend stops
    /// when the last lease or task drops it.
    fn drop(&mut self) {
        if self.tasks.take().is_none() {
            return;
        }
        let idle = self.core.close();
        lock(&self.core.task_guard).take();
        let core = Arc::clone(&self.core);
        self.core.runtime.spawn(async move {
            for worker in idle {
                core.reap(worker).await;
            }
        });
    }
}

/// Exclusive use of one pooled worker; dropping it returns the worker to the pool. Callers use
/// the [`crate::Lease`] alias.
pub struct Lease<B: Backend> {
    core: Arc<Core<B>>,
    id: WorkerId,
    worker: Option<B::Worker>,
    /// Set by `OneShotPool`: release always retires, even after a cancelled exchange.
    one_shot: bool,
    /// Set once a one-shot lease handed its request to the worker: a later failure may be the
    /// request's doing, so it does not count toward the crash-loop limit.
    delivered: bool,
}

impl<B: Backend> Lease<B> {
    /// The leased worker.
    #[must_use]
    pub fn id(&self) -> WorkerId {
        self.id
    }

    /// Sends one request and returns the response undecoded.
    ///
    /// # Cancel safety
    /// Dropping this future discards the response; the next exchange on this lease, or the
    /// pool after the lease ends, waits for the dropped one first.
    ///
    /// # Errors
    /// Returns [`PoolError::Request`] for an invalid request, or [`PoolError::Worker`] once the
    /// worker failed; it is retired when the lease ends.
    pub async fn exchange(&mut self, request: Vec<u8>) -> Result<Vec<u8>, PoolError> {
        let worker = self
            .worker
            .as_mut()
            .expect("leases hold a worker until dropped");
        // Set before sending, so a failure while the exchange is cancelled still counts as
        // delivered.
        self.delivered = self.one_shot;
        let result = worker.exchange(request).await;
        result.map_err(|error| {
            if worker.failure().is_some() {
                PoolError::Worker(error)
            } else {
                self.delivered = false;
                PoolError::Request(error)
            }
        })
    }

    /// Kills the worker instead of returning it, so no later request reaches a process that
    /// held this one's data. The pool replaces it; this is not a failure.
    pub fn retire(mut self) {
        if let Some(worker) = self.worker.take() {
            let reason = match worker.failure().cloned() {
                Some(error) if self.delivered => Retirement::Delivered(error),
                Some(error) => Retirement::Failed(error),
                None => Retirement::Killed,
            };
            self.core.retire(self.id, worker, reason);
        }
    }

    /// Returns an unused one-shot worker to the pool; for a request rejected before sending.
    pub(super) fn keep(&mut self) {
        self.one_shot = false;
    }

    /// Retires the worker after it broke protocol; this counts toward the crash-loop limit,
    /// unless a one-shot lease already delivered its request. To drop a valid response the
    /// application merely rejects, use [`Lease::retire`].
    pub fn fail(mut self) {
        tracing::error!(dependency = "worker", worker = %self.id, "pooled worker response rejected");
        if let Some(worker) = self.worker.as_mut() {
            worker.close(ConnectionError::Protocol);
        }
    }
}

impl<B: Backend> Drop for Lease<B> {
    /// Returns the worker to the pool, draining or retiring it as its state requires.
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            self.core
                .release(self.id, worker, self.one_shot, self.delivered);
        }
    }
}
