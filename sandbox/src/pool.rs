//! A fixed-capacity pool of sandboxed workers.
//!
//! Minijail can only fork from a single-threaded process, so a launcher process is forked at
//! bootstrap and spawns, kills and reaps every pool worker on request. The enclave may start
//! threads afterwards. A worker failure retires only that worker and the pool replaces it.
//! Only failures without a request count toward the crash-loop limit: launches, readiness
//! frames and idle exits. A request that crashes its worker, hostile or not, never stops the
//! pool.

// Only the Linux pool drives the core; elsewhere it is built for its tests.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::{collections::hash_map::RandomState, fmt, hash::BuildHasher, time::Duration};

use crate::{ConnectionError, transport::valid_timeout};

mod core;
#[cfg(target_os = "linux")]
mod launcher;
mod one_shot;
mod output;

#[cfg(target_os = "linux")]
pub use launcher::Launcher;
pub use output::{MAX_OUTPUT_LINE_BYTES, OutputLine, OutputStream};

/// Sandboxed workers spawned on demand after the enclave has started other threads.
#[cfg(target_os = "linux")]
pub type Pool = self::core::Pool<launcher::LauncherConnection>;
/// Exclusive use of one pooled worker; dropping it returns the worker to the pool.
#[cfg(target_os = "linux")]
pub type Lease = self::core::Lease<launcher::LauncherConnection>;
/// A pool whose workers each serve exactly one request.
#[cfg(target_os = "linux")]
pub type OneShotPool = one_shot::OneShotPool<launcher::LauncherConnection>;

/// Largest pool; each slot runs under its own UID.
pub const MAX_POOL_SIZE: usize = 64;
/// The readiness frame the default [`PoolConfig::ready`] accepts.
pub const DEFAULT_READY_FRAME: &[u8] = b"ready";
/// Slot `i` runs as `POOL_UID_BASE + i`, so workers share no thread budget or signal rights.
pub const POOL_UID_BASE: u32 = 70_000;

/// Pool failures. Only [`PoolError::Request`] and [`PoolError::ShutDown`] leave every worker
/// running.
#[derive(Debug, Clone, thiserror::Error)]
pub enum PoolError {
    /// Rejected before launching anything.
    #[error("invalid worker pool configuration: {0}")]
    InvalidConfig(&'static str),
    /// The launcher must be forked before the process starts other threads.
    #[error("worker pool must start before the process has other threads")]
    MultiThreaded,
    /// The pool is shutting down and hands out no more workers.
    #[error("worker pool shut down")]
    ShutDown,
    /// The request's worker failed and was retired.
    #[error("pooled worker failed: {0}")]
    Worker(ConnectionError),
    /// The request was rejected before sending; the worker stays usable.
    #[error(transparent)]
    Request(ConnectionError),
    /// The ID names no running worker.
    #[error("no running pooled worker with this ID")]
    UnknownWorker,
    /// A worker did not start or sent an unacceptable readiness frame.
    #[error("pooled worker launch failed: {0}")]
    Launch(String),
    /// The launcher process failed, so workers can no longer be started or reaped.
    #[error("worker launcher failed: {0}")]
    Launcher(String),
    /// Too many failures inside the restart window.
    #[error("{failures} pooled worker failures within the restart window")]
    CrashLoop {
        /// Failures counted in the window.
        failures: usize,
    },
}

/// Replacement pacing and the crash-loop limit.
#[derive(Clone, Copy, Debug)]
pub struct RestartPolicy {
    /// Delay before a replacement after one recent failure.
    pub initial_backoff: Duration,
    /// Ceiling for the exponential delay.
    pub max_backoff: Duration,
    /// More failures than this within `window` call the pool's fatal handler.
    pub max_failures: usize,
    /// Sliding window over which failures are counted.
    pub window: Duration,
}

impl Default for RestartPolicy {
    /// Backs off from 100 ms up to 10 s and allows five failures a minute.
    fn default() -> Self {
        Self {
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(10),
            max_failures: 5,
            window: Duration::from_secs(60),
        }
    }
}

impl RestartPolicy {
    /// Exponential in recent failures, jittered within its upper half; zero without failures.
    fn delay(&self, recent_failures: usize) -> Duration {
        let Some(exponent) = recent_failures.checked_sub(1) else {
            return Duration::ZERO;
        };
        let ceiling = self
            .initial_backoff
            .saturating_mul(1_u32 << exponent.min(16))
            .min(self.max_backoff);
        let jitter =
            u32::try_from(RandomState::new().hash_one(recent_failures) % 1000).unwrap_or(0);
        // Divides first, so no ceiling can overflow the multiplication.
        ceiling / 2 + (ceiling / 2000).saturating_mul(jitter)
    }
}

/// Pool sizing, admission and restart behavior.
#[derive(Clone, Copy, Debug)]
pub struct PoolConfig {
    /// Slots, all filled at start and refilled after retirement (1..=[`MAX_POOL_SIZE`]).
    pub size: usize,
    /// How often idle workers are checked for exits.
    pub health_interval: Duration,
    /// Replacement pacing and crash-loop limit.
    pub restart: RestartPolicy,
    /// Accepts a worker's readiness frame; a rejected worker counts as a failed launch. The
    /// default accepts only [`DEFAULT_READY_FRAME`].
    pub ready: fn(&[u8]) -> bool,
    /// Lines buffered for the captured-output receiver before new ones are dropped.
    pub output_capacity: usize,
}

impl Default for PoolConfig {
    /// One slot, a health check each second, and the default readiness frame.
    fn default() -> Self {
        Self {
            size: 1,
            health_interval: Duration::from_secs(1),
            restart: RestartPolicy::default(),
            ready: |ready| ready == DEFAULT_READY_FRAME,
            output_capacity: 1024,
        }
    }
}

impl PoolConfig {
    /// Rejects sizes, intervals and backoffs the pool cannot run with.
    fn validate(&self) -> Result<(), PoolError> {
        let restart = &self.restart;
        let reason = if !(1..=MAX_POOL_SIZE).contains(&self.size) {
            "size must be between 1 and MAX_POOL_SIZE"
        } else if !valid_timeout(self.health_interval) {
            "health interval must be positive and representable as a deadline"
        } else if restart.initial_backoff.is_zero()
            || restart.initial_backoff > restart.max_backoff
            || !valid_timeout(restart.max_backoff)
        {
            "restart backoff must be positive, at most its ceiling, and representable"
        } else if restart.max_failures == 0 || !valid_timeout(restart.window) {
            "crash-loop limit and window must be positive"
        } else if self.output_capacity == 0
            || self.output_capacity > tokio::sync::Semaphore::MAX_PERMITS
        {
            "output capacity must be positive and fit the channel"
        } else {
            return Ok(());
        };
        Err(PoolError::InvalidConfig(reason))
    }
}

/// One worker generation in one slot; a replacement gets a new ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WorkerId {
    /// Slot index, which also selects the worker's UID.
    pub slot: usize,
    /// Unique per launched worker.
    pub generation: u64,
}

impl fmt::Display for WorkerId {
    /// Formats as `slot#generation`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}#{}", self.slot, self.generation)
    }
}

/// A snapshot for readiness and metrics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolStatus {
    /// Configured slots.
    pub size: usize,
    /// Workers waiting for a request.
    pub idle: usize,
    /// Workers serving a request.
    pub busy: usize,
    /// Workers finishing an exchange whose caller stopped waiting.
    pub draining: usize,
    /// Slots being reaped, waiting for a replacement, or launching one.
    pub starting: usize,
    /// Failures inside the restart window.
    pub recent_failures: usize,
}

impl PoolStatus {
    /// Every slot holds a running worker.
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.idle + self.busy + self.draining == self.size
    }
}

#[cfg(test)]
mod tests;
