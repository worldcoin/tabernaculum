//! A pool whose workers each serve exactly one request.

#[cfg(target_os = "linux")]
use super::{
    PoolConfig,
    launcher::{Launcher, LauncherConnection},
};
use super::{
    PoolError, PoolStatus,
    core::{Backend, Pool},
};
use crate::ConnectionError;

/// A pool whose workers each serve exactly one request, then are killed and replaced, so no
/// request reaches a process that held another request's data. Callers use the
/// [`crate::OneShotPool`] alias.
///
/// A worker that fails after taking its request, including a response `accept` rejects, is
/// replaced without counting toward the crash-loop limit: a hostile request must not be able to
/// stop the pool. Launch, readiness and idle failures still count.
pub struct OneShotPool<B: Backend> {
    pool: Pool<B>,
}

#[cfg(target_os = "linux")]
impl OneShotPool<LauncherConnection> {
    /// Starts like [`crate::Pool::start`].
    ///
    /// # Errors
    /// As [`crate::Pool::start`].
    pub async fn start(
        launcher: Launcher,
        config: PoolConfig,
        on_fatal: fn(PoolError) -> !,
    ) -> Result<Self, PoolError> {
        Pool::<LauncherConnection>::start(launcher, config, on_fatal)
            .await
            .map(|pool| Self { pool })
    }

    /// Captured worker output, as [`crate::Pool::take_output`].
    pub fn take_output(&self) -> Option<tokio::sync::mpsc::Receiver<crate::OutputLine>> {
        self.pool.take_output()
    }

    /// Captured lines lost, as [`crate::Pool::dropped_output_lines`].
    #[must_use]
    pub fn dropped_output_lines(&self) -> u64 {
        self.pool.dropped_output_lines()
    }
}

impl<B: Backend> OneShotPool<B> {
    /// Wraps a pool built through any backend; the production pool uses `start`.
    #[cfg(test)]
    pub(super) fn from_pool(pool: Pool<B>) -> Self {
        Self { pool }
    }

    /// Sends one request to a fresh worker, kills it, and returns the response undecoded.
    ///
    /// # Cancel safety
    /// Dropping this future discards the response and kills the worker at once, without
    /// waiting for its exchange.
    ///
    /// # Errors
    /// Returns [`PoolError::Request`] for an invalid request, [`PoolError::Worker`] when the
    /// worker failed, or [`PoolError::ShutDown`].
    pub async fn exchange(&self, request: Vec<u8>) -> Result<Vec<u8>, PoolError> {
        self.exchange_checked(request, |_| true).await
    }

    /// Like [`OneShotPool::exchange`]; reject only protocol violations. The worker is killed
    /// either way, also when `accept` panics.
    ///
    /// # Errors
    /// As [`OneShotPool::exchange`], plus [`PoolError::Worker`] for a rejected response.
    pub async fn exchange_checked(
        &self,
        request: Vec<u8>,
        accept: impl FnOnce(&[u8]) -> bool,
    ) -> Result<Vec<u8>, PoolError> {
        let mut lease = self.pool.acquire_one_shot().await?;
        let response = match lease.exchange(request).await {
            Ok(response) => response,
            // Rejected before sending, so the unused worker returns to the pool.
            Err(error @ PoolError::Request(_)) => {
                lease.keep();
                return Err(error);
            }
            // Dropping the lease retires the worker.
            Err(error) => return Err(error),
        };
        // A panic in `accept` drops the lease, which retires the worker too.
        if accept(&response) {
            Ok(response)
        } else {
            lease.fail();
            Err(PoolError::Worker(ConnectionError::Protocol))
        }
    }

    /// Slot counts for metrics; replacements keep `starting` above zero under load.
    #[must_use]
    pub fn status(&self) -> PoolStatus {
        self.pool.status()
    }

    /// Stops the pool, as [`crate::Pool::shutdown`].
    pub async fn shutdown(self) {
        self.pool.shutdown().await;
    }
}
