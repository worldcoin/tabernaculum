//! Sandboxed worker support for Nitro enclaves.
//!
//! The enclave receives one verified executable over vsock at boot, launches it under Minijail
//! with an embedded seccomp policy, and exchanges length-framed messages with it over FD 3.
//! Payloads are the caller's: this crate never decodes worker messages.

#![deny(clippy::all, missing_docs)]

mod connection;
#[cfg(target_os = "linux")]
mod direct;
#[cfg(target_os = "linux")]
mod jail;
mod pool;
mod seccomp;
#[cfg(target_os = "linux")]
mod seqpacket;
mod transport;

pub use connection::{ConnectionConfig, ConnectionError};
#[cfg(target_os = "linux")]
pub use direct::{
    DIRECT_WORKER_UID, DirectWorker, DirectWorkerError, StartingDirectWorker, check_alive_if_idle,
};
#[cfg(target_os = "linux")]
pub use jail::{SandboxConfig, WorkerOutput};
pub use pool::{
    DEFAULT_READY_FRAME, MAX_OUTPUT_LINE_BYTES, MAX_POOL_SIZE, OutputLine, OutputStream,
    POOL_UID_BASE, PoolConfig, PoolError, PoolStatus, RestartPolicy, WorkerId,
};
#[cfg(target_os = "linux")]
pub use pool::{Launcher, Lease, OneShotPool, Pool};
pub use seccomp::{SeccompPolicy, SeccompPolicyBuilder, SeccompPolicyError};
/// The worker bundle format and enclave-side bootstrap.
pub use tabernaculum_bundle as bundle;

/// Worker resource limits, enforced as rlimits inside the jail.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Hard virtual-address-space ceiling; leave physical memory for the broker and kernel.
    pub address_space_bytes: u64,
    /// Hard per-UID task ceiling, including the main thread (1..=256).
    pub max_threads: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            address_space_bytes: 3 * 1024 * 1024 * 1024,
            max_threads: 32,
        }
    }
}
