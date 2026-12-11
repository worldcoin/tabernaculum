# tabernaculum

Sandboxed worker runtime for AWS Nitro enclaves, shared by [flamingo](https://github.com/worldcoin/flamingo) and [biometrics-tee](https://github.com/worldcoin/biometrics-tee).

A closed worker executable reaches the enclave once at boot, is verified, and runs under Minijail with a seccomp policy. The enclave talks to it over a framed socket and enforces its output contract.

| Crate | Purpose |
|---|---|
| `tabernaculum-bundle` | Bundle format and verification; enclave-side bootstrap (`enclave` feature) and host-side provisioning (`host` feature) over vsock |
| `tabernaculum` | Minijail jail and seccomp policy, worker lifecycle, framed request/response connection (Linux x86_64) |
| `tabernaculum-provisioner` | Sideloading library with explicit options; standalone sidecar that fetches the worker from S3 and owns the enclave lifecycle |

Workers start from the reviewed seccomp policy in `sandbox/worker.policy`. An enclave adjusts single entries in code; the launch, IPC and process-creation entries are locked:

```rust
static POLICY: LazyLock<SeccompPolicy> = LazyLock::new(|| {
    SeccompPolicy::builder()
        .allow("sched_setaffinity", "1")
        .build()
        .expect("valid seccomp policy")
});
```

Deploy repos build their provisioner image on the published base, pinned by digest, and add their EIF:

```dockerfile
FROM ghcr.io/worldcoin/tabernaculum-provisioner:<matching-tag>@sha256:…
COPY enclave.eif /home/enclave.eif
```

Each `v*` tag publishes the image; the run summary shows its digest. Consumers pin a git tag until the API settles.

## Worker pools

`Launcher::fork` forks a single-threaded launcher at bootstrap, before any runtime exists. The
launcher spawns, kills and reaps every pool worker, so the enclave can start threads first and
replace workers later. `Pool::start` then fills every slot inside the tokio runtime. Slot `i` runs
as UID `POOL_UID_BASE + i`, so each worker has its own `max_threads` budget:

```rust
let launcher = Launcher::fork(&runtime.binary, sandbox, connection)?;
tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(async move {
    let pool = Pool::start(launcher, PoolConfig { size: 4, ..PoolConfig::default() }, pool_failed).await?;
    let response = pool.exchange(request).await?;
    // ...
    pool.shutdown().await;
})
```

Workers announce readiness with `DEFAULT_READY_FRAME` (`b"ready"`); set `ready` to accept a frame
that carries application data instead.

A worker failure retires only that worker and returns `PoolError::Worker`. The pool replaces
retired and killed workers. Launch failures, rejected readiness frames and idle exits delay the
next replacement with jittered exponential backoff, capped at `restart.max_backoff`; a served
request resets it. Worker failures are never fatal: `status().is_full()` suits readiness, and
`status().consecutive_failures` shows a pool that cannot refill. Size enclave
memory for `size × address_space_bytes`.

`acquire` waits for an idle worker in arrival order and has no timeout of its own: bound it with
the caller's deadline, as with `DirectWorker::idle`. Both `acquire` and `exchange` are
cancel-safe. An exchange dropped mid-request finishes in the background; its worker returns to
the pool only afterwards, so `acquire` never hands out a busy worker.

To wipe a worker after each request, retire it instead of returning it; replacements launch in
parallel and do not count as failures:

```rust
let mut lease = pool.acquire().await?;
let response = lease.exchange(request).await?;
lease.retire();
```

`OneShotPool` makes this the only option: each worker serves exactly one request, then is killed
and replaced, also when the caller gives up mid-request. It exposes no leases, so a used worker
can never return to the pool:

```rust
let pool = OneShotPool::start(launcher, config, pool_failed).await?;
let response = pool.exchange_checked(request, |response| decodes(response)).await?;
```

A rejected response retires the worker and returns `PoolError::Worker`.

The health check also ends the enclave through the fatal handler once the launcher exits.

With `WorkerOutput::Capture`, the pool drains every worker's stdout and stderr itself and
delivers lines tagged with the worker's ID. Like `DirectWorker` capture, this belongs only in
builds whose output never reaches production logs:

```rust
let mut output = pool.take_output().expect("captured output");
tokio::spawn(async move {
    while let Some(line) = output.recv().await {
        eprintln!("{} {:?}: {}", line.worker, line.stream, String::from_utf8_lossy(&line.line));
    }
});
```

The channel holds `output_capacity` lines. A full or dropped receiver loses lines instead of
blocking workers; `dropped_output_lines()` counts them. Lines longer than
`MAX_OUTPUT_LINE_BYTES` arrive in chunks of that size, marked `continued` until the last.

## Programmatic provisioning

Applications with their own enclave lifecycle can call `provision` with a local executable:

```rust
use std::{path::PathBuf, time::Duration};
use tabernaculum_provisioner::{ProvisionOptions, provision};

async fn sideload(worker_path: PathBuf, enclave_cid: u32) -> anyhow::Result<()> {
    provision(ProvisionOptions {
        executable: worker_path,
        enclave_cid,
        io_timeout: Duration::from_secs(120),
    }).await
}
```

The caller downloads, verifies and extracts its artifact if necessary, and launches the enclave.
`provision` generates transfer metadata from the executable, sends it over vsock and waits for
worker initialization acknowledgement. Keep the executable available and unchanged through that
call. The library takes all configuration through arguments and owns no enclave lifecycle,
signal handlers or readiness files.

After acknowledgement, Flamingo's provisioner can load its release manifest over Pontifex and
check application health before publishing readiness. Its server may still be starting, so the
caller owns those connection retries. The caller also owns the overall bootstrap deadline and
must terminate the enclave on failure or cancellation. Dropping `provision` closes its transfer
socket. `io_timeout` bounds connection retries and individual socket operations, not total startup.

The standalone binary retains its existing environment configuration and lifecycle: download and
verify the archive, inspect the executable, launch the enclave, sideload the worker, mark readiness,
monitor Nitro state, and clean up on failure or shutdown. These modules remain private to the
binary. Custom images must copy their own provisioner executable and override `ENTRYPOINT`.

## Worker lifecycle

Minijail can only fork from a single-threaded process, so the worker starts in two steps.
`DirectWorker::start` forks it before any runtime exists; `ready` and `exchange` then run inside tokio:

```rust
let starting = DirectWorker::start(&binary, sandbox, config, failed)?;
tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(async move {
    let (mut worker, ready) = starting.ready().await?;
    let response = worker.exchange(request).await?;
    // ...
})
```

`exchange` is cancel-safe: a caller may wrap it in a timeout. A dropped exchange finishes in the
background and its response is discarded; the next call waits for it, then gets its own full
`request_timeout`. To avoid starting work no caller will wait for, wait for the worker with
`DirectWorker::idle` and send only while enough of the deadline remains. The rustdoc of `DirectWorker::idle`
shows the full pattern.

## Worker output

Worker stdout and stderr are `/dev/null` by default. Like `std::process::Stdio`, an enclave can
inherit or capture them instead; tabernaculum never interprets the bytes. They may contain
biometric diagnostics, so the enclave decides when exposing them is acceptable, for example only
when its boot attestation has zeroed PCRs:

```rust
// Worker bytes go straight to the enclave's own stdout/stderr, the Nitro console.
let output = if debug_enclave { WorkerOutput::Inherit } else { WorkerOutput::Discard };
let starting = DirectWorker::start(&binary, SandboxConfig { output, ..sandbox }, config, failed)?;
```

With `WorkerOutput::Capture`, take the pipes inside the runtime and drain them before awaiting
readiness. They are async `tokio::net::unix::pipe::Receiver`s that reach EOF when the worker exits:

```rust
let mut starting = DirectWorker::start(&binary, SandboxConfig { output: WorkerOutput::Capture, ..sandbox }, config, failed)?;
runtime.block_on(async move {
    let stderr = starting.take_stderr()?.expect("capture mode");
    tokio::spawn(async move {
        let mut lines = tokio::io::BufReader::new(stderr).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            tracing::info!(target: "worker", "{line}");
        }
    });
    let (worker, ready) = starting.ready().await?;
    // ...
})
```

As with `Stdio::piped`, an undrained pipe blocks the worker once full, and dropping a reader makes
the worker's writes fail.

## Bootstrap format compatibility

Without application configuration, the provisioner sends manifest version **4**, containing only
`manifest_version`, `sha384` and `size`. Existing version 4 receivers remain compatible.

Set `ENCLAVE_APPLICATION_CONFIG` to non-null JSON to pass application startup configuration. It is
limited to 16 KiB and selects manifest version **5**, which adds `application_config`. The enclave
reads it from `boot.runtime().application_config`, validates its schema and initializes the
application before acknowledging readiness. The configuration is not written into the worker's
sandbox or forwarded into its environment.

Application configuration is selected by the parent and is outside enclave measurements. Each
application decides which fields it trusts the deployment to choose. The standalone provisioner
reads only this explicit payload; it does not forward the host environment.

Version 5 requires this receiver and a matching provisioner image. Update them together before
enabling application configuration. Receivers still reject version 3 and unknown fields. Executable
size limits and SHA-384 transfer checks remain unchanged; artifact authenticity remains the
deployment's responsibility.
