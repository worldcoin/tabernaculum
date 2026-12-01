//! Packaging and provisioning for the sandboxed worker's single-executable bundle.
//!
//! Validates metadata, size and digest before staging the executable for launch.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use tempfile::TempDir;

mod config;
pub use config::BootstrapConfig;

/// Enclave-side bootstrap over vsock.
#[cfg(all(target_os = "linux", feature = "enclave"))]
pub mod enclave;
/// Host-side bundle preparation and provisioning.
#[cfg(feature = "host")]
pub mod host;

/// The only executable entry point accepted by the public broker.
pub const WORKER_PATH: &str = "bin/worker";
/// vsock port on which the enclave accepts the bundle, once, from the parent.
pub const BOOTSTRAP_PORT: u32 = 1001;
/// Maximum declared JSON bytes, before parsing or artifact allocation.
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
/// Maximum serialized application configuration accepted during bootstrap.
pub const MAX_APPLICATION_CONFIG_BYTES: usize = 16 * 1024;
/// Hard format ceiling; the measured boot configuration must choose its own smaller budget.
pub const MAX_BUNDLE_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Redacted failures; no untrusted paths, manifest text or model bytes are included.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// I/O, truncation or socket timeout failure.
    #[error("worker bundle I/O failed: {0}")]
    Io(#[from] io::Error),
    /// Unusable public limits.
    #[error("worker bundle limits are not configured")]
    InvalidConfig,
    /// Length, fields, hash or executable size violate the contract.
    #[error("invalid worker executable manifest")]
    InvalidManifest,
    /// Executable bytes differ from the declared hash.
    #[error("worker artifact digest mismatch")]
    DigestMismatch,
    /// Wrong executable format or architecture.
    #[error("worker must be an x86_64 little-endian Linux ELF executable")]
    InvalidExecutable,
    /// A declared bundle must end exactly at its declared executable.
    #[error("trailing data after worker bundle")]
    TrailingData,
    /// The bootstrap connection did not come from the parent instance.
    #[error("worker provisioner must be the parent host")]
    NotParent,
    /// Staging is not a root-owned directory on a writable, executable mount.
    #[error("worker staging requires a root-owned directory on a writable, executable mount")]
    UnusableStaging,
}

/// Deployment metadata for one executable. It provides integrity, not authenticity.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Version 4 contains one executable; version 5 also carries application configuration.
    pub manifest_version: u32,
    /// Lowercase hex SHA-384 of the entire executable.
    pub sha384: String,
    /// Exact nonzero executable bytes following the declared metadata.
    pub size: u64,
    /// Host-selected startup configuration, outside enclave measurements.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_config: Option<serde_json::Value>,
}

/// Verified executable and its fixed sandbox root, held for the worker lifetime.
pub struct VerifiedRuntime {
    /// Read-only executable descriptor passed directly to Minijail.
    pub binary: File,
    /// Fresh root containing only the verified executable; no write handles survive.
    pub root: TempDir,
    /// SHA-384 checked against the transferred executable (not a publisher identity).
    pub sha384: String,
    /// Host-selected startup configuration; the application validates its own schema.
    pub application_config: Option<serde_json::Value>,
}

impl Manifest {
    /// Validates declared metadata and the executable budget before creating any files.
    pub fn validate(&self, max_bundle_bytes: u64) -> Result<(), Error> {
        if max_bundle_bytes == 0 || max_bundle_bytes > MAX_BUNDLE_BYTES {
            return Err(Error::InvalidConfig);
        }

        let valid_configuration = match (self.manifest_version, &self.application_config) {
            (4, None) => true,
            (5, Some(config)) if !config.is_null() => serde_json::to_vec(config)
                .is_ok_and(|bytes| bytes.len() <= MAX_APPLICATION_CONFIG_BYTES),
            _ => false,
        };

        if !valid_configuration
            || self.size == 0
            || self.size > max_bundle_bytes
            || !is_valid_sha384_hex(&self.sha384)
        {
            return Err(Error::InvalidManifest);
        }

        Ok(())
    }
}

/// Verifies declared metadata, then streams one executable to a broker-chosen path.
/// For socket readers, the caller configures a fixed read timeout before calling this
/// function and a write timeout for the subsequent acknowledgement. The sender must
/// close its write half: receiving the executable alone does not complete the transfer.
/// Socket timeouts bound individual I/O operations, not the full transfer. The bootstrap
/// supervisor owns the overall startup timeout and terminates the provisioner and enclave
/// before retrying. Any I/O error, including `WouldBlock`, abandons this receive attempt.
/// Limits come from the measured image. The parent deployment selects the executable.
pub fn receive(
    reader: &mut impl Read,
    max_bundle_bytes: u64,
    parent: &Path,
) -> Result<VerifiedRuntime, Error> {
    if max_bundle_bytes == 0 || max_bundle_bytes > MAX_BUNDLE_BYTES {
        return Err(Error::InvalidConfig);
    }

    let manifest_bytes = read_frame(reader, MAX_MANIFEST_BYTES)?;
    let manifest: Manifest =
        serde_json::from_slice(&manifest_bytes).map_err(|_| Error::InvalidManifest)?;
    manifest.validate(max_bundle_bytes)?;

    let root = tempfile::Builder::new()
        .prefix("worker-runtime-")
        .tempdir_in(parent)?;
    let worker_path = root.path().join(WORKER_PATH);
    let bin = root.path().join("bin");
    fs::create_dir(&bin)?;
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&worker_path)?;
    if copy_and_hash(reader, &mut file, manifest.size)? != manifest.sha384 {
        return Err(Error::DigestMismatch);
    }
    file.set_permissions(fs::Permissions::from_mode(0o555))?;
    drop(file);
    if reader.read(&mut [0])? != 0 {
        return Err(Error::TrailingData);
    }

    let mut binary = File::open(&worker_path)?;
    validate_elf_header(&mut binary)?;
    // Only now allow the unprivileged worker to traverse its root. Minijail binds it read-only.
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o755))?;
    Ok(VerifiedRuntime {
        binary,
        root,
        sha384: manifest.sha384,
        application_config: manifest.application_config,
    })
}

/// Writes an already declared executable, checking its exact size and hash while streaming.
/// The deployment pipeline owns artifact authenticity.
pub fn package(
    writer: &mut impl Write,
    manifest_bytes: &[u8],
    executable: &Path,
) -> Result<(), Error> {
    if manifest_bytes.is_empty() || manifest_bytes.len() > MAX_MANIFEST_BYTES {
        return Err(Error::InvalidManifest);
    }

    let manifest: Manifest =
        serde_json::from_slice(manifest_bytes).map_err(|_| Error::InvalidManifest)?;
    manifest.validate(MAX_BUNDLE_BYTES)?;
    writer.write_all(&(manifest_bytes.len() as u32).to_be_bytes())?;
    writer.write_all(manifest_bytes)?;
    // The publisher supplies one regular executable, never a directory or symlink.
    if !fs::symlink_metadata(executable)?.is_file() {
        return Err(Error::InvalidManifest);
    }

    let mut file = File::open(executable)?;
    let digest = copy_and_hash(&mut file, writer, manifest.size)?;
    if file.read(&mut [0])? != 0 || digest != manifest.sha384 {
        return Err(Error::DigestMismatch);
    }

    Ok(())
}

/// Streams exactly `size` bytes from `reader` into `writer`, returning their lowercase hex SHA-384.
fn copy_and_hash(
    reader: &mut impl Read,
    writer: &mut impl Write,
    mut remaining: u64,
) -> io::Result<String> {
    let mut digest = Sha384::new();
    let mut buffer = [0_u8; 64 * 1024];
    while remaining != 0 {
        let length = remaining.min(buffer.len() as u64) as usize;
        reader.read_exact(&mut buffer[..length])?;
        digest.update(&buffer[..length]);
        writer.write_all(&buffer[..length])?;
        remaining -= length as u64;
    }
    Ok(hex::encode(digest.finalize()))
}

fn is_valid_sha384_hex(digest: &str) -> bool {
    digest.len() == 96
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_elf_header(binary: &mut File) -> Result<(), Error> {
    // 64-bit (2), little-endian (1), ELF version 1 (1).
    const ELF_64_LE_V1: &[u8; 7] = b"\x7fELF\x02\x01\x01";
    const ET_EXEC: u16 = 2;
    const ET_DYN: u16 = 3;
    const EM_X86_64: u16 = 62;

    let mut header = [0_u8; 20];
    binary.read_exact(&mut header)?;
    let elf_type = u16::from_le_bytes([header[16], header[17]]);
    let machine = u16::from_le_bytes([header[18], header[19]]);
    if &header[..7] != ELF_64_LE_V1
        || ![ET_EXEC, ET_DYN].contains(&elf_type)
        || machine != EM_X86_64
    {
        return Err(Error::InvalidExecutable);
    }
    Ok(())
}

/// Bounds the bootstrap metadata frame before allocating them.
fn read_frame(reader: &mut impl Read, maximum: usize) -> Result<Vec<u8>, Error> {
    let mut length = [0; 4];
    reader.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > maximum {
        return Err(Error::InvalidManifest);
    }

    let mut bytes = vec![0; length];
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}
