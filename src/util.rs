//! Small helpers.

use crate::error::{Error, Result};
use flectar_mail_sync_proto::Bytes;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DAY_MS: i64 = 24 * 60 * 60 * 1000;

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as i64)
}

pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(Error::internal)?;
    Ok(bytes)
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A 16-byte id from a path.
pub fn path_id(text: &str) -> Option<[u8; 16]> {
    Bytes::decode(text)?.to_array()
}

/// Whether the disk under `dir` has less than `min_free` bytes left.
pub fn disk_low(dir: &Path, min_free: u64) -> bool {
    match rustix::fs::statvfs(dir) {
        Ok(stat) => stat.f_bavail.saturating_mul(stat.f_frsize) < min_free,
        Err(error) => {
            tracing::warn!(%error, "could not read the free disk space");
            false
        }
    }
}
