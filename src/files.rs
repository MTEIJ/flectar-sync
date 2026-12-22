//! Sealed files on disk, and the addresses they travel through.
//!
//! An address is a token this process signed: it names the file, its size and
//! when it stops working, so handing one out stores nothing.

use crate::body;
use crate::error::{Error, Result};
use crate::limit::lock;
use crate::store::Id;
use crate::util;
use axum::body::Body;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use flectar_mail_sync_proto::Transfer;
use futures_util::StreamExt;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::collections::HashSet;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::io::ReaderStream;

const UPLOAD_LIFETIME: Duration = Duration::from_secs(120);
const DOWNLOAD_LIFETIME: Duration = Duration::from_secs(300);
const MAX_UPLOADS: usize = 16;
const MAX_DOWNLOADS: usize = 64;
const TOKEN_BYTES: usize = 1 + 16 + 8 + 8 + 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Upload,
    Download,
}

/// What a valid address stands for.
#[derive(Clone, Copy, Debug)]
pub struct Address {
    pub direction: Direction,
    pub id: Id,
    pub size: u64,
}

pub struct Files {
    dir: PathBuf,
    base_url: String,
    key: [u8; 32],
    /// Files being written right now.
    busy: Arc<Mutex<HashSet<Id>>>,
    uploads: Arc<Semaphore>,
    downloads: Arc<Semaphore>,
}

/// Marks a file as being written until dropped.
pub struct Busy(Arc<Mutex<HashSet<Id>>>, Id);

impl Drop for Busy {
    fn drop(&mut self) {
        lock(&self.0).remove(&self.1);
    }
}

/// Removes a partial upload unless it was finished.
struct Partial(Option<PathBuf>);

impl Drop for Partial {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Files {
    pub fn open(dir: &Path, public_url: &str) -> std::result::Result<Self, String> {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|error| format!("{}: {error}", dir.display()))?;
        let mut key = [0; 32];
        getrandom::fill(&mut key).map_err(|error| error.to_string())?;
        Ok(Self {
            dir: dir.to_owned(),
            base_url: public_url.to_owned(),
            key,
            busy: Arc::default(),
            uploads: Arc::new(Semaphore::new(MAX_UPLOADS)),
            downloads: Arc::new(Semaphore::new(MAX_DOWNLOADS)),
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path(&self, id: &Id) -> PathBuf {
        self.dir.join(util::hex(id))
    }

    fn mac(&self, message: &[u8]) -> Result<Hmac<Sha256>> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key).map_err(Error::internal)?;
        mac.update(message);
        Ok(mac)
    }

    pub fn address(&self, direction: Direction, id: &Id, size: u64) -> Result<Transfer> {
        let (kind, lifetime, method) = match direction {
            Direction::Upload => (0, UPLOAD_LIFETIME, "PUT"),
            Direction::Download => (1, DOWNLOAD_LIFETIME, "GET"),
        };
        let expires_at = util::now_ms() + lifetime.as_millis() as i64;
        let mut token = Vec::with_capacity(TOKEN_BYTES);
        token.push(kind);
        token.extend_from_slice(id);
        token.extend_from_slice(&expires_at.to_be_bytes());
        token.extend_from_slice(&size.to_be_bytes());
        let mac = self.mac(&token)?.finalize().into_bytes();
        token.extend_from_slice(&mac);
        Ok(Transfer {
            url: format!(
                "{}/v1/file-data/{}",
                self.base_url,
                URL_SAFE_NO_PAD.encode(token)
            ),
            method: method.into(),
            expires_at,
        })
    }

    /// Read an address back; `404` unless it is ours and still works.
    pub fn check(&self, token: &str, direction: Direction) -> Result<Address> {
        let unknown = || Error::not_found("the address expired or never worked");
        let token = URL_SAFE_NO_PAD.decode(token).map_err(|_| unknown())?;
        if token.len() != TOKEN_BYTES {
            return Err(unknown());
        }
        let (message, mac) = token.split_at(TOKEN_BYTES - 32);
        self.mac(message)?
            .verify_slice(mac)
            .map_err(|_| unknown())?;
        let number =
            |from: usize| -> [u8; 8] { message[from..from + 8].try_into().unwrap_or_default() };
        let address = Address {
            direction: match message[0] {
                0 => Direction::Upload,
                _ => Direction::Download,
            },
            id: message[1..17].try_into().unwrap_or_default(),
            size: u64::from_be_bytes(number(25)),
        };
        if address.direction != direction || i64::from_be_bytes(number(17)) <= util::now_ms() {
            return Err(unknown());
        }
        Ok(address)
    }

    /// Claim a file for writing, or for a check no write may disturb.
    pub fn claim(&self, id: &Id) -> Result<Busy> {
        if !lock(&self.busy).insert(*id) {
            return Err(Error::conflict("the file is being uploaded"));
        }
        Ok(Busy(Arc::clone(&self.busy), *id))
    }

    /// Store exactly `address.size` bytes under the file's name.
    pub async fn receive(&self, address: &Address, body: Body) -> Result<()> {
        let _slot = Arc::clone(&self.uploads)
            .try_acquire_owned()
            .map_err(|_| Error::rate_limited(10))?;
        let target = self.path(&address.id);
        let part = target.with_extension("part");
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&part)
            .await
            .map_err(io_error)?;
        let mut partial = Partial(Some(part.clone()));
        let mut stream = body.into_data_stream();
        let mut left = address.size;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| Error::bad_request("the upload broke off"))?;
            left = left
                .checked_sub(chunk.len() as u64)
                .ok_or_else(|| Error::too_large("the upload is larger than announced"))?;
            file.write_all(&chunk).await.map_err(io_error)?;
        }
        if left > 0 {
            return Err(Error::bad_request("the upload is smaller than announced"));
        }
        file.flush().await.map_err(io_error)?;
        file.sync_all().await.map_err(io_error)?;
        drop(file);
        tokio::fs::rename(&part, &target).await.map_err(io_error)?;
        partial.0 = None;
        self.sync_dir().await
    }

    /// Make names in the directory last through a power cut.
    async fn sync_dir(&self) -> Result<()> {
        let dir = tokio::fs::File::open(&self.dir).await.map_err(io_error)?;
        dir.sync_all().await.map_err(io_error)
    }

    pub async fn stored_size(&self, id: &Id) -> Result<Option<u64>> {
        match tokio::fs::metadata(self.path(id)).await {
            Ok(metadata) => Ok(Some(metadata.len())),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(io_error(error)),
        }
    }

    pub async fn send(&self, address: &Address) -> Result<Body> {
        let slot: OwnedSemaphorePermit = Arc::clone(&self.downloads)
            .try_acquire_owned()
            .map_err(|_| Error::rate_limited(10))?;
        let gone = || Error::not_found("no such file");
        let file = match tokio::fs::File::open(self.path(&address.id)).await {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Err(gone()),
            Err(error) => return Err(io_error(error)),
        };
        if file.metadata().await.map_err(io_error)?.len() != address.size {
            return Err(gone());
        }
        Ok(body::paced(
            ReaderStream::with_capacity(file, 128 * 1024),
            address.size,
            slot,
        ))
    }

    pub async fn remove(&self, ids: Vec<Id>) {
        for id in ids {
            match tokio::fs::remove_file(self.path(&id)).await {
                Err(error) if error.kind() != ErrorKind::NotFound => {
                    tracing::warn!(%error, "could not remove a file; the next sweep tries again");
                }
                _ => {}
            }
        }
    }

    /// The files of ours on disk, and partial uploads nobody writes any more.
    /// Anything else in the directory is left alone.
    pub fn list(&self) -> std::io::Result<Vec<Id>> {
        let mut ids = Vec::new();
        for entry in std::fs::read_dir(&self.dir)? {
            let name = entry?.file_name();
            let Some(name) = name.to_str() else { continue };
            let (stem, partial) = match name.strip_suffix(".part") {
                Some(stem) => (stem, true),
                None => (name, false),
            };
            let Some(id) = parse_hex(stem) else { continue };
            if lock(&self.busy).contains(&id) {
                continue;
            }
            if partial {
                let _ = std::fs::remove_file(self.dir.join(name));
            } else {
                ids.push(id);
            }
        }
        Ok(ids)
    }
}

fn parse_hex(text: &str) -> Option<Id> {
    let digits = text.as_bytes();
    if digits.len() != 32
        || !digits
            .iter()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    u128::from_str_radix(text, 16).ok().map(u128::to_be_bytes)
}

fn io_error(error: std::io::Error) -> Error {
    match error.kind() {
        ErrorKind::StorageFull | ErrorKind::QuotaExceeded => Error::server_full(),
        _ => Error::internal(error),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_ours_and_for_one_use() {
        let dir = tempfile::tempdir().unwrap();
        let files = Files::open(dir.path(), "https://sync.example").unwrap();
        let transfer = files.address(Direction::Upload, &[7; 16], 1234).unwrap();
        let token = transfer.url.rsplit('/').next().unwrap();
        let address = files.check(token, Direction::Upload).unwrap();
        assert_eq!((address.id, address.size), ([7; 16], 1234));
        assert!(files.check(token, Direction::Download).is_err());
        let other = Files::open(dir.path(), "https://sync.example").unwrap();
        assert!(other.check(token, Direction::Upload).is_err());
        let mut forged = URL_SAFE_NO_PAD.decode(token).unwrap();
        for at in 0..forged.len() {
            forged[at] ^= 1;
            let token = URL_SAFE_NO_PAD.encode(&forged);
            assert!(files.check(&token, Direction::Upload).is_err());
            forged[at] ^= 1;
        }
        assert!(files.check("", Direction::Upload).is_err());
    }
}
