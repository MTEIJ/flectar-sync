//! The SQLite file: one writer thread and a few readers.
//!
//! Writes that arrive together share one transaction and so one fsync (group
//! commit). Each runs in a savepoint of its own, so one that fails undoes
//! only itself. Nothing is answered or announced before it is on disk.

use crate::error::{Error, Result};
use crate::limit::lock;
use rusqlite::{Connection, OpenFlags};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use tokio::sync::{Semaphore, mpsc, oneshot};

const READERS: usize = 8;
const QUEUE: usize = 1024;
/// Most writes that share one transaction.
const MAX_BATCH: usize = 64;

/// `records` and `ops` are clustered by `gid << 40 | seq` (or index), so a
/// group's changes are read in order without a second index.
const SCHEMA: &str = "
CREATE TABLE groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id BLOB NOT NULL UNIQUE,
    recovery_key BLOB NOT NULL UNIQUE,
    high_seq INTEGER NOT NULL DEFAULT 0,
    horizon INTEGER NOT NULL DEFAULT 0,
    bytes INTEGER NOT NULL,
    epoch INTEGER NOT NULL DEFAULT 1,
    head_index INTEGER NOT NULL DEFAULT 0,
    head_hash BLOB NOT NULL,
    last_login INTEGER NOT NULL
) STRICT;
CREATE TABLE deleted_groups (group_id BLOB PRIMARY KEY) STRICT, WITHOUT ROWID;
CREATE TABLE devices (
    gid INTEGER NOT NULL,
    device_id BLOB NOT NULL,
    sign_key BLOB NOT NULL,
    removed INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (gid, device_id)
) STRICT, WITHOUT ROWID;
CREATE TABLE wraps (
    gid INTEGER NOT NULL,
    target BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    PRIMARY KEY (gid, target)
) STRICT;
CREATE TABLE ops (
    id INTEGER PRIMARY KEY,
    op BLOB NOT NULL,
    signatures BLOB NOT NULL
) STRICT;
CREATE TABLE records (
    id INTEGER PRIMARY KEY,
    gid INTEGER NOT NULL,
    record_id BLOB NOT NULL,
    deleted_at INTEGER,
    epoch INTEGER,
    tag BLOB,
    nonce BLOB,
    ciphertext BLOB
) STRICT;
CREATE UNIQUE INDEX records_by_record ON records (gid, record_id);
CREATE INDEX tombstones ON records (deleted_at) WHERE deleted_at IS NOT NULL;
CREATE TABLE files (
    id BLOB PRIMARY KEY,
    gid INTEGER NOT NULL,
    size INTEGER NOT NULL,
    created INTEGER NOT NULL,
    confirmed INTEGER
) STRICT, WITHOUT ROWID;
CREATE INDEX files_by_group ON files (gid, size);
PRAGMA user_version = 1;
";

type After = Box<dyn FnOnce(bool) + Send>;
type Job = Box<dyn FnOnce(&Connection) -> After + Send>;

enum Message {
    Job(Job),
    Stop,
}

pub struct Db {
    path: PathBuf,
    writer: mpsc::Sender<Message>,
    thread: Mutex<Option<JoinHandle<()>>>,
    readers: Arc<Mutex<Vec<Connection>>>,
    reading: Arc<Semaphore>,
}

impl Db {
    pub fn open(path: &Path) -> std::result::Result<Self, String> {
        let describe = |error: &dyn std::fmt::Display| format!("{}: {error}", path.display());
        create_private(path).map_err(|error| describe(&error))?;
        let conn = open_writer(path).map_err(|error| describe(&error))?;
        let (writer, queue) = mpsc::channel(QUEUE);
        let thread = std::thread::Builder::new()
            .name("db-writer".into())
            .spawn(move || {
                if catch_unwind(AssertUnwindSafe(|| write_loop(&conn, queue))).is_err() {
                    // Without its writer the server can only mislead devices.
                    tracing::error!("the database writer died; stopping");
                    std::process::exit(1);
                }
            })
            .map_err(|error| describe(&error))?;
        Ok(Self {
            path: path.to_owned(),
            writer,
            thread: Mutex::new(Some(thread)),
            readers: Arc::default(),
            reading: Arc::new(Semaphore::new(READERS)),
        })
    }

    /// Run `job` in the writer. Once its changes are on disk `done` runs,
    /// even if the request that asked for them is gone by then.
    pub async fn write<T: Send + 'static>(
        &self,
        job: impl FnOnce(&Connection) -> Result<T> + Send + 'static,
        done: impl FnOnce(&T) + Send + 'static,
    ) -> Result<T> {
        let (answer, wait) = oneshot::channel();
        let job: Job = Box::new(move |conn| {
            let result = in_savepoint(conn, job);
            Box::new(move |committed| {
                let result = match result {
                    Ok(value) if committed => {
                        done(&value);
                        Ok(value)
                    }
                    Ok(_) => Err(Error::internal("the transaction was not committed")),
                    Err(error) => Err(error),
                };
                let _ = answer.send(result);
            })
        });
        self.writer
            .send(Message::Job(job))
            .await
            .map_err(|_| Error::internal("the database is closed"))?;
        wait.await
            .map_err(|_| Error::internal("the database dropped a write"))?
    }

    /// Run `job` on a reader, within one snapshot.
    pub async fn read<T: Send + 'static>(
        &self,
        job: impl FnOnce(&Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let permit = Arc::clone(&self.reading)
            .acquire_owned()
            .await
            .map_err(Error::internal)?;
        let readers = Arc::clone(&self.readers);
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let idle = lock(&readers).pop();
            let conn = match idle {
                Some(conn) => conn,
                None => open_reader(&path)?,
            };
            let snapshot = conn.unchecked_transaction()?;
            let result = job(&snapshot);
            snapshot.finish()?;
            lock(&readers).push(conn);
            result
        })
        .await
        .map_err(Error::internal)?
    }

    /// Finish the queued writes and close the file.
    pub async fn close(&self) {
        let _ = self.writer.send(Message::Stop).await;
        let thread = lock(&self.thread).take();
        lock(&self.readers).clear();
        if let Some(thread) = thread {
            let _ = tokio::task::spawn_blocking(move || thread.join()).await;
        }
    }
}

fn in_savepoint<T>(conn: &Connection, job: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
    conn.prepare_cached("SAVEPOINT job")?.execute([])?;
    let result = catch_unwind(AssertUnwindSafe(|| job(conn)))
        .unwrap_or_else(|_| Err(Error::internal("a write panicked")));
    // A full disk or an I/O error may have ended the whole transaction.
    if !conn.is_autocommit() {
        if result.is_err() {
            conn.prepare_cached("ROLLBACK TO job")?.execute([])?;
        }
        conn.prepare_cached("RELEASE job")?.execute([])?;
    }
    result
}

fn write_loop(conn: &Connection, mut queue: mpsc::Receiver<Message>) {
    let mut stop = false;
    let mut finished: Vec<After> = Vec::with_capacity(MAX_BATCH);
    while !stop {
        let Some(mut message) = queue.blocking_recv() else {
            break;
        };
        // If this fails, savepoints below run on their own and the commit
        // fails, so every job of the batch is answered with an error.
        let begun = conn.execute_batch("BEGIN IMMEDIATE");
        if let Err(error) = &begun {
            tracing::error!(%error, "could not start a transaction");
        }
        loop {
            match message {
                Message::Stop => stop = true,
                Message::Job(_) if begun.is_err() => {}
                Message::Job(job) => finished.push(job(conn)),
            }
            if stop || finished.len() >= MAX_BATCH || conn.is_autocommit() {
                break;
            }
            match queue.try_recv() {
                Ok(next) => message = next,
                Err(_) => break,
            }
        }
        let committed = begun.is_ok()
            && !conn.is_autocommit()
            && match conn.execute_batch("COMMIT") {
                Ok(()) => true,
                Err(error) => {
                    tracing::error!(%error, "could not commit");
                    false
                }
            };
        if !conn.is_autocommit() {
            let _ = conn.execute_batch("ROLLBACK");
        }
        for after in finished.drain(..) {
            // An effect that panics must not take the writer with it.
            let _ = catch_unwind(AssertUnwindSafe(|| after(committed)));
        }
    }
    let _ = conn.execute_batch("PRAGMA optimize; PRAGMA wal_checkpoint(TRUNCATE);");
}

/// Create the database readable by its owner alone; SQLite gives its side
/// files the same mode.
fn create_private(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .map(drop)
}

fn configure(conn: &Connection, cache_kib: u32) -> rusqlite::Result<()> {
    conn.set_prepared_statement_cache_capacity(64);
    conn.busy_timeout(std::time::Duration::from_secs(10))?;
    conn.execute_batch(&format!(
        "PRAGMA trusted_schema = OFF; PRAGMA temp_store = MEMORY; PRAGMA cache_size = -{cache_kib};"
    ))
}

fn open_writer(path: &Path) -> std::result::Result<Connection, String> {
    let open = || -> rusqlite::Result<(Connection, i64)> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        configure(&conn, 8192)?;
        // The page size and vacuum mode only take before the first table.
        conn.execute_batch(
            "PRAGMA page_size = 8192;
             PRAGMA auto_vacuum = INCREMENTAL;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA secure_delete = FAST;
             PRAGMA journal_size_limit = 67108864;",
        )?;
        let version = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        Ok((conn, version))
    };
    let (conn, version) = open().map_err(|error| error.to_string())?;
    match version {
        0 => conn
            .execute_batch(&format!("BEGIN IMMEDIATE; {SCHEMA} COMMIT;"))
            .map_err(|error| error.to_string())?,
        1 => {}
        newer => return Err(format!("made by a newer version (schema {newer})")),
    }
    Ok(conn)
}

fn open_reader(path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    configure(&conn, 2048)?;
    conn.execute_batch("PRAGMA query_only = ON;")?;
    Ok(conn)
}

/// Write a consistent copy of a database, even one in use, to a new file.
pub fn backup(from: &Path, to: &Path) -> std::result::Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    // VACUUM INTO takes an empty file, which this makes private first.
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(to)
        .map_err(|error| format!("{}: {error}", to.display()))?;
    let copy = || -> rusqlite::Result<()> {
        let conn = Connection::open_with_flags(from, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        conn.busy_timeout(std::time::Duration::from_secs(30))?;
        conn.execute("VACUUM INTO ?1", [to.to_string_lossy()])?;
        Ok(())
    };
    copy().map_err(|error| {
        let _ = std::fs::remove_file(to);
        error.to_string()
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn a_failed_write_undoes_only_itself() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Db::open(&dir.path().join("t.db")).unwrap());
        let effects = Arc::new(AtomicUsize::new(0));
        let writes = (0..50u8).map(|n| {
            let (db, effects) = (Arc::clone(&db), Arc::clone(&effects));
            async move {
                db.write(
                    move |conn| {
                        conn.execute("INSERT INTO deleted_groups VALUES (?1)", [[n].as_slice()])?;
                        match n % 5 {
                            0 => Err(Error::bad_request("no")),
                            1 => panic!("boom"),
                            _ => Ok(()),
                        }
                    },
                    move |()| {
                        effects.fetch_add(1, Ordering::SeqCst);
                    },
                )
                .await
            }
        });
        let results = futures_util::future::join_all(writes).await;
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 30);
        assert_eq!(effects.load(Ordering::SeqCst), 30);
        let kept: i64 = db
            .read(|conn| {
                Ok(conn.query_row("SELECT count(*) FROM deleted_groups", [], |row| row.get(0))?)
            })
            .await
            .unwrap();
        assert_eq!(kept, 30);
        db.close().await;
        backup(&dir.path().join("t.db"), &dir.path().join("copy.db")).unwrap();
        assert!(backup(&dir.path().join("t.db"), &dir.path().join("copy.db")).is_err());
    }
}
