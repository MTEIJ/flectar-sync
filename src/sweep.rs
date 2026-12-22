//! Regular cleaning: what expired in memory each minute, on disk each hour.

use crate::api::{App, FILE_LIFETIME};
use crate::error::Result;
use crate::store;
use crate::util::{DAY_MS, now_ms};
use rusqlite::OptionalExtension;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

const TOMBSTONE_DAYS: i64 = 180;
const UNUSED_GROUP_DAYS: i64 = 2 * 365;
const UNCONFIRMED_MS: i64 = 60 * 60 * 1000;
/// Work per transaction, so writes of devices never wait long.
const SLICE: u32 = 500;
const VACUUM_PAGES: u32 = 256;
const MINUTES_PER_SWEEP: u32 = 60;

pub async fn run(app: Arc<App>) {
    let mut minute = tokio::time::interval(Duration::from_secs(60));
    minute.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut until_sweep = 0;
    loop {
        tokio::select! {
            _ = minute.tick() => {}
            () = app.shutdown.cancelled() => return,
        }
        app.purge();
        if until_sweep == 0 {
            until_sweep = MINUTES_PER_SWEEP;
            tokio::select! {
                result = sweep(&app) => if result.is_err() {
                    tracing::warn!("a sweep failed; the next one tries again");
                },
                () = app.shutdown.cancelled() => return,
            }
        }
        until_sweep -= 1;
    }
}

pub async fn sweep(app: &Arc<App>) -> Result<()> {
    let now = now_ms();
    let cutoff = now - TOMBSTONE_DAYS * DAY_MS;
    loop {
        let dropped = app
            .db
            .write(
                move |conn| store::drop_tombstones(conn, cutoff, SLICE),
                |_| {},
            )
            .await?;
        if dropped < SLICE as usize {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    sweep_groups(app, now - UNUSED_GROUP_DAYS * DAY_MS).await?;
    sweep_files(app, now).await?;
    // Give freed pages back to the disk, a little at a time.
    loop {
        let left = app
            .db
            .write(
                |conn| {
                    let free = |conn: &rusqlite::Connection| {
                        conn.query_row("PRAGMA freelist_count", [], |row| row.get::<_, u32>(0))
                    };
                    let mut vacuum =
                        conn.prepare(&format!("PRAGMA incremental_vacuum({VACUUM_PAGES})"))?;
                    let mut rows = vacuum.query([])?;
                    while rows.next()?.is_some() {}
                    Ok(free(conn)?)
                },
                |_| {},
            )
            .await?;
        // Some free pages are left for the next writes to use.
        if left < 4 * VACUUM_PAGES {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Delete groups none of whose devices logged in for years.
async fn sweep_groups(app: &Arc<App>, cutoff: i64) -> Result<()> {
    for gid in app
        .db
        .read(move |conn| store::unused_groups(conn, cutoff))
        .await?
    {
        let sessions = Arc::clone(&app.sessions);
        let files = app
            .db
            .write(
                move |conn| {
                    // Someone may have logged in since.
                    let unused = conn
                        .query_row(
                            "SELECT 1 FROM groups WHERE id = ?1 AND last_login < ?2",
                            [gid, cutoff],
                            |_| Ok(()),
                        )
                        .optional()?;
                    match unused {
                        Some(()) => store::delete_group(conn, gid).map(Some),
                        None => Ok(None),
                    }
                },
                move |files| {
                    if files.is_some() {
                        sessions.group_deleted(gid);
                    }
                },
            )
            .await?;
        if let (Some(store), Some(files)) = (&app.files, files) {
            store.remove(files).await;
        }
    }
    Ok(())
}

async fn sweep_files(app: &Arc<App>, now: i64) -> Result<()> {
    let Some(files) = &app.files else {
        return Ok(());
    };
    let confirmed = now - FILE_LIFETIME.as_millis() as i64;
    let expired = app
        .db
        .write(
            move |conn| store::expire_files(conn, confirmed, now - UNCONFIRMED_MS),
            |_| {},
        )
        .await?;
    files.remove(expired).await;
    // Listed before the rows are read, so a new file is never an orphan.
    let store = Arc::clone(files);
    let on_disk = tokio::task::spawn_blocking(move || store.list())
        .await
        .map_err(crate::error::Error::internal)?
        .map_err(crate::error::Error::internal)?;
    let known: HashSet<store::Id> = app
        .db
        .read(|conn| {
            Ok(conn
                .prepare("SELECT id FROM files")?
                .query_map([], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()?)
        })
        .await?;
    files
        .remove(
            on_disk
                .into_iter()
                .filter(|id| !known.contains(id))
                .collect(),
        )
        .await;
    Ok(())
}
