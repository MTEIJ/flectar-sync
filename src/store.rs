//! What the server keeps, as functions over a connection. The callers decide
//! which run in the writer.

use crate::error::{Error, Result};
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use flectar_mail_sync_proto::{Bytes, Conflict, ErrorCode};
use rusqlite::{Connection, OptionalExtension, params};
use std::io::Write as _;

/// Counted on top of the bytes of each record, tombstone and operation.
pub const ROW_BYTES: u64 = 256;
/// A page of records ends before it would hold more than this.
const PAGE_BYTES: usize = 2 * 1024 * 1024;
const SEQ_BITS: u32 = 40;
const MAX_SEQ: u64 = (1 << SEQ_BITS) - 1;
const MAX_GID: i64 = (1 << (63 - SEQ_BITS)) - 1;

pub type Id = [u8; 16];

fn row_id(gid: i64, seq: u64) -> i64 {
    // Both fit: `create_group` and `commit` refuse larger ones.
    gid << SEQ_BITS | seq.min(MAX_SEQ) as i64
}

fn seq_of(row_id: i64) -> u64 {
    row_id as u64 & MAX_SEQ
}

#[derive(Clone, Debug)]
pub struct Group {
    pub gid: i64,
    pub group_id: Id,
    pub high_seq: u64,
    pub horizon: u64,
    pub bytes: u64,
    pub epoch: u64,
    pub head_index: u64,
    pub head_hash: [u8; 32],
    pub last_login: i64,
}

const GROUP: &str = "SELECT id, group_id, high_seq, horizon, bytes, epoch, head_index, head_hash, last_login FROM groups";

fn group_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Group> {
    Ok(Group {
        gid: row.get(0)?,
        group_id: row.get(1)?,
        high_seq: row.get(2)?,
        horizon: row.get(3)?,
        bytes: row.get(4)?,
        epoch: row.get(5)?,
        head_index: row.get(6)?,
        head_hash: row.get(7)?,
        last_login: row.get(8)?,
    })
}

/// The group, or `410` if it is gone: only sessions ask, and they outlive it.
pub fn group(conn: &Connection, gid: i64) -> Result<Group> {
    conn.prepare_cached(&format!("{GROUP} WHERE id = ?1"))?
        .query_row([gid], group_row)
        .optional()?
        .ok_or_else(Error::group_deleted)
}

pub fn group_by_id(conn: &Connection, group_id: &Id) -> Result<Option<Group>> {
    Ok(conn
        .prepare_cached(&format!("{GROUP} WHERE group_id = ?1"))?
        .query_row([group_id], group_row)
        .optional()?)
}

pub fn group_by_recovery(conn: &Connection, key: &[u8; 32]) -> Result<Option<Group>> {
    Ok(conn
        .prepare_cached(&format!("{GROUP} WHERE recovery_key = ?1"))?
        .query_row([key], group_row)
        .optional()?)
}

pub fn is_deleted(conn: &Connection, group_id: &Id) -> Result<bool> {
    Ok(conn
        .prepare_cached("SELECT 1 FROM deleted_groups WHERE group_id = ?1")?
        .exists([group_id])?)
}

/// A device's key, and whether the chain removed it.
pub fn device(conn: &Connection, gid: i64, device_id: &Id) -> Result<Option<([u8; 32], bool)>> {
    Ok(conn
        .prepare_cached("SELECT sign_key, removed FROM devices WHERE gid = ?1 AND device_id = ?2")?
        .query_row(params![gid, device_id], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .optional()?)
}

pub fn device_count(conn: &Connection, gid: i64) -> Result<u32> {
    Ok(conn
        .prepare_cached("SELECT count(*) FROM devices WHERE gid = ?1 AND NOT removed")?
        .query_row([gid], |row| row.get(0))?)
}

pub fn touch(conn: &Connection, gid: i64, now: i64) -> Result<()> {
    conn.prepare_cached("UPDATE groups SET last_login = ?2 WHERE id = ?1")?
        .execute(params![gid, now])?;
    Ok(())
}

pub struct NewGroup {
    pub group_id: Id,
    pub recovery_key: [u8; 32],
    pub device_id: Id,
    pub device_key: [u8; 32],
    pub head_hash: [u8; 32],
    pub op: Vec<u8>,
    pub signatures: Vec<u8>,
    pub wraps: Vec<(Id, Vec<u8>)>,
}

pub fn create_group(
    conn: &Connection,
    new: &NewGroup,
    max_groups: Option<u64>,
    now: i64,
) -> Result<()> {
    if is_deleted(conn, &new.group_id)? || group_by_id(conn, &new.group_id)?.is_some() {
        return Err(Error::conflict("the group id is taken"));
    }
    if group_by_recovery(conn, &new.recovery_key)?.is_some() {
        return Err(Error::conflict("the recovery key belongs to another group"));
    }
    if let Some(max) = max_groups {
        let groups: u64 = conn.query_row("SELECT count(*) FROM groups", [], |row| row.get(0))?;
        if groups >= max {
            return Err(Error::forbidden("this server takes no new groups"));
        }
    }
    let bytes = op_bytes(&new.op, &new.signatures);
    conn.prepare_cached(
        "INSERT INTO groups (group_id, recovery_key, bytes, head_hash, last_login)
         VALUES (?1, ?2, ?3, ?4, ?5)",
    )?
    .execute(params![
        new.group_id,
        new.recovery_key,
        bytes,
        new.head_hash,
        now
    ])?;
    let gid = conn.last_insert_rowid();
    if gid > MAX_GID {
        return Err(Error::server_full());
    }
    add_device(conn, gid, &new.device_id, &new.device_key)?;
    insert_op(conn, gid, 0, &new.op, &new.signatures)?;
    put_wraps(conn, gid, &new.wraps)
}

pub fn op_bytes(op: &[u8], signatures: &[u8]) -> u64 {
    (op.len() + signatures.len()) as u64 + ROW_BYTES
}

fn insert_op(conn: &Connection, gid: i64, index: u64, op: &[u8], signatures: &[u8]) -> Result<()> {
    conn.prepare_cached("INSERT INTO ops (id, op, signatures) VALUES (?1, ?2, ?3)")?
        .execute(params![row_id(gid, index), op, signatures])?;
    Ok(())
}

fn add_device(conn: &Connection, gid: i64, id: &Id, key: &[u8; 32]) -> Result<()> {
    conn.prepare_cached("INSERT INTO devices (gid, device_id, sign_key) VALUES (?1, ?2, ?3)")?
        .execute(params![gid, id, key])?;
    Ok(())
}

fn put_wraps(conn: &Connection, gid: i64, wraps: &[(Id, Vec<u8>)]) -> Result<()> {
    let mut insert = conn.prepare_cached(
        "INSERT OR REPLACE INTO wraps (gid, target, ciphertext) VALUES (?1, ?2, ?3)",
    )?;
    for (target, ciphertext) in wraps {
        insert.execute(params![gid, target, ciphertext])?;
    }
    Ok(())
}

fn drop_wrap(conn: &Connection, gid: i64, target: &Id) -> Result<()> {
    conn.prepare_cached("DELETE FROM wraps WHERE gid = ?1 AND target = ?2")?
        .execute(params![gid, target])?;
    Ok(())
}

/// The wrap of the current epoch; older ones are dropped with each rotation.
pub fn wrap(conn: &Connection, gid: i64, target: &Id) -> Result<Option<Vec<u8>>> {
    Ok(conn
        .prepare_cached("SELECT ciphertext FROM wraps WHERE gid = ?1 AND target = ?2")?
        .query_row(params![gid, target], |row| row.get(0))
        .optional()?)
}

/// What an operation changes besides the chain itself.
pub enum Effect {
    AddDevice { id: Id, key: [u8; 32] },
    RemoveDevice { id: Id },
    Rotate { epoch: u64 },
    ResetRecovery { key: [u8; 32] },
    DeleteGroup,
    None,
}

pub struct Append {
    pub index: u64,
    /// The head the operation was checked against.
    pub prev_hash: [u8; 32],
    pub hash: [u8; 32],
    pub op: Vec<u8>,
    pub signatures: Vec<u8>,
    pub wraps: Vec<(Id, Vec<u8>)>,
    pub effect: Effect,
    /// The most bytes the group may hold after it, if held to the quota.
    pub max_bytes: Option<u64>,
}

/// Add an operation to the chain and carry out what it says. Returns the ids
/// of files that went with it.
pub fn append(conn: &Connection, gid: i64, append: &Append) -> Result<Vec<Id>> {
    let group = group(conn, gid)?;
    if group.head_index + 1 != append.index || group.head_hash != append.prev_hash {
        return Err(Error::conflict("the chain moved on"));
    }
    let bytes = group.bytes + op_bytes(&append.op, &append.signatures);
    if append.max_bytes.is_some_and(|max| bytes > max) {
        return Err(Error::quota("the group is over its storage quota"));
    }
    if matches!(append.effect, Effect::DeleteGroup) {
        return delete_group(conn, gid);
    }
    insert_op(conn, gid, append.index, &append.op, &append.signatures)?;
    match &append.effect {
        Effect::AddDevice { id, key } => add_device(conn, gid, id, key)?,
        Effect::RemoveDevice { id } => {
            conn.prepare_cached(
                "UPDATE devices SET removed = 1 WHERE gid = ?1 AND device_id = ?2",
            )?
            .execute(params![gid, id])?;
            drop_wrap(conn, gid, id)?;
        }
        Effect::Rotate { epoch } => {
            conn.prepare_cached("UPDATE groups SET epoch = ?2 WHERE id = ?1")?
                .execute(params![gid, epoch])?;
            conn.prepare_cached("DELETE FROM wraps WHERE gid = ?1")?
                .execute([gid])?;
        }
        Effect::ResetRecovery { key } => {
            if group_by_recovery(conn, key)?.is_some_and(|other| other.gid != gid) {
                return Err(Error::conflict("the recovery key belongs to another group"));
            }
            conn.prepare_cached("UPDATE groups SET recovery_key = ?2 WHERE id = ?1")?
                .execute(params![gid, key])?;
            drop_wrap(conn, gid, &flectar_mail_sync_crypto::RECOVERY_ID)?;
        }
        Effect::DeleteGroup | Effect::None => {}
    }
    put_wraps(conn, gid, &append.wraps)?;
    conn.prepare_cached(
        "UPDATE groups SET head_index = ?2, head_hash = ?3, bytes = ?4 WHERE id = ?1",
    )?
    .execute(params![gid, append.index, append.hash, bytes])?;
    Ok(Vec::new())
}

/// Erase a group, leaving only the mark that keeps its id from being used
/// again. Returns the ids of its files.
pub fn delete_group(conn: &Connection, gid: i64) -> Result<Vec<Id>> {
    let group = group(conn, gid)?;
    let files = conn
        .prepare_cached("SELECT id FROM files WHERE gid = ?1")?
        .query_map([gid], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for table in ["records", "ops"] {
        conn.execute(
            &format!("DELETE FROM {table} WHERE id BETWEEN ?1 AND ?2"),
            [row_id(gid, 0), row_id(gid, MAX_SEQ)],
        )?;
    }
    for table in ["files", "wraps", "devices"] {
        conn.execute(&format!("DELETE FROM {table} WHERE gid = ?1"), [gid])?;
    }
    conn.execute("DELETE FROM groups WHERE id = ?1", [gid])?;
    conn.execute(
        "INSERT INTO deleted_groups (group_id) VALUES (?1)",
        [group.group_id],
    )?;
    Ok(files)
}

/// The stored chain: each operation and its joined signatures.
pub fn chain(conn: &Connection, gid: i64) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    Ok(conn
        .prepare_cached("SELECT op, signatures FROM ops WHERE id BETWEEN ?1 AND ?2 ORDER BY id")?
        .query_map([row_id(gid, 0), row_id(gid, MAX_SEQ)], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?
        .collect::<rusqlite::Result<_>>()?)
}

pub struct Item {
    pub record_id: Id,
    pub expected_seq: u64,
    /// `None` deletes the record.
    pub put: Option<Put>,
}

pub struct Put {
    pub tag: Id,
    pub epoch: u64,
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

/// Store every item or none. Returns the sequence number before the first;
/// the items get the ones after it, in order.
pub fn commit(
    conn: &Connection,
    gid: i64,
    device_id: &Id,
    items: &[Item],
    max_bytes: u64,
    now: i64,
) -> Result<u64> {
    let group = group(conn, gid)?;
    // The session may have been checked before the device's removal.
    if !matches!(device(conn, gid, device_id)?, Some((_, false))) {
        return Err(Error::unauthorized());
    }
    if items
        .iter()
        .filter_map(|item| item.put.as_ref())
        .any(|put| put.epoch != group.epoch)
    {
        return Err(Error::new(
            StatusCode::CONFLICT,
            ErrorCode::StaleEpoch,
            "a record was sealed for another epoch than the current one",
        ));
    }
    let mut find = conn.prepare_cached(
        "SELECT id, octet_length(ciphertext) FROM records WHERE gid = ?1 AND record_id = ?2",
    )?;
    let mut bytes = group.bytes;
    let mut stale = Vec::new();
    let mut replaced = Vec::with_capacity(items.len());
    for item in items {
        let current: Option<(i64, Option<u64>)> = find
            .query_row(params![gid, item.record_id], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()?;
        let current_seq = current.map_or(0, |(id, _)| seq_of(id));
        if current_seq != item.expected_seq {
            stale.push(Conflict {
                record_id: Bytes::from(item.record_id),
                current_seq,
            });
            continue;
        }
        if let Some((id, ciphertext)) = current {
            replaced.push(id);
            bytes = bytes.saturating_sub(row_bytes(ciphertext));
        }
        bytes += row_bytes(item.put.as_ref().map(|put| put.ciphertext.len() as u64));
    }
    if !stale.is_empty() {
        return Err(Error {
            conflicts: stale,
            ..Error::conflict("records changed since they were read")
        });
    }
    if bytes > max_bytes && bytes > group.bytes {
        return Err(Error::quota("the group is over its storage quota"));
    }
    let high_seq = group.high_seq + items.len() as u64;
    if high_seq >= MAX_SEQ {
        return Err(Error::internal("a group ran out of sequence numbers"));
    }
    let mut delete = conn.prepare_cached("DELETE FROM records WHERE id = ?1")?;
    for id in replaced {
        delete.execute([id])?;
    }
    let mut insert = conn.prepare_cached(
        "INSERT INTO records (id, gid, record_id, deleted_at, epoch, tag, nonce, ciphertext)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )?;
    for (seq, item) in (group.high_seq + 1..).zip(items) {
        let put = item.put.as_ref();
        insert.execute(params![
            row_id(gid, seq),
            gid,
            item.record_id,
            put.is_none().then_some(now),
            put.map(|put| put.epoch),
            put.map(|put| put.tag),
            put.map(|put| put.nonce),
            put.map(|put| &put.ciphertext),
        ])?;
    }
    conn.prepare_cached("UPDATE groups SET high_seq = ?2, bytes = ?3 WHERE id = ?1")?
        .execute(params![gid, high_seq, bytes])?;
    Ok(group.high_seq)
}

/// What a record counts for: its tag, nonce and ciphertext and a flat rate,
/// or for a tombstone the flat rate alone.
fn row_bytes(ciphertext: Option<u64>) -> u64 {
    ROW_BYTES + ciphertext.map_or(0, |len| len + 16 + 24)
}

fn put_base64(out: &mut Vec<u8>, value: &[u8]) {
    let start = out.len();
    out.resize(start + value.len().div_ceil(3) * 4, 0);
    let written = URL_SAFE_NO_PAD
        .encode_slice(value, &mut out[start..])
        .unwrap_or(0);
    out.truncate(start + written);
}

/// A `changes` page as JSON, written straight from the database's memory:
/// pages are large, and this is the server's busiest path.
pub fn changes_page(conn: &Connection, gid: i64, since: u64, limit: u32) -> Result<Vec<u8>> {
    let group = group(conn, gid)?;
    if since > 0 && since < group.horizon {
        return Err(Error::new(
            StatusCode::GONE,
            ErrorCode::Gone,
            "deletions since then were dropped; read again from 0",
        ));
    }
    let mut out = Vec::with_capacity(if since < group.high_seq {
        64 * 1024
    } else {
        64
    });
    out.extend_from_slice(b"{\"records\":[");
    let mut select = conn.prepare_cached(
        "SELECT id, record_id, epoch, tag, nonce, ciphertext FROM records
         WHERE id > ?1 AND id <= ?2 ORDER BY id",
    )?;
    let mut rows = select.query([row_id(gid, since), row_id(gid, MAX_SEQ)])?;
    let mut count = 0;
    let mut bytes = 0;
    let mut more = false;
    while let Some(row) = rows.next()? {
        let ciphertext = row.get_ref(5)?.as_blob_or_null().map_err(Error::internal)?;
        bytes += ROW_BYTES as usize + ciphertext.map_or(0, <[u8]>::len);
        if count == limit || (count > 0 && bytes > PAGE_BYTES) {
            more = true;
            break;
        }
        let blob =
            |index| -> Result<&[u8]> { row.get_ref(index)?.as_blob().map_err(Error::internal) };
        if count > 0 {
            out.push(b',');
        }
        out.extend_from_slice(b"{\"recordId\":\"");
        put_base64(&mut out, blob(1)?);
        let _ = write!(out, "\",\"seq\":{}", seq_of(row.get(0)?));
        match ciphertext {
            None => out.extend_from_slice(b",\"deleted\":true}"),
            Some(ciphertext) => {
                let _ = write!(out, ",\"epoch\":{},\"tag\":\"", row.get::<_, u64>(2)?);
                put_base64(&mut out, blob(3)?);
                out.extend_from_slice(b"\",\"nonce\":\"");
                put_base64(&mut out, blob(4)?);
                out.extend_from_slice(b"\",\"ciphertext\":\"");
                put_base64(&mut out, ciphertext);
                out.extend_from_slice(b"\"}");
            }
        }
        count += 1;
    }
    let _ = write!(out, "],\"highSeq\":{},\"more\":{more}}}", group.high_seq);
    Ok(out)
}

/// An `ops` page as JSON.
pub fn ops_page(conn: &Connection, gid: i64, since: u64, limit: u32) -> Result<Vec<u8>> {
    group(conn, gid)?;
    let mut out = Vec::with_capacity(16 * 1024);
    out.extend_from_slice(b"{\"ops\":[");
    let mut select = conn.prepare_cached(
        "SELECT id, op, signatures FROM ops WHERE id >= ?1 AND id <= ?2 ORDER BY id",
    )?;
    let mut rows = select.query([row_id(gid, since), row_id(gid, MAX_SEQ)])?;
    let mut count = 0;
    let mut bytes = 0;
    let mut more = false;
    while let Some(row) = rows.next()? {
        let op = row.get_ref(1)?.as_blob().map_err(Error::internal)?;
        let signatures = row.get_ref(2)?.as_blob().map_err(Error::internal)?;
        bytes += op.len() + signatures.len();
        if count == limit || (count > 0 && bytes > PAGE_BYTES) {
            more = true;
            break;
        }
        if count > 0 {
            out.push(b',');
        }
        let _ = write!(out, "{{\"index\":{},\"op\":\"", seq_of(row.get(0)?));
        put_base64(&mut out, op);
        out.extend_from_slice(b"\",\"signatures\":[");
        for (n, signature) in signatures.chunks(64).enumerate() {
            out.extend_from_slice(if n > 0 { b",\"" } else { b"\"" });
            put_base64(&mut out, signature);
            out.push(b'"');
        }
        out.extend_from_slice(b"]}");
        count += 1;
    }
    let _ = write!(out, "],\"more\":{more}}}");
    Ok(out)
}

#[derive(Clone, Copy, Debug)]
pub struct File {
    pub size: u64,
    pub confirmed: bool,
}

pub fn create_file(
    conn: &Connection,
    gid: i64,
    id: &Id,
    size: u64,
    (max_bytes, max_files): (u64, u64),
    now: i64,
) -> Result<()> {
    group(conn, gid)?;
    let (files, bytes): (u64, u64) = conn
        .prepare_cached("SELECT count(*), coalesce(sum(size), 0) FROM files WHERE gid = ?1")?
        .query_row([gid], |row| Ok((row.get(0)?, row.get(1)?)))?;
    if files >= max_files {
        return Err(Error::quota("the group holds too many files"));
    }
    if bytes.saturating_add(size) > max_bytes {
        return Err(Error::quota("the group is over its file quota"));
    }
    conn.prepare_cached("INSERT INTO files (id, gid, size, created) VALUES (?1, ?2, ?3, ?4)")?
        .execute(params![id, gid, size, now])?;
    Ok(())
}

/// A file, of `gid` if one is given.
pub fn file(conn: &Connection, gid: Option<i64>, id: &Id) -> Result<Option<File>> {
    Ok(conn
        .prepare_cached(
            "SELECT size, confirmed IS NOT NULL FROM files WHERE id = ?1 AND gid = coalesce(?2, gid)",
        )?
        .query_row(params![id, gid], |row| {
            Ok(File {
                size: row.get(0)?,
                confirmed: row.get(1)?,
            })
        })
        .optional()?)
}

pub fn confirm_file(conn: &Connection, id: &Id, now: i64) -> Result<()> {
    let known = conn
        .prepare_cached("UPDATE files SET confirmed = coalesce(confirmed, ?2) WHERE id = ?1")?
        .execute(params![id, now])?;
    if known == 0 {
        return Err(Error::not_found("no such file"));
    }
    Ok(())
}

pub fn delete_file(conn: &Connection, gid: i64, id: &Id) -> Result<bool> {
    Ok(conn
        .prepare_cached("DELETE FROM files WHERE id = ?1 AND gid = ?2")?
        .execute(params![id, gid])?
        > 0)
}

/// Drop files past their lifetime and room nobody filled. Returns their ids.
pub fn expire_files(conn: &Connection, confirmed: i64, created: i64) -> Result<Vec<Id>> {
    Ok(conn
        .prepare(
            "DELETE FROM files WHERE confirmed < ?1 OR (confirmed IS NULL AND created < ?2)
             RETURNING id",
        )?
        .query_map([confirmed, created], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

/// Drop up to `limit` tombstones made before `cutoff`, raising the horizon of
/// their groups. Returns how many went.
pub fn drop_tombstones(conn: &Connection, cutoff: i64, limit: u32) -> Result<usize> {
    let ids: Vec<(i64, i64)> = conn
        .prepare_cached("SELECT id, gid FROM records WHERE deleted_at < ?1 LIMIT ?2")?
        .query_map(params![cutoff, limit], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (id, gid) in &ids {
        conn.prepare_cached("DELETE FROM records WHERE id = ?1")?
            .execute([id])?;
        conn.prepare_cached(
            "UPDATE groups SET horizon = max(horizon, ?2), bytes = max(0, bytes - ?3) WHERE id = ?1",
        )?
        .execute(params![gid, seq_of(*id), ROW_BYTES])?;
    }
    Ok(ids.len())
}

pub fn unused_groups(conn: &Connection, cutoff: i64) -> Result<Vec<i64>> {
    Ok(conn
        .prepare("SELECT id FROM groups WHERE last_login < ?1")?
        .query_map([cutoff], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}
