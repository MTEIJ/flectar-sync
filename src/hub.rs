//! Sessions, and per group what its connected devices share.
//!
//! All of it lives in memory: after a restart devices log in again. Tokens
//! are kept only as SHA-256 hashes.

use crate::error::{Error, Result};
use crate::limit::lock;
use crate::store::{Group, Id};
use crate::util;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, watch};

pub const SESSION_LIFETIME: Duration = Duration::from_secs(60 * 60);
const SESSIONS_PER_DEVICE: usize = 16;
/// KiB of commit bodies a group may have in memory at once.
pub const GROUP_BODY_KIB: u32 = 16 * 1024;

/// What event streams report.
#[derive(Clone, Copy, Debug, Default)]
pub struct News {
    pub high_seq: u64,
    pub head_index: u64,
    /// Goes up when every stream of the group must end.
    pub ended: u64,
}

#[derive(Debug)]
pub struct Hub {
    pub news: watch::Sender<News>,
    pub deleted: AtomicBool,
    pub streams: Arc<AtomicUsize>,
    pub in_flight: Arc<AtomicUsize>,
    pub heavy: Arc<Semaphore>,
    heavy_slots: AtomicUsize,
    pub bodies: Arc<Semaphore>,
}

#[derive(Debug)]
pub struct Session {
    pub gid: i64,
    pub group_id: Id,
    /// `None` for recovery.
    pub device: Option<Id>,
    pub hub: Arc<Hub>,
    pub max_in_flight: usize,
    pub max_streams: usize,
    token_hash: [u8; 32],
    expires: Instant,
}

type Principal = (i64, Option<Id>);

#[derive(Default)]
struct Inner {
    by_token: HashMap<[u8; 32], Arc<Session>>,
    by_principal: HashMap<Principal, VecDeque<[u8; 32]>>,
    hubs: HashMap<i64, Weak<Hub>>,
    /// Goes up with every change that could make a login checked before it
    /// wrong.
    generation: u64,
}

#[derive(Default)]
pub struct Sessions(Mutex<Inner>);

impl Sessions {
    /// Read before checking a login against the database.
    pub fn generation(&self) -> u64 {
        lock(&self.0).generation
    }

    /// Open a session, or `None` if memberships changed since `generation`
    /// was read: the login must then be checked again.
    pub fn open(
        &self,
        generation: u64,
        group: &Group,
        device: Option<Id>,
        devices: u32,
    ) -> Result<Option<String>> {
        let token: [u8; 32] = util::random()?;
        let token_hash = util::sha256(&token);
        let devices = devices as usize;
        let mut inner = lock(&self.0);
        if inner.generation != generation {
            return Ok(None);
        }
        let hub = inner.hubs.get(&group.gid).and_then(Weak::upgrade);
        let slots = devices.clamp(2, 8);
        let hub = hub.unwrap_or_else(|| {
            let hub = Arc::new(Hub {
                news: watch::Sender::new(News {
                    high_seq: group.high_seq,
                    head_index: group.head_index,
                    ended: 0,
                }),
                deleted: AtomicBool::new(false),
                streams: Arc::default(),
                in_flight: Arc::default(),
                heavy: Arc::new(Semaphore::new(slots)),
                heavy_slots: AtomicUsize::new(slots),
                bodies: Arc::new(Semaphore::new(GROUP_BODY_KIB as usize)),
            });
            inner.hubs.insert(group.gid, Arc::downgrade(&hub));
            hub
        });
        // Only ever changed under the lock.
        let before = hub.heavy_slots.load(Ordering::Relaxed);
        if slots > before {
            hub.heavy.add_permits(slots - before);
            hub.heavy_slots.store(slots, Ordering::Relaxed);
        }
        let queue = inner.by_principal.entry((group.gid, device)).or_default();
        queue.push_back(token_hash);
        let oldest = if queue.len() > SESSIONS_PER_DEVICE {
            queue.pop_front()
        } else {
            None
        };
        if let Some(oldest) = oldest {
            inner.by_token.remove(&oldest);
        }
        inner.by_token.insert(
            token_hash,
            Arc::new(Session {
                gid: group.gid,
                group_id: group.group_id,
                device,
                hub,
                max_in_flight: (devices * 4).clamp(8, 64),
                max_streams: (devices * 2).max(2),
                token_hash,
                expires: Instant::now() + SESSION_LIFETIME,
            }),
        );
        Ok(Some(URL_SAFE_NO_PAD.encode(token)))
    }

    pub fn find(&self, token: &str) -> Result<Arc<Session>> {
        // Looking up a hash tells nothing about the tokens near it.
        let mut raw = [0; 32];
        if token.len() != 43 || URL_SAFE_NO_PAD.decode_slice(token, &mut raw) != Ok(32) {
            return Err(Error::unauthorized());
        }
        lock(&self.0)
            .by_token
            .get(&util::sha256(&raw))
            .filter(|session| session.expires > Instant::now())
            .cloned()
            .ok_or_else(Error::unauthorized)
    }

    pub fn is_open(&self, session: &Session) -> bool {
        lock(&self.0).by_token.contains_key(&session.token_hash)
    }

    fn hub(&self, gid: i64) -> Option<Arc<Hub>> {
        lock(&self.0).hubs.get(&gid)?.upgrade()
    }

    pub fn committed(&self, gid: i64, high_seq: u64) {
        if let Some(hub) = self.hub(gid) {
            hub.news.send_if_modified(|news| {
                let newer = high_seq > news.high_seq;
                news.high_seq = news.high_seq.max(high_seq);
                newer
            });
        }
    }

    pub fn appended(&self, gid: i64, head_index: u64) {
        if let Some(hub) = self.hub(gid) {
            hub.news
                .send_modify(|news| news.head_index = news.head_index.max(head_index));
        }
    }

    /// End the sessions of a removed device, or of recovery after a reset.
    /// A removal also ends the group's streams, so devices look again.
    pub fn end(&self, gid: i64, device: Option<Id>) {
        let mut inner = lock(&self.0);
        inner.generation += 1;
        for token in inner
            .by_principal
            .remove(&(gid, device))
            .unwrap_or_default()
        {
            inner.by_token.remove(&token);
        }
        let hub = inner.hubs.get(&gid).and_then(Weak::upgrade);
        drop(inner);
        if let Some(hub) = hub.filter(|_| device.is_some()) {
            hub.news.send_modify(|news| news.ended += 1);
        }
    }

    /// Sessions of a deleted group stay, to answer that it was deleted.
    pub fn group_deleted(&self, gid: i64) {
        let mut inner = lock(&self.0);
        inner.generation += 1;
        let hub = inner.hubs.get(&gid).and_then(Weak::upgrade);
        drop(inner);
        if let Some(hub) = hub {
            hub.deleted.store(true, Ordering::Release);
            hub.news.send_modify(|news| news.ended += 1);
        }
    }

    pub fn purge(&self) {
        let now = Instant::now();
        let mut inner = lock(&self.0);
        let inner = &mut *inner;
        inner.by_token.retain(|_, session| session.expires > now);
        let by_token = &inner.by_token;
        inner.by_principal.retain(|_, queue| {
            queue.retain(|token| by_token.contains_key(token));
            !queue.is_empty()
        });
        inner.hubs.retain(|_, hub| hub.strong_count() > 0);
    }
}

/// One of a counted number of things, given back when dropped.
#[derive(Debug)]
pub struct Counted(Arc<AtomicUsize>);

impl Counted {
    pub fn take(count: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        count
            .try_update(Ordering::AcqRel, Ordering::Relaxed, |taken| {
                (taken < max).then_some(taken + 1)
            })
            .ok()
            .map(|_| Self(Arc::clone(count)))
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}
