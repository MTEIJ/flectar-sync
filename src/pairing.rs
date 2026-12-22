//! Pairing slots: short-lived mailboxes, in memory only.

use crate::error::{Error, Result};
use crate::limit::{Client, PerAddress, lock};
use crate::store::Id;
use crate::util;
use std::collections::HashMap;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

const LIFETIME: Duration = Duration::from_secs(600);
const MAX_MESSAGES: usize = 4;
const MAX_MESSAGE_BYTES: usize = 4096;
const MAX_WAITERS: usize = 4;
const CODES: u32 = 100_000_000;

struct Slot {
    messages: Vec<Vec<u8>>,
    code: Option<u32>,
    expires: Instant,
    expires_ms: i64,
    changed: Arc<Notify>,
    waiters: Arc<AtomicUsize>,
}

impl Drop for Slot {
    /// Whoever still waits learns that the slot is gone.
    fn drop(&mut self) {
        self.changed.notify_waiters();
    }
}

struct Inner {
    slots: PerAddress<Slot>,
    codes: HashMap<u32, Id>,
}

pub struct Pairing(Mutex<Inner>);

pub struct Created {
    pub slot_id: Id,
    pub code: Option<String>,
    pub expires_at: i64,
}

pub struct Messages {
    pub messages: Vec<Vec<u8>>,
    pub expires_at: i64,
}

fn gone() -> Error {
    Error::not_found("no such pairing")
}

impl Default for Pairing {
    fn default() -> Self {
        Self(Mutex::new(Inner {
            slots: PerAddress::new(8, 4096),
            codes: HashMap::new(),
        }))
    }
}

impl Pairing {
    pub fn create(&self, client: Client, with_code: bool) -> Result<Created> {
        let slot_id: Id = util::random()?;
        let expires = Instant::now() + LIFETIME;
        let expires_at = util::now_ms() + LIFETIME.as_millis() as i64;
        let mut inner = lock(&self.0);
        let code = if with_code {
            loop {
                // Drawn again past the last multiple, so all are as likely.
                let drawn = u32::from_le_bytes(util::random()?);
                let code = drawn % CODES;
                if drawn < u32::MAX - u32::MAX % CODES && !inner.codes.contains_key(&code) {
                    break Some(code);
                }
            }
        } else {
            None
        };
        let evicted = inner.slots.insert(
            client,
            slot_id,
            expires,
            Slot {
                messages: Vec::new(),
                code,
                expires,
                expires_ms: expires_at,
                changed: Arc::default(),
                waiters: Arc::default(),
            },
        );
        if let Some(code) = evicted.and_then(|slot| slot.code) {
            inner.codes.remove(&code);
        }
        if let Some(code) = code {
            inner.codes.insert(code, slot_id);
        }
        Ok(Created {
            slot_id,
            code: code.map(|code| format!("{code:08}")),
            expires_at,
        })
    }

    /// The slot a code stands for. The code is spent by this.
    pub fn redeem(&self, code: &str) -> Option<Id> {
        if code.len() != 8 || !code.bytes().all(|digit| digit.is_ascii_digit()) {
            return None;
        }
        let mut inner = lock(&self.0);
        let slot_id = inner.codes.remove(&code.parse().ok()?)?;
        inner.slots.get(&slot_id).map(|_| slot_id)
    }

    /// Store a message; `false` if it was already there.
    pub fn put(&self, slot_id: &Id, index: usize, message: Vec<u8>) -> Result<bool> {
        if index >= MAX_MESSAGES || message.len() > MAX_MESSAGE_BYTES {
            return Err(Error::too_large("too many or too large pairing messages"));
        }
        let mut inner = lock(&self.0);
        let slot = inner.slots.get_mut(slot_id).ok_or_else(gone)?;
        match slot.messages.get(index) {
            Some(stored) if *stored == message => Ok(false),
            None if index == slot.messages.len() => {
                slot.messages.push(message);
                slot.changed.notify_waiters();
                Ok(true)
            }
            _ => Err(Error::conflict(
                "another message has that index, or it skips one",
            )),
        }
    }

    pub async fn messages(&self, slot_id: &Id, from: usize, wait: Duration) -> Result<Messages> {
        let look = || -> Result<(Messages, Arc<Notify>, Arc<AtomicUsize>, Instant)> {
            let inner = lock(&self.0);
            let slot = inner.slots.get(slot_id).ok_or_else(gone)?;
            Ok((
                Messages {
                    messages: slot.messages.iter().skip(from).cloned().collect(),
                    expires_at: slot.expires_ms,
                },
                Arc::clone(&slot.changed),
                Arc::clone(&slot.waiters),
                slot.expires,
            ))
        };
        let (found, changed, waiters, expires) = look()?;
        if !found.messages.is_empty() || wait.is_zero() {
            return Ok(found);
        }
        let _waiting = crate::hub::Counted::take(&waiters, MAX_WAITERS)
            .ok_or_else(|| Error::rate_limited(5))?;
        let deadline = tokio::time::Instant::from_std((Instant::now() + wait).min(expires));
        loop {
            // Listening starts before looking, so no message slips between.
            let mut notified = std::pin::pin!(changed.notified());
            notified.as_mut().enable();
            let (found, ..) = look()?;
            if !found.messages.is_empty() {
                return Ok(found);
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return look().map(|(found, ..)| found);
            }
        }
    }

    pub fn delete(&self, slot_id: &Id) -> Result<()> {
        let mut inner = lock(&self.0);
        let slot = inner.slots.take(slot_id).ok_or_else(gone)?;
        if let Some(code) = slot.code {
            inner.codes.remove(&code);
        }
        Ok(())
    }

    pub fn purge(&self) {
        let mut inner = lock(&self.0);
        for slot in inner.slots.purge() {
            if let Some(code) = slot.code {
                inner.codes.remove(&code);
            }
        }
    }
}
