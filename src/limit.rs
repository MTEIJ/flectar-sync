//! Rate limits, and the bounded stores of short-lived things strangers can
//! create. Every map here has a ceiling, so no flood grows memory without end.

use ipnet::IpNet;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Lock a mutex whose data stays valid even if a holder panicked.
pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A client address as limits count it: an IPv4 address or an IPv6 /64.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Client(u128);

/// The network around a client: an IPv4 /24 or an IPv6 /48.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Network(u128);

const V4_MAPPED: u128 = 0xffff_0000_0000;

impl From<IpAddr> for Client {
    fn from(address: IpAddr) -> Self {
        Self(match address.to_canonical() {
            IpAddr::V4(v4) => V4_MAPPED | u128::from(v4.to_bits()),
            IpAddr::V6(v6) => v6.to_bits() & (u128::MAX << 64),
        })
    }
}

impl Client {
    pub fn network(self) -> Network {
        Network(if self.0 >> 32 == V4_MAPPED >> 32 {
            self.0 & !0xff
        } else {
            self.0 & (u128::MAX << 80)
        })
    }
}

/// The client behind `peer`: the rightmost forwarded address that is not a
/// trusted proxy, when the peer is one. Anything to its left is the client's
/// own claim. `forwarded` yields the header's entries from right to left.
pub fn client_address<'a>(
    peer: IpAddr,
    forwarded: impl Iterator<Item = &'a str>,
    trusted: &[IpNet],
) -> IpAddr {
    let is_trusted = |address: &IpAddr| trusted.iter().any(|net| net.contains(address));
    let mut current = peer.to_canonical();
    for entry in forwarded {
        if !is_trusted(&current) {
            break;
        }
        let Ok(address) = entry.trim().parse::<IpAddr>() else {
            break;
        };
        current = address.to_canonical();
    }
    current
}

/// A burst that refills at a steady rate (GCRA), per key.
pub struct Limiter<K> {
    /// When each key's burst will have refilled completely.
    full_at: Mutex<HashMap<K, Instant>>,
    period: Duration,
    burst: u32,
}

const MAX_KEYS: usize = 100_000;

impl<K: Eq + Hash> Limiter<K> {
    pub fn new(burst: u32, period: Duration) -> Self {
        Self {
            full_at: Mutex::default(),
            period,
            burst,
        }
    }

    /// Take one request, or the seconds until one is allowed.
    pub fn take(&self, key: K) -> Result<(), u64> {
        let now = Instant::now();
        let mut map = lock(&self.full_at);
        let full_at = self.allowed(map.get(&key), now)?;
        if map.len() >= MAX_KEYS && !map.contains_key(&key) {
            map.retain(|_, full_at| *full_at > now);
            if map.len() >= MAX_KEYS {
                // Better to let strangers in than to lock everyone out.
                return Ok(());
            }
        }
        map.insert(key, full_at + self.period);
        Ok(())
    }

    /// Whether [`Self::take`] would succeed, without taking.
    pub fn peek(&self, key: &K) -> Result<(), u64> {
        self.allowed(lock(&self.full_at).get(key), Instant::now())
            .map(drop)
    }

    fn allowed(&self, full_at: Option<&Instant>, now: Instant) -> Result<Instant, u64> {
        let full_at = full_at.map_or(now, |at| (*at).max(now));
        let allowed_at = full_at
            .checked_sub(self.period * (self.burst - 1))
            .unwrap_or(now);
        if allowed_at > now {
            return Err((allowed_at - now).as_secs() + 1);
        }
        Ok(full_at)
    }

    pub fn purge(&self) {
        let now = Instant::now();
        let mut map = lock(&self.full_at);
        map.retain(|_, full_at| *full_at > now);
        map.shrink_to(1024);
    }
}

/// Things that expire, capped per client address and in all. Past an
/// address's cap its oldest makes room; past the total, the oldest of the
/// address holding the most.
pub struct PerAddress<V> {
    entries: HashMap<[u8; 16], Entry<V>>,
    by_client: HashMap<Client, VecDeque<[u8; 16]>>,
    by_count: BTreeSet<(usize, Client)>,
    per_client: usize,
    total: usize,
}

struct Entry<V> {
    client: Client,
    expires: Instant,
    value: V,
}

impl<V> PerAddress<V> {
    pub fn new(per_client: usize, total: usize) -> Self {
        Self {
            entries: HashMap::new(),
            by_client: HashMap::new(),
            by_count: BTreeSet::new(),
            per_client,
            total,
        }
    }

    /// Store `value`, returning what had to make room for it.
    pub fn insert(
        &mut self,
        client: Client,
        id: [u8; 16],
        expires: Instant,
        value: V,
    ) -> Option<V> {
        let evict = if self.by_client.get(&client).map_or(0, VecDeque::len) >= self.per_client {
            Some(client)
        } else if self.entries.len() >= self.total {
            self.by_count.last().map(|(_, client)| *client)
        } else {
            None
        };
        let evicted = evict
            .and_then(|client| self.by_client.get(&client)?.front().copied())
            .and_then(|oldest| self.remove(&oldest));
        let queue = self.by_client.entry(client).or_default();
        self.by_count.remove(&(queue.len(), client));
        queue.push_back(id);
        self.by_count.insert((queue.len(), client));
        self.entries.insert(
            id,
            Entry {
                client,
                expires,
                value,
            },
        );
        evicted
    }

    pub fn get(&self, id: &[u8; 16]) -> Option<&V> {
        self.entries
            .get(id)
            .filter(|entry| entry.expires > Instant::now())
            .map(|entry| &entry.value)
    }

    pub fn get_mut(&mut self, id: &[u8; 16]) -> Option<&mut V> {
        self.entries
            .get_mut(id)
            .filter(|entry| entry.expires > Instant::now())
            .map(|entry| &mut entry.value)
    }

    /// Take a value out, even one that expired but was not purged yet.
    pub fn remove(&mut self, id: &[u8; 16]) -> Option<V> {
        let entry = self.entries.remove(id)?;
        if let Some(queue) = self.by_client.get_mut(&entry.client) {
            self.by_count.remove(&(queue.len(), entry.client));
            queue.retain(|other| other != id);
            if queue.is_empty() {
                self.by_client.remove(&entry.client);
            } else {
                self.by_count.insert((queue.len(), entry.client));
            }
        }
        Some(entry.value)
    }

    /// Take a value out if it has not expired.
    pub fn take(&mut self, id: &[u8; 16]) -> Option<V> {
        let live = self.get(id).is_some();
        self.remove(id).filter(|_| live)
    }

    pub fn purge(&mut self) -> Vec<V> {
        let now = Instant::now();
        let expired: Vec<_> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.expires <= now)
            .map(|(id, _)| *id)
            .collect();
        expired.iter().filter_map(|id| self.remove(id)).collect()
    }
}

/// The unspecified address, for requests that somehow carry no peer.
pub const NO_PEER: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn client(text: &str) -> Client {
        text.parse::<IpAddr>().unwrap().into()
    }

    #[test]
    fn a_burst_runs_out_and_refills() {
        let limiter = Limiter::new(3, Duration::from_millis(40));
        for _ in 0..3 {
            limiter.take(1).unwrap();
        }
        assert_eq!(limiter.take(1), Err(1));
        assert!(limiter.peek(&1).is_err());
        limiter.take(2).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        limiter.take(1).unwrap();
        assert!(limiter.take(1).is_err());
    }

    #[test]
    fn addresses_group_by_network() {
        assert_eq!(client("2001:db8::1"), client("2001:db8::ffff"));
        assert_ne!(client("2001:db8::1"), client("2001:db8:0:1::1"));
        assert_eq!(client("::ffff:1.2.3.4"), client("1.2.3.4"));
        assert_ne!(client("1.2.3.4"), client("1.2.3.5"));
        assert_eq!(client("1.2.3.4").network(), client("1.2.3.5").network());
        assert_ne!(client("1.2.3.4").network(), client("1.2.4.4").network());
        assert_eq!(
            client("2001:db8:0:1::").network(),
            client("2001:db8:0:2::").network()
        );
        assert_ne!(
            client("2001:db8:1::").network(),
            client("2001:db8:2::").network()
        );
    }

    #[test]
    fn forwarded_addresses_are_believed_only_from_proxies() {
        let trusted: Vec<IpNet> = vec![
            "172.19.0.0/16".parse().unwrap(),
            "104.16.0.0/13".parse().unwrap(),
        ];
        let of = |peer: &str, header: &str| {
            client_address(peer.parse().unwrap(), header.rsplit(','), &trusted).to_string()
        };
        assert_eq!(of("9.9.9.9", "1.1.1.1"), "9.9.9.9");
        assert_eq!(of("172.19.0.2", "6.6.6.6, 1.1.1.1"), "1.1.1.1");
        assert_eq!(of("172.19.0.2", "6.6.6.6, 1.1.1.1, 104.16.0.9"), "1.1.1.1");
        assert_eq!(of("::ffff:172.19.0.2", "1.1.1.1"), "1.1.1.1");
        assert_eq!(of("172.19.0.2", "1.1.1.1, nonsense"), "172.19.0.2");
        assert_eq!(of("172.19.0.2", ""), "172.19.0.2");
    }

    #[test]
    fn a_busy_address_makes_room_for_others() {
        let mut store = PerAddress::new(3, 4);
        let later = Instant::now() + Duration::from_secs(60);
        let (busy, quiet) = (client("1.1.1.1"), client("2.2.2.2"));
        for id in 0..4u8 {
            store.insert(busy, [id; 16], later, id);
        }
        assert!(store.get(&[0; 16]).is_none(), "its own cap");
        store.insert(quiet, [10; 16], later, 10);
        assert_eq!(store.insert(quiet, [11; 16], later, 11), Some(1));
        assert_eq!(store.get(&[10; 16]), Some(&10));
        assert_eq!(store.take(&[10; 16]), Some(10));
        assert_eq!(store.take(&[10; 16]), None);
        store.insert(quiet, [12; 16], Instant::now(), 12);
        assert_eq!(store.take(&[12; 16]), None, "expired");
        assert_eq!(store.entries.len(), 3);
        assert_eq!(store.by_count.len(), 2);
    }
}
