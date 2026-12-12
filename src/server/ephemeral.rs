//! Short-lived in-memory state (passkey ceremonies, authorization requests) and rate limiting.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAX_ENTRIES: usize = 10_000;

/// Keys and values with an expiry. A value can be taken only once (`take`).
pub struct TtlMap<T> {
    ttl: Duration,
    inner: Mutex<HashMap<String, (Instant, T)>>,
}

impl<T: Clone> TtlMap<T> {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// Stores a value and returns an unguessable key.
    pub fn insert(&self, value: T) -> String {
        let key = crate::auth::token::generate();
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, (at, _)| at.elapsed() < self.ttl);
        if map.len() >= MAX_ENTRIES {
            // When full, drop the oldest entries (so mass ceremony starts can't exhaust memory).
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, (at, _))| *at)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }
        map.insert(key.clone(), (Instant::now(), value));
        key
    }

    pub fn get(&self, key: &str) -> Option<T> {
        let map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.get(key)
            .filter(|(at, _)| at.elapsed() < self.ttl)
            .map(|(_, v)| v.clone())
    }

    pub fn take(&self, key: &str) -> Option<T> {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(key)
            .filter(|(at, _)| at.elapsed() < self.ttl)
            .map(|(_, v)| v)
    }
}

type Buckets = HashMap<(IpAddr, &'static str), (Instant, u32)>;

/// Fixed-window rate limiting per IP address and purpose.
pub struct RateLimiter {
    window: Duration,
    inner: Mutex<Buckets>,
}

impl RateLimiter {
    pub fn new(window: Duration) -> Self {
        Self {
            window,
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// Allows up to `limit` hits per window. Returns false beyond that.
    pub fn check(&self, ip: IpAddr, bucket: &'static str, limit: u32) -> bool {
        // Count IPv6 per /64, since one machine can hold many addresses.
        let ip = match ip {
            IpAddr::V6(v6) => {
                let mut s = v6.segments();
                s[4..].fill(0);
                IpAddr::V6(s.into())
            }
            v4 => v4,
        };
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() > MAX_ENTRIES {
            map.retain(|_, (start, _)| start.elapsed() < self.window);
        }
        let entry = map.entry((ip, bucket)).or_insert((Instant::now(), 0));
        if entry.0.elapsed() >= self.window {
            *entry = (Instant::now(), 0);
        }
        entry.1 += 1;
        entry.1 <= limit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn take_is_once() {
        let m = TtlMap::new(Duration::from_secs(60));
        let k = m.insert(5);
        assert_eq!(m.get(&k), Some(5));
        assert_eq!(m.take(&k), Some(5));
        assert_eq!(m.take(&k), None);
    }

    #[test]
    fn expired_entries_vanish() {
        let m = TtlMap::new(Duration::ZERO);
        let k = m.insert(1);
        assert_eq!(m.take(&k), None);
    }

    #[test]
    fn rate_limit_per_bucket_and_v6_prefix() {
        let r = RateLimiter::new(Duration::from_secs(60));
        let a: IpAddr = "2001:db8::1".parse().unwrap();
        let b: IpAddr = "2001:db8::2".parse().unwrap();
        assert!(r.check(a, "login", 2));
        assert!(r.check(b, "login", 2));
        assert!(!r.check(a, "login", 2));
        assert!(r.check(a, "token", 2));
    }
}
