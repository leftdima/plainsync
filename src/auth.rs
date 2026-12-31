use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use subtle::ConstantTimeEq;

use crate::db::DeviceToken;
use crate::token::sha256_bytes;

pub const DEFAULT_AUTH_FAIL_LIMIT: u32 = 20;
pub const DEFAULT_AUTH_WINDOW_SECS: u64 = 60;
const MAX_TRACKED_IPS: usize = 4096;

#[derive(Debug, Clone)]
pub struct AuthContext {
    pub vault_id: String,
    pub device_name: String,
}

/// Verifies `Authorization: Bearer <token>` against configured SHA-256 hashes in constant time.
pub fn authenticate_header(header_value: &str, devices: &[DeviceToken]) -> Option<AuthContext> {
    let mut parts = header_value.splitn(2, ' ');
    let scheme = parts.next()?;
    let token = parts.next()?.trim();
    if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
        return None;
    }

    let candidate_hash = sha256_bytes(token.as_bytes());
    let mut matching_device = None;

    // Scan every device without early return to avoid leaking match position via timing.
    for dev in devices {
        if bool::from(candidate_hash.ct_eq(&dev.token_sha256)) {
            matching_device = Some(dev);
        }
    }

    matching_device.map(|device| AuthContext {
        vault_id: device.vault_id.clone(),
        device_name: device.name.clone(),
    })
}

struct FailureBucket {
    count: u32,
    window_start: Instant,
}

/// Per-IP rate limiter applied to repeated `401 Unauthorized` attempts.
pub struct AuthRateLimiter {
    max_failures: u32,
    window: Duration,
    buckets: Mutex<HashMap<IpAddr, FailureBucket>>,
}

impl AuthRateLimiter {
    pub fn new(max_failures: u32, window: Duration) -> Self {
        Self {
            max_failures,
            window,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `Some(retry_after_secs)` if the IP is currently rate-limited.
    pub fn check_limited(&self, ip: IpAddr) -> Option<u64> {
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if let Some(bucket) = map.get(&ip) {
            let elapsed = now.saturating_duration_since(bucket.window_start);
            if elapsed < self.window {
                if bucket.count >= self.max_failures {
                    let remaining = self.window.saturating_sub(elapsed).as_secs().max(1);
                    return Some(remaining);
                }
            } else {
                map.remove(&ip);
            }
        }
        None
    }

    pub fn record_failure(&self, ip: IpAddr) {
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if map.len() >= MAX_TRACKED_IPS {
            map.retain(|_, b| now.saturating_duration_since(b.window_start) < self.window);
            if map.len() >= MAX_TRACKED_IPS
                && let Some((&oldest_ip, _)) = map.iter().min_by_key(|(_, b)| b.window_start)
            {
                map.remove(&oldest_ip);
            }
        }

        map.entry(ip)
            .and_modify(|b| {
                if now.saturating_duration_since(b.window_start) >= self.window {
                    b.count = 1;
                    b.window_start = now;
                } else {
                    b.count = b.count.saturating_add(1);
                }
            })
            .or_insert(FailureBucket {
                count: 1,
                window_start: now,
            });
    }

    pub fn record_success(&self, ip: IpAddr) {
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&ip);
    }
}

impl Default for AuthRateLimiter {
    fn default() -> Self {
        Self::new(
            DEFAULT_AUTH_FAIL_LIMIT,
            Duration::from_secs(DEFAULT_AUTH_WINDOW_SECS),
        )
    }
}
