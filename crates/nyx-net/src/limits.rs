#![forbid(unsafe_code)]

//! DoS bounds, pre-authentication rate limiting, handshake/session concurrency limits,
//! and `BoundedStream<S>` (idle read timeout + wall-clock deadline).

use nyx_crypto::keys::KeyId;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Sleep;

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_CONCURRENT_HANDSHAKES: usize = 32;
pub const MAX_HANDSHAKES_PER_SOURCE: usize = 4;
pub const RATE_LIMIT_MAX_CONNS: usize = 10;
pub const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(10);
pub const MAX_RATE_LIMIT_BUCKETS: usize = 4096;
pub const MAX_AUTH_SESSIONS: usize = 8;
pub const MAX_AUTH_SESSIONS_PER_PEER: usize = 1;
pub const IDLE_READ_TIMEOUT: Duration = Duration::from_secs(30);
pub const SESSION_WALL_TIMEOUT: Duration = Duration::from_secs(300);

/// Configurable network DoS and timeout bounds (defaults to production security constants).
#[derive(Debug, Clone)]
pub struct NetLimits {
    pub handshake_timeout: Duration,
    pub max_concurrent_handshakes: usize,
    pub max_handshakes_per_source: usize,
    pub rate_limit_max_conns: usize,
    pub rate_limit_window: Duration,
    pub max_rate_limit_buckets: usize,
    pub max_auth_sessions: usize,
    pub max_auth_sessions_per_peer: usize,
    pub idle_read_timeout: Duration,
    pub session_wall_timeout: Duration,
}

impl Default for NetLimits {
    fn default() -> Self {
        Self {
            handshake_timeout: HANDSHAKE_TIMEOUT,
            max_concurrent_handshakes: MAX_CONCURRENT_HANDSHAKES,
            max_handshakes_per_source: MAX_HANDSHAKES_PER_SOURCE,
            rate_limit_max_conns: RATE_LIMIT_MAX_CONNS,
            rate_limit_window: RATE_LIMIT_WINDOW,
            max_rate_limit_buckets: MAX_RATE_LIMIT_BUCKETS,
            max_auth_sessions: MAX_AUTH_SESSIONS,
            max_auth_sessions_per_peer: MAX_AUTH_SESSIONS_PER_PEER,
            idle_read_timeout: IDLE_READ_TIMEOUT,
            session_wall_timeout: SESSION_WALL_TIMEOUT,
        }
    }
}

/// Canonical rate-limit and concurrency bucket key: exact IPv4 (including `::ffff:` mapped) or IPv6 `/64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SourceBucket {
    V4(Ipv4Addr),
    V6Prefix(u64),
}

impl SourceBucket {
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(v4),
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    Self::V4(v4)
                } else {
                    let o = v6.octets();
                    let prefix = u64::from_be_bytes([o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7]]);
                    Self::V6Prefix(prefix)
                }
            }
        }
    }
}

#[derive(Debug)]
struct RateBucket {
    timestamps: VecDeque<Instant>,
    last_seen: Instant,
    seq: u64,
}

#[derive(Debug)]
struct PreAuthState {
    buckets: HashMap<SourceBucket, RateBucket>,
    fifo: VecDeque<(SourceBucket, u64)>,
    next_seq: u64,
    active_handshakes: HashMap<SourceBucket, usize>,
}

#[derive(Debug)]
struct PreAuthInner {
    limits: NetLimits,
    global_sem: Arc<Semaphore>,
    state: Mutex<PreAuthState>,
}

/// Synchronous pre-TLS admission controller enforcing per-source rate limits, bounded map size,
/// per-source handshake concurrency, and global handshake concurrency.
#[derive(Debug, Clone)]
pub struct PreAuthLimiter {
    inner: Arc<PreAuthInner>,
}

impl PreAuthLimiter {
    pub fn new(limits: NetLimits) -> Self {
        let permits = limits.max_concurrent_handshakes;
        Self {
            inner: Arc::new(PreAuthInner {
                limits,
                global_sem: Arc::new(Semaphore::new(permits)),
                state: Mutex::new(PreAuthState {
                    buckets: HashMap::new(),
                    fifo: VecDeque::new(),
                    next_seq: 0,
                    active_handshakes: HashMap::new(),
                }),
            }),
        }
    }

    /// Attempt to admit an incoming TCP connection prior to reading bytes or allocating TLS state.
    pub fn try_acquire(&self, ip: IpAddr) -> Option<HandshakeGuard> {
        let bucket = SourceBucket::from_ip(ip);
        let now = Instant::now();
        let window = self.inner.limits.rate_limit_window;
        let max_conns = self.inner.limits.rate_limit_max_conns;
        let max_buckets = self.inner.limits.max_rate_limit_buckets.max(1);
        let max_per_source = self.inner.limits.max_handshakes_per_source;

        let mut st = match self.inner.state.lock() {
            Ok(g) => g,
            Err(_) => return None,
        };

        // Prune expired buckets at the front of FIFO in O(1) amortized.
        while let Some(&(front_key, front_seq)) = st.fifo.front() {
            let remove_stale = match st.buckets.get(&front_key) {
                Some(b) => {
                    b.seq == front_seq && now.saturating_duration_since(b.last_seen) >= window
                }
                None => false,
            };
            if remove_stale {
                st.fifo.pop_front();
                st.buckets.remove(&front_key);
            } else if !st
                .buckets
                .get(&front_key)
                .is_some_and(|b| b.seq == front_seq)
            {
                st.fifo.pop_front();
            } else {
                break;
            }
        }

        if let Some(entry) = st.buckets.get_mut(&bucket) {
            while let Some(&ts) = entry.timestamps.front() {
                if now.saturating_duration_since(ts) >= window {
                    entry.timestamps.pop_front();
                } else {
                    break;
                }
            }
            if entry.timestamps.len() >= max_conns {
                return None;
            }
            entry.last_seen = now;
            entry.timestamps.push_back(now);
        } else {
            if max_conns == 0 {
                return None;
            }
            while st.buckets.len() >= max_buckets {
                if let Some((old_key, old_seq)) = st.fifo.pop_front() {
                    if st.buckets.get(&old_key).is_some_and(|b| b.seq == old_seq) {
                        st.buckets.remove(&old_key);
                    }
                } else {
                    break;
                }
            }
            st.next_seq = st.next_seq.wrapping_add(1);
            let seq = st.next_seq;
            let mut timestamps = VecDeque::new();
            timestamps.push_back(now);
            st.buckets.insert(
                bucket,
                RateBucket {
                    timestamps,
                    last_seen: now,
                    seq,
                },
            );
            st.fifo.push_back((bucket, seq));
        }

        let active_src = st.active_handshakes.get(&bucket).copied().unwrap_or(0);
        if active_src >= max_per_source {
            return None;
        }

        let permit = self.inner.global_sem.clone().try_acquire_owned().ok()?;
        *st.active_handshakes.entry(bucket).or_insert(0) += 1;

        Some(HandshakeGuard {
            inner: self.inner.clone(),
            bucket,
            _permit: permit,
        })
    }

    pub fn tracked_bucket_count(&self) -> usize {
        self.inner
            .state
            .lock()
            .map(|s| s.buckets.len())
            .unwrap_or(0)
    }

    pub fn tracked_fifo_len(&self) -> usize {
        self.inner
            .state
            .lock()
            .map(|s| s.fifo.len())
            .unwrap_or(0)
    }

    pub fn active_handshakes_total(&self) -> usize {
        self.inner
            .limits
            .max_concurrent_handshakes
            .saturating_sub(self.inner.global_sem.available_permits())
    }
}

/// RAII guard releasing both global and per-source handshake slots on drop.
#[derive(Debug)]
pub struct HandshakeGuard {
    inner: Arc<PreAuthInner>,
    bucket: SourceBucket,
    _permit: OwnedSemaphorePermit,
}

impl Drop for HandshakeGuard {
    fn drop(&mut self) {
        if let Ok(mut st) = self.inner.state.lock()
            && let Some(count) = st.active_handshakes.get_mut(&self.bucket)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                st.active_handshakes.remove(&self.bucket);
            }
        }
    }
}

#[derive(Debug)]
struct AuthSessionInner {
    max_per_peer: usize,
    global_sem: Arc<Semaphore>,
    active_peers: Mutex<HashMap<KeyId, usize>>,
}

/// Limiter capping total authenticated sessions and concurrent sessions per peer `net_id`.
#[derive(Debug, Clone)]
pub struct AuthSessionLimiter {
    inner: Arc<AuthSessionInner>,
}

impl AuthSessionLimiter {
    pub fn new(limits: &NetLimits) -> Self {
        Self {
            inner: Arc::new(AuthSessionInner {
                max_per_peer: limits.max_auth_sessions_per_peer,
                global_sem: Arc::new(Semaphore::new(limits.max_auth_sessions)),
                active_peers: Mutex::new(HashMap::new()),
            }),
        }
    }

    pub fn try_acquire(&self, peer_net_id: KeyId) -> Option<AuthSessionGuard> {
        let mut peers = match self.inner.active_peers.lock() {
            Ok(g) => g,
            Err(_) => return None,
        };
        let count = peers.get(&peer_net_id).copied().unwrap_or(0);
        if count >= self.inner.max_per_peer {
            return None;
        }
        let permit = self.inner.global_sem.clone().try_acquire_owned().ok()?;
        *peers.entry(peer_net_id).or_insert(0) += 1;
        Some(AuthSessionGuard {
            inner: self.inner.clone(),
            peer_net_id,
            _permit: permit,
        })
    }
}

/// RAII guard releasing authenticated session slot on drop.
#[derive(Debug)]
pub struct AuthSessionGuard {
    inner: Arc<AuthSessionInner>,
    peer_net_id: KeyId,
    _permit: OwnedSemaphorePermit,
}

impl Drop for AuthSessionGuard {
    fn drop(&mut self) {
        if let Ok(mut peers) = self.inner.active_peers.lock()
            && let Some(count) = peers.get_mut(&self.peer_net_id)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                peers.remove(&self.peer_net_id);
            }
        }
    }
}

/// Stream wrapper enforcing idle read timeout (reset on read progress) and a hard session
/// wall-clock deadline (checked in both `poll_read` and `poll_write`).
///
/// Stores timers as `Pin<Box<tokio::time::Sleep>>` so `BoundedStream<S>: Unpin` whenever `S: Unpin`.
pub struct BoundedStream<S> {
    inner: S,
    idle_timeout: Duration,
    wall_deadline: tokio::time::Instant,
    wall_sleep: Pin<Box<Sleep>>,
    idle_sleep: Pin<Box<Sleep>>,
}

impl<S> BoundedStream<S> {
    pub fn new(inner: S, idle_timeout: Duration, wall_timeout: Duration) -> Self {
        let now = tokio::time::Instant::now();
        let wall_deadline = now + wall_timeout;
        Self {
            inner,
            idle_timeout,
            wall_deadline,
            wall_sleep: Box::pin(tokio::time::sleep_until(wall_deadline)),
            idle_sleep: Box::pin(tokio::time::sleep_until(now + idle_timeout)),
        }
    }

    pub fn with_default_timeouts(inner: S) -> Self {
        Self::new(inner, IDLE_READ_TIMEOUT, SESSION_WALL_TIMEOUT)
    }

    pub fn wall_deadline(&self) -> tokio::time::Instant {
        self.wall_deadline
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for BoundedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.wall_sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "session wall-clock timeout exceeded",
            )));
        }
        if self.idle_sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "session idle read timeout exceeded",
            )));
        }
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res
            && buf.filled().len() > before
        {
            let next_idle = tokio::time::Instant::now() + self.idle_timeout;
            self.idle_sleep.as_mut().reset(next_idle);
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for BoundedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.wall_sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "session wall-clock timeout exceeded",
            )));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.wall_sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "session wall-clock timeout exceeded",
            )));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    #[test]
    fn source_bucket_canonicalizes_v4_mapped_and_v6_slash_64() {
        let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let v4_mapped = IpAddr::V6("::ffff:192.0.2.10".parse::<Ipv6Addr>().unwrap());
        assert_eq!(SourceBucket::from_ip(v4), SourceBucket::from_ip(v4_mapped));

        let v6_a = IpAddr::V6("2001:db8:1:2::1".parse::<Ipv6Addr>().unwrap());
        let v6_b = IpAddr::V6("2001:db8:1:2:ffff::99".parse::<Ipv6Addr>().unwrap());
        let v6_c = IpAddr::V6("2001:db8:1:3::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(SourceBucket::from_ip(v6_a), SourceBucket::from_ip(v6_b));
        assert_ne!(SourceBucket::from_ip(v6_a), SourceBucket::from_ip(v6_c));
    }

    #[test]
    fn pre_auth_limiter_enforces_bucket_cap_rate_and_concurrency() {
        let limits = NetLimits::default();
        let limiter = PreAuthLimiter::new(limits);

        // Flood 5,000 distinct IPs -> map remains strictly <= 4096.
        for i in 0..5000u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i));
            let guard = limiter.try_acquire(ip);
            drop(guard);
        }
        assert!(limiter.tracked_bucket_count() <= MAX_RATE_LIMIT_BUCKETS);
        assert!(limiter.tracked_fifo_len() <= MAX_RATE_LIMIT_BUCKETS);

        // Per-source handshake concurrency cap (4) and rate limit (10).
        let src = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let mut guards = Vec::new();
        for _ in 0..4 {
            guards.push(limiter.try_acquire(src).expect("within per-source limit"));
        }
        // 5th concurrent attempt is rejected (and also consumes a rate-limit slot).
        assert!(limiter.try_acquire(src).is_none());
        guards.clear();

        // Remaining 5 within 10s window succeed, 11th fails rate limit.
        for _ in 0..5 {
            let g = limiter.try_acquire(src).expect("within rate limit");
            drop(g);
        }
        assert!(limiter.try_acquire(src).is_none());
    }

    #[test]
    fn pre_auth_limiter_fifo_bounded_under_two_ip_flood() {
        let limiter = PreAuthLimiter::new(NetLimits::default());
        let idle_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let flood_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        drop(limiter.try_acquire(idle_ip).expect("initial idle ip"));
        for _ in 0..10_000 {
            drop(limiter.try_acquire(flood_ip));
        }

        assert!(limiter.tracked_bucket_count() <= 2);
        assert!(limiter.tracked_fifo_len() <= 2);
    }

    #[test]
    fn pre_auth_limiter_rejected_flood_does_not_refresh_last_seen() {
        let limits = NetLimits {
            rate_limit_max_conns: 2,
            rate_limit_window: Duration::from_millis(120),
            ..Default::default()
        };
        let limiter = PreAuthLimiter::new(limits);
        let flood_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let other_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        drop(limiter.try_acquire(flood_ip).expect("1st"));
        drop(limiter.try_acquire(flood_ip).expect("2nd"));
        assert!(limiter.try_acquire(flood_ip).is_none());

        std::thread::sleep(Duration::from_millis(40));
        for _ in 0..20 {
            assert!(limiter.try_acquire(flood_ip).is_none());
        }

        std::thread::sleep(Duration::from_millis(90));
        // Triggers front-of-FIFO pruning; flood_ip must have expired despite rejected attempts.
        drop(limiter.try_acquire(other_ip).expect("other ip"));
        assert_eq!(limiter.tracked_bucket_count(), 1);
        assert_eq!(limiter.tracked_fifo_len(), 1);
        assert!(limiter.try_acquire(flood_ip).is_some());
    }

    #[test]
    fn pre_auth_limiter_zero_max_conns_does_not_leak_buckets() {
        let limits = NetLimits {
            rate_limit_max_conns: 0,
            ..Default::default()
        };
        let limiter = PreAuthLimiter::new(limits);
        for i in 0..16u8 {
            let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, i));
            assert!(limiter.try_acquire(ip).is_none());
        }
        assert_eq!(limiter.tracked_bucket_count(), 0);
        assert_eq!(limiter.tracked_fifo_len(), 0);
    }

    #[test]
    fn auth_session_limiter_caps_per_peer_and_total() {
        let limits = NetLimits::default();
        let limiter = AuthSessionLimiter::new(&limits);
        let p1 = KeyId([1u8; 32]);
        let g1 = limiter.try_acquire(p1).unwrap();
        assert!(limiter.try_acquire(p1).is_none());
        drop(g1);
        assert!(limiter.try_acquire(p1).is_some());

        let mut held = Vec::new();
        for i in 0..MAX_AUTH_SESSIONS {
            held.push(limiter.try_acquire(KeyId([i as u8 + 10; 32])).unwrap());
        }
        assert!(limiter.try_acquire(KeyId([99u8; 32])).is_none());
    }

    #[tokio::test]
    async fn bounded_stream_enforces_idle_and_wall_timeouts() {
        let (a, _b) = duplex(1024);
        let mut bs = BoundedStream::new(a, Duration::from_millis(30), Duration::from_secs(5));
        let mut buf = [0u8; 8];
        let err = bs.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        let (c, _d) = duplex(1024);
        let mut bs_wall = BoundedStream::new(c, Duration::from_secs(5), Duration::from_millis(30));
        tokio::time::sleep(Duration::from_millis(50)).await;
        let werr = bs_wall.write_all(b"hi").await.unwrap_err();
        assert_eq!(werr.kind(), io::ErrorKind::TimedOut);
    }
}
