//! What one caller may hold open at the mobile surface.
//!
//! Callers here are not yet authenticated while their bytes arrive, so every
//! bound is on a resource rather than on a person: how long a body may take,
//! how many calls wait on the core at once, how much of that is large, and how
//! many update requests wait. Where anyone on the network could fill a bound
//! alone, one source address also gets only a share of it.

use std::collections::{HashMap, HashSet};
use std::future::{poll_fn, Future};
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use axum::body::{Body, HttpBody};
use axum::http::StatusCode;
use rrn_identity::address::Address;

use crate::pairing::PENDING_TTL_SECS;
use tokio::sync::{oneshot, OwnedSemaphorePermit, Semaphore};
use tokio::time::{timeout, Instant};

/// The window a source's pairing starts are counted over: how long a session
/// lasts.
const PAIR_START_WINDOW: Duration = Duration::from_secs(PENDING_TTL_SECS as u64);

/// The largest body that takes an ordinary place. A bigger one, which in
/// practice is a bundle, takes one of the few large places instead.
pub(crate) const SMALL_BODY_BYTES: usize = 64 * 1024;

/// The bounds.
#[derive(Debug, Clone, Copy)]
pub(crate) struct EdgeLimits {
    /// How long a body may take to arrive: once for its first
    /// [`SMALL_BODY_BYTES`], and once for the rest of a large one.
    pub(crate) read_timeout: Duration,
    /// Calls with a small body waiting on the core at once.
    pub(crate) small_places: usize,
    /// Large bodies held at once, which bounds the memory they take.
    pub(crate) large_places: usize,
    /// Update requests waiting at once, over all members.
    pub(crate) parked_total: usize,
    /// Update requests one member may have waiting.
    pub(crate) parked_per_member: usize,
    /// How long a large body waits for a large place, shorter than a client
    /// waits for its answer.
    pub(crate) large_wait: Duration,
    /// Pairing starts one source may make in [`PAIR_START_WINDOW`], so that one
    /// source cannot fill the pairing table.
    pub(crate) pair_starts_per_source: u32,
}

impl Default for EdgeLimits {
    fn default() -> Self {
        Self {
            read_timeout: Duration::from_secs(30),
            small_places: 32,
            large_places: 4,
            parked_total: 256,
            parked_per_member: 4,
            large_wait: Duration::from_secs(10),
            pair_starts_per_source: 64,
        }
    }
}

/// The place a large body holds from the moment it outgrows a small one. A
/// small body has none and takes an ordinary place only for the call.
#[derive(Debug, Clone)]
pub(crate) struct LargePlace {
    _held: Arc<(OwnedSemaphorePermit, SourceHold)>,
}

/// One source's only large place, given back on drop.
#[derive(Debug)]
struct SourceHold {
    source: IpAddr,
    holders: Arc<Mutex<HashSet<IpAddr>>>,
}

impl Drop for SourceHold {
    fn drop(&mut self) {
        lock(&self.holders).remove(&self.source);
    }
}

pub(crate) struct Edge {
    read_timeout: Duration,
    small: Arc<Semaphore>,
    large: Arc<Semaphore>,
    large_wait: Duration,
    /// Sources now holding or waiting for a large place.
    large_holders: Arc<Mutex<HashSet<IpAddr>>>,
    pair_starts_per_source: u32,
    /// When each source's window opened and its starts since.
    pair_starts: Mutex<HashMap<IpAddr, (Instant, u32)>>,
    parked: Parked,
}

impl Edge {
    pub(crate) fn new(limits: EdgeLimits) -> Self {
        Self {
            read_timeout: limits.read_timeout,
            small: Arc::new(Semaphore::new(limits.small_places)),
            large: Arc::new(Semaphore::new(limits.large_places)),
            large_wait: limits.large_wait,
            large_holders: Arc::default(),
            pair_starts_per_source: limits.pair_starts_per_source,
            pair_starts: Mutex::default(),
            parked: Parked {
                waiting: Arc::default(),
                total: limits.parked_total,
                per_member: limits.parked_per_member,
            },
        }
    }

    /// Reads all of `body`, up to `limit` bytes, before the request takes a
    /// place any small request waits for. A body that outgrows
    /// [`SMALL_BODY_BYTES`] is read no further until it has a large place, so
    /// the sender is held back by TCP rather than buffered. A `source` already
    /// sending a large body is refused another.
    pub(crate) async fn read(
        &self,
        mut body: Body,
        limit: usize,
        source: IpAddr,
    ) -> Result<(Vec<u8>, Option<LargePlace>), Refused> {
        let mut bytes = Vec::new();
        let small = limit.min(SMALL_BODY_BYTES);
        if self.fill(&mut body, &mut bytes, small).await? {
            return Ok((bytes, None));
        }
        if limit <= SMALL_BODY_BYTES {
            return Err(TOO_LONG);
        }
        if !lock(&self.large_holders).insert(source) {
            return Err(BUSY);
        }
        let hold = SourceHold {
            source,
            holders: self.large_holders.clone(),
        };
        let place = timeout(self.large_wait, self.large.clone().acquire_owned())
            .await
            .map_err(|_| BUSY)?
            .expect("the semaphore is never closed");
        if !self.fill(&mut body, &mut bytes, limit).await? {
            return Err(TOO_LONG);
        }
        let large = LargePlace {
            _held: Arc::new((place, hold)),
        };
        Ok((bytes, Some(large)))
    }

    /// Appends what `body` sends to `bytes`, within the time limit, until it
    /// ends (`true`) or `bytes` is longer than `until` (`false`).
    async fn fill(
        &self,
        body: &mut Body,
        bytes: &mut Vec<u8>,
        until: usize,
    ) -> Result<bool, Refused> {
        let filling = async {
            while bytes.len() <= until {
                match poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await {
                    None => return Ok(true),
                    Some(Err(_)) => return Err(BROKEN),
                    Some(Ok(frame)) => {
                        if let Ok(data) = frame.into_data() {
                            bytes.extend_from_slice(&data);
                        }
                    }
                }
            }
            Ok(false)
        };
        timeout(self.read_timeout, filling)
            .await
            .map_err(|_| TOO_SLOW)?
    }

    /// Runs a call into the core while holding a place: the large one the body
    /// already has, or else an ordinary one, waited for and never refused.
    ///
    /// The call runs as its own task, so a caller who hangs up keeps the place
    /// until the core has answered and the queue behind it stays bounded.
    pub(crate) async fn call<F>(&self, large: Option<LargePlace>, call: F) -> F::Output
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let small = match large {
            Some(_) => None,
            None => Some(
                self.small
                    .clone()
                    .acquire_owned()
                    .await
                    .expect("the semaphore is never closed"),
            ),
        };
        tokio::spawn(async move {
            let _held = (large, small);
            call.await
        })
        .await
        .expect("a core call neither panics nor is cancelled")
    }

    /// Counts a pairing start from `source` and says whether it is within the
    /// source's share.
    pub(crate) fn may_start_pairing(&self, source: IpAddr) -> bool {
        let now = Instant::now();
        let mut starts = lock(&self.pair_starts);
        starts.retain(|_, (opened, _)| now.duration_since(*opened) < PAIR_START_WINDOW);
        let (_, count) = starts.entry(source).or_insert((now, 0));
        *count = count.saturating_add(1);
        *count <= self.pair_starts_per_source
    }

    /// Takes a waiting place for one of `member`'s update requests. A member at
    /// their limit gives up their oldest, which is told so; `None` means the
    /// station holds as many as it will.
    pub(crate) fn park(&self, member: Address) -> Option<ParkedPlace> {
        self.parked.enter(member)
    }
}

pub(crate) type Refused = (StatusCode, &'static str);

const TOO_LONG: Refused = (StatusCode::PAYLOAD_TOO_LARGE, "length limit exceeded");
const TOO_SLOW: Refused = (StatusCode::REQUEST_TIMEOUT, "request body took too long");
const BROKEN: Refused = (StatusCode::BAD_REQUEST, "request body could not be read");
const BUSY: Refused = (StatusCode::SERVICE_UNAVAILABLE, "station is busy");

struct Parked {
    waiting: Arc<Mutex<Waiting>>,
    total: usize,
    per_member: usize,
}

#[derive(Default)]
struct Waiting {
    next_id: u64,
    /// Oldest first.
    requests: Vec<Waiter>,
}

struct Waiter {
    id: u64,
    member: Address,
    /// Dropped with the waiter, which is how its request learns it was replaced.
    _replaced: oneshot::Sender<()>,
}

/// Given back on drop.
pub(crate) struct ParkedPlace {
    id: u64,
    waiting: Arc<Mutex<Waiting>>,
    /// Resolves when a newer request from the same member takes this place.
    pub(crate) replaced: oneshot::Receiver<()>,
}

impl Parked {
    fn enter(&self, member: Address) -> Option<ParkedPlace> {
        let mut waiting = lock(&self.waiting);
        let mut theirs = waiting
            .requests
            .iter()
            .enumerate()
            .filter(|(_, w)| w.member == member)
            .map(|(at, _)| at);
        let oldest = theirs.next();
        let held = oldest.map_or(0, |_| 1 + theirs.count());
        match oldest {
            Some(at) if held >= self.per_member => {
                waiting.requests.remove(at);
            }
            _ if waiting.requests.len() >= self.total => return None,
            _ => {}
        }
        let id = waiting.next_id;
        waiting.next_id += 1;
        let (sender, replaced) = oneshot::channel();
        waiting.requests.push(Waiter {
            id,
            member,
            _replaced: sender,
        });
        Some(ParkedPlace {
            id,
            waiting: self.waiting.clone(),
            replaced,
        })
    }
}

impl Drop for ParkedPlace {
    fn drop(&mut self) {
        lock(&self.waiting).requests.retain(|w| w.id != self.id);
    }
}

/// What these locks guard stays consistent across a panic: every change to it
/// is one call.
fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_caller_who_hangs_up_keeps_the_place_until_the_core_answers() {
        let edge = Arc::new(Edge::new(EdgeLimits {
            small_places: 1,
            ..EdgeLimits::default()
        }));
        let (answer, answered) = oneshot::channel::<()>();
        let caller = tokio::spawn({
            let edge = edge.clone();
            async move { edge.call(None, answered).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        caller.abort();
        let _ = caller.await;

        let next = edge.call(None, async {});
        tokio::pin!(next);
        assert!(timeout(Duration::from_millis(100), &mut next)
            .await
            .is_err());
        answer.send(()).unwrap();
        timeout(Duration::from_secs(5), next)
            .await
            .expect("the place came back with the answer");
    }
}
