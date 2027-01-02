//! The mobile-facing HTTP surface (ADR-0008).
//!
//! A plain-HTTP listener a mobile on the local network reaches, bound to the
//! `[mobile] listen` port that mDNS advertises. Plain HTTP is
//! deliberate: the security boundary is the application-layer sealed-and-signed
//! envelope, not the transport, so TLS would buy a property we already produce
//! ourselves — see ADR-0008. Every handler forwards to the single-threaded
//! [`Core`](crate::core), so there is no shared-state race here either.
//!
//! Routes: `POST /pair/start` and `POST /pair/finish` — the two rounds of the
//! commit-then-reveal pairing handshake (`docs/spec/pairing.md`); `POST /pair`,
//! the retired version-1 handshake, which answers `410 Gone`; `POST /rpc` — the
//! authenticated request channel; and `POST /subscribe`, the long-poll for
//! push-style updates.
//! The subscribe handler is the one place a request is *held open*: it
//! authenticates through the core, then either returns pending events immediately
//! or parks on the core's log-tail signal (up to `subscribe_hold`) and returns
//! the moment a relevant event is appended. The wait lives here, never in the
//! core loop. What a caller may hold open meanwhile is bounded by
//! [`crate::edge`].

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Extension, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{post, MethodRouter};
use axum::{Json, Router};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::core::{CoreHandle, SubscribeOutcome};
use crate::edge::{Edge, EdgeLimits, LargePlace, SMALL_BODY_BYTES};
use crate::pairing::{PairError, PairFinish, PairFinished, PairOffer, PairStart};
use crate::rpc_envelope::{ChannelError, Rejection, SEALED_REPLY_HEADER};

/// Request-body ceiling for the sealed channel. A `bundle_submit` carries a
/// DTN bundle up to
/// [`MAX_BUNDLE_BYTES`](rrn_protocol::bundle::MAX_BUNDLE_BYTES) hex-encoded
/// (≈ 2×) inside a signed, sealed envelope, so the axum default (2 MiB) would
/// 413 a legitimate full bundle before the seal is ever opened. Sized to that
/// worst case plus headroom for the envelope/seal framing — the same worst case
/// as the operator socket's request line; every other request is far smaller.
const MOBILE_BODY_LIMIT: usize = crate::rpc_client::LOCAL_REQUEST_LINE_LIMIT;

/// The longest a `/subscribe` with a cursor past the end of the log is held:
/// under the 8 s a phone's background check waits, and not zero, so an app that
/// ignores a lower cursor does not ask again in a tight loop.
const PAST_END_HOLD: Duration = Duration::from_secs(3);

/// Router state: the core handle, how long a `/subscribe` is held open, and
/// what callers may hold open meanwhile.
#[derive(Clone)]
struct AppState {
    core: CoreHandle,
    subscribe_hold: Duration,
    edge: Arc<Edge>,
}

/// Builds the router over a core handle, the subscribe hold duration and the
/// bounds on callers.
fn app(core: CoreHandle, subscribe_hold: Duration, limits: EdgeLimits) -> Router {
    let edge = Arc::new(Edge::new(limits));
    // `/rpc` carries `bundle_submit`, the one large body; every other route's
    // fits a small one.
    let read = |route: MethodRouter<AppState>, limit: usize| {
        route
            .route_layer(DefaultBodyLimit::max(limit))
            .route_layer(from_fn_with_state((edge.clone(), limit), read_first))
    };
    Router::new()
        .route("/pair", post(pair_retired))
        .route("/pair/start", read(post(pair_start), SMALL_BODY_BYTES))
        .route("/pair/finish", read(post(pair_finish), SMALL_BODY_BYTES))
        .route("/rpc", read(post(rpc), MOBILE_BODY_LIMIT))
        .route("/subscribe", read(post(subscribe), SMALL_BODY_BYTES))
        .with_state(AppState {
            core,
            subscribe_hold,
            edge,
        })
}

/// Reads a request's body under the time limit and hands the handler the bytes,
/// with the large place they hold if they needed one.
async fn read_first(
    State((edge, limit)): State<(Arc<Edge>, usize)>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
    next: Next,
) -> Response {
    let (parts, body) = request.into_parts();
    match edge.read(body, limit, peer.ip()).await {
        Ok((bytes, large)) => {
            let mut request = Request::from_parts(parts, Body::from(bytes));
            request.extensions_mut().insert(large);
            next.run(request).await
        }
        Err(refused) => refused.into_response(),
    }
}

/// Serves the mobile HTTP surface on `listener` until `shutdown` flips to true.
/// `subscribe_hold` is how long a long-poll waits before an empty heartbeat.
pub async fn serve(
    listener: TcpListener,
    core: CoreHandle,
    subscribe_hold: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let router = app(core, subscribe_hold, EdgeLimits::default());
    let service = router.into_make_service_with_connect_info::<SocketAddr>();
    let result = axum::serve(listener, service)
        .with_graceful_shutdown(async move {
            // Resolves when the station begins shutting down; ignore a dropped
            // sender (the station is going away regardless).
            let _ = shutdown.wait_for(|stopping| *stopping).await;
        })
        .await;
    if let Err(e) = result {
        tracing::warn!(error = %e, "mobile HTTP server stopped with an error");
    }
}

/// `POST /pair` — the retired version-1 handshake. Always `410 Gone`, with no
/// compatibility window: if it still worked, an attacker would use it.
async fn pair_retired() -> (StatusCode, String) {
    pair_refusal(PairError::Retired)
}

/// `POST /pair/start` — a device's commitment; answers with the station's
/// signed offer.
async fn pair_start(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(large): Extension<Option<LargePlace>>,
    Json(request): Json<PairStart>,
) -> Result<Json<PairOffer>, (StatusCode, String)> {
    if !state.edge.may_start_pairing(peer.ip()) {
        return Err(pair_refusal(PairError::Busy));
    }
    let core = state.core.clone();
    state
        .edge
        .call(large, async move { core.pair_start(request).await })
        .await
        .map(Json)
        .map_err(pair_refusal)
}

/// `POST /pair/finish` — a device's reveal; answers `awaiting-operator`.
async fn pair_finish(
    State(state): State<AppState>,
    Extension(large): Extension<Option<LargePlace>>,
    Json(request): Json<PairFinish>,
) -> Result<Json<PairFinished>, (StatusCode, String)> {
    let core = state.core.clone();
    state
        .edge
        .call(large, async move { core.pair_finish(request).await })
        .await
        .map(Json)
        .map_err(pair_refusal)
}

/// A refused pairing request: a short fixed body, which a client may match but
/// must not show, since nothing signs it (`docs/spec/pairing.md`).
fn pair_refusal(e: PairError) -> (StatusCode, String) {
    let status = match e {
        PairError::Retired => StatusCode::GONE,
        PairError::Busy | PairError::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::BAD_REQUEST,
    };
    (status, e.as_str().to_string())
}

/// `POST /rpc` — a paired mobile's authenticated request.
///
/// The body is the opaque sealed envelope; the response body is the opaque
/// sealed reply. The transport is bytes in, bytes out — everything meaningful is
/// inside the seal (ADR-0008). An authentication failure maps to `401` (the
/// mobile is not, or not provably, a paired member); a malformed or
/// wrong-recipient envelope to `400`; a shutting-down core to `503`.
async fn rpc(
    State(state): State<AppState>,
    Extension(large): Extension<Option<LargePlace>>,
    body: Bytes,
) -> Result<Vec<u8>, MemberRefusal> {
    let core = state.core.clone();
    state
        .edge
        .call(large, async move { core.rpc_request(body.into()).await })
        .await
        .map_err(MemberRefusal::from)
}

/// `POST /subscribe` — a paired mobile's long-poll for push updates.
///
/// Same sealed envelope as `/rpc` (method `subscribe`, params carry the
/// `last_seen_event_id` cursor). The handler authenticates through the core, then
/// either returns pending events immediately or parks on the log-tail signal
/// until an event is appended or `subscribe_hold` elapses (an empty heartbeat).
/// A cursor past the end of the log is held no longer than [`PAST_END_HOLD`].
/// The response is the same sealed reply shape, carrying `{last_seen_event_id,
/// events}` as its result. A request that waits holds one of the member's few
/// waiting places, and is answered `429` if a newer one takes it.
async fn subscribe(
    State(state): State<AppState>,
    Extension(large): Extension<Option<LargePlace>>,
    body: Bytes,
) -> Result<Vec<u8>, MemberRefusal> {
    let core = &state.core;
    let arrived = {
        let core = core.clone();
        state
            .edge
            .call(large, async move { core.subscribe(body.into()).await })
            .await
    };
    match arrived {
        Err(e) => Err(e.into()),
        Ok(SubscribeOutcome::Ready(sealed)) => Ok(sealed),
        Ok(SubscribeOutcome::Waiting {
            member,
            last_seen,
            past_end,
            binding,
            reported,
        }) => {
            let Some(mut place) = state.edge.park(member) else {
                return Err(too_many_waiting().into());
            };
            let mut tail = core.log_tail_watch();
            let hold = tokio::time::sleep(if past_end {
                state.subscribe_hold.min(PAST_END_HOLD)
            } else {
                state.subscribe_hold
            });
            tokio::pin!(hold);
            loop {
                tokio::select! {
                    _ = &mut place.replaced => return Err(too_many_waiting().into()),
                    _ = &mut hold => {
                        // Timeout: return a sealed empty heartbeat advancing the
                        // cursor. `None` here would only be a seal failure.
                        return match core
                            .poll_events(member, last_seen, binding, reported, true)
                            .await
                            .map_err(channel_refusal)?
                        {
                            Some(sealed) => Ok(sealed),
                            None => Err((
                                StatusCode::SERVICE_UNAVAILABLE,
                                "could not seal subscribe reply".to_string(),
                            )
                                .into()),
                        };
                    }
                    changed = tail.changed() => {
                        if changed.is_err() {
                            // The core dropped the tail sender — shutting down.
                            return Err((
                                StatusCode::SERVICE_UNAVAILABLE,
                                "station unavailable".to_string(),
                            )
                                .into());
                        }
                        if let Some(sealed) = core
                            .poll_events(member, last_seen, binding, reported, false)
                            .await
                            .map_err(channel_refusal)?
                        {
                            return Ok(sealed);
                        }
                        // Tail advanced but nothing for this member — keep waiting.
                    }
                }
            }
        }
    }
}

fn too_many_waiting() -> (StatusCode, String) {
    (
        StatusCode::TOO_MANY_REQUESTS,
        "too many open subscriptions".to_string(),
    )
}

fn channel_refusal(e: ChannelError) -> (StatusCode, String) {
    (channel_status(e), e.as_str().to_string())
}

/// A refusal on the member routes: the status and plain reason every reader
/// gets, and the sealed reply beside them when there is one.
struct MemberRefusal {
    status: StatusCode,
    reason: String,
    sealed: Option<Vec<u8>>,
}

impl From<(StatusCode, String)> for MemberRefusal {
    fn from((status, reason): (StatusCode, String)) -> Self {
        MemberRefusal {
            status,
            reason,
            sealed: None,
        }
    }
}

impl From<Rejection> for MemberRefusal {
    fn from(rejection: Rejection) -> Self {
        MemberRefusal {
            sealed: rejection.sealed,
            ..channel_refusal(rejection.error).into()
        }
    }
}

impl IntoResponse for MemberRefusal {
    fn into_response(self) -> Response {
        let mut headers = HeaderMap::new();
        if let Some(sealed) = self.sealed {
            let value = HeaderValue::from_str(&crate::core::hex(&sealed))
                .expect("hex is a valid header value");
            headers.insert(SEALED_REPLY_HEADER, value);
        }
        (self.status, headers, self.reason).into_response()
    }
}

/// Maps a [`ChannelError`] to the HTTP status the mobile sees. Authentication
/// failures are `401`-equivalent; framing/addressing errors are `400`.
fn channel_status(e: ChannelError) -> StatusCode {
    match e {
        ChannelError::Sealed
        | ChannelError::BadSignature
        | ChannelError::NotPaired
        | ChannelError::StaleTimestamp
        | ChannelError::Replay => StatusCode::UNAUTHORIZED,
        ChannelError::Malformed
        | ChannelError::UnsupportedVersion
        | ChannelError::WrongRecipient => StatusCode::BAD_REQUEST,
        ChannelError::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
    }
}

#[cfg(test)]
mod tests;
