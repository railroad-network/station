//! The one type a refusal is built as, whichever door it leaves by: the
//! operator socket, the peer port, or the sealed member channel.

use std::error::Error;
use std::fmt::Display;

use rrn_reason::{HasReason, Reason};
use serde_json::{Map, Value};

use crate::reason::StationReason;
use crate::rpc;
use crate::rpc_envelope::ResponseError;

/// Why the station refused a request: one of the codes in [`crate::rpc`], a
/// diagnostic message, and, where a member can act on it, a [`Reason`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    code: i32,
    message: String,
    reason: Option<Reason>,
    fault: Option<String>,
}

impl Refusal {
    fn new(code: i32, message: impl Into<String>) -> Self {
        Refusal {
            code,
            message: message.into(),
            reason: None,
            fault: None,
        }
    }

    /// The request was not a well-formed envelope.
    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::new(rpc::INVALID_REQUEST, message)
    }

    /// The door the request came in by serves no method of that name.
    pub fn method_not_found(message: impl Into<String>) -> Self {
        Self::new(rpc::METHOD_NOT_FOUND, message)
    }

    /// The request's parameters, or the record it carries, were not acceptable.
    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(rpc::INVALID_PARAMS, message)
    }

    /// The station failed while executing the request.
    pub fn internal(cause: impl Display) -> Self {
        let message = cause.to_string();
        Self::new(rpc::INTERNAL_ERROR, message.clone())
            .with_reason(Some(Reason::internal()))
            .recorded_as(message)
    }

    /// A write sent to a read-replica.
    pub fn read_replica(message: impl Into<String>) -> Self {
        Self::new(rpc::READ_REPLICA, message).explained_by(&StationReason::ReadOnly)
    }

    /// A member with no write allowance left (ADR-0054).
    /// A member's request stamped too far from the station's clock, which
    /// reads `station_time`.
    pub fn clock_skew(station_time: i64) -> Self {
        Self::new(
            rpc::CLOCK_SKEW,
            crate::rpc_envelope::ChannelError::StaleTimestamp.as_str(),
        )
        .explained_by(&StationReason::ClockSkew { station_time })
    }

    /// A member with no write allowance left (ADR-0054).
    pub fn over_allowance(message: impl Into<String>) -> Self {
        Self::new(rpc::OVER_ALLOWANCE, message)
    }

    /// A replica method asked for from an address that is not a configured
    /// replica.
    pub fn peer_not_allowed() -> Self {
        Self::new(rpc::PEER_NOT_ALLOWED, rpc::PEER_NOT_ALLOWED_MESSAGE)
    }

    pub(crate) fn explained_by(self, error: &impl HasReason) -> Self {
        self.with_reason(error.reason())
    }

    pub(crate) fn with_reason(mut self, reason: Option<Reason>) -> Self {
        self.reason = reason;
        self
    }

    pub(crate) fn not_the_stations_fault(mut self) -> Self {
        self.reason = self.reason.filter(|reason| !reason.is_internal());
        self
    }

    pub(crate) fn answered_as_invalid_params(mut self) -> Self {
        self.code = rpc::INVALID_PARAMS;
        self
    }

    pub(crate) fn recorded_as(mut self, cause: impl Into<String>) -> Self {
        self.fault = Some(cause.into());
        self
    }

    pub(crate) fn fault(&self) -> Option<&str> {
        self.fault.as_deref()
    }

    /// The code the caller receives.
    pub fn code(&self) -> i32 {
        self.code
    }

    /// The diagnostic message the caller receives.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The stable reason the caller receives, if the refusal has one.
    pub fn reason(&self) -> Option<&Reason> {
        self.reason.as_ref()
    }

    fn wire_reason(reason: Option<Reason>) -> (Option<String>, Option<Map<String, Value>>) {
        match reason {
            Some(reason) => (
                Some(reason.slug().to_string()),
                Some(reason.params().clone()).filter(|params| !params.is_empty()),
            ),
            None => (None, None),
        }
    }
}

impl From<Refusal> for rpc::RpcError {
    fn from(refusal: Refusal) -> Self {
        let (reason, params) = Refusal::wire_reason(refusal.reason);
        rpc::RpcError {
            code: refusal.code,
            message: refusal.message,
            reason,
            params,
        }
    }
}

impl From<Refusal> for ResponseError {
    fn from(refusal: Refusal) -> Self {
        let (reason, params) = Refusal::wire_reason(refusal.reason);
        ResponseError {
            code: refusal.code,
            message: refusal.message,
            reason,
            params,
        }
    }
}

pub(crate) fn is_station_fault(error: &(dyn Error + 'static)) -> bool {
    std::iter::successors(Some(error), |e| (*e).source()).any(|e| {
        match e.downcast_ref::<rrn_storage::Error>() {
            // The log refuses a record whose signature does not verify, which
            // is the author's mistake.
            Some(rrn_storage::Error::InvalidSignature) => false,
            Some(_) => true,
            None => e.is::<rrn_reputation::Error>(),
        }
    })
}
