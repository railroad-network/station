//! The one type a refusal is built as, whichever door it leaves by: the
//! operator socket, the peer port, or the sealed member channel.

use std::error::Error;
use std::fmt::Display;

use crate::rpc;
use crate::rpc_envelope::ResponseError;

/// Why the station refused a request: one of the codes in [`crate::rpc`] and a
/// diagnostic message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    code: i32,
    message: String,
    fault: Option<String>,
}

impl Refusal {
    fn new(code: i32, message: impl Into<String>) -> Self {
        Refusal {
            code,
            message: message.into(),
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
        Self::new(rpc::INTERNAL_ERROR, message.clone()).recorded_as(message)
    }

    /// A write sent to a read-replica.
    pub fn read_replica(message: impl Into<String>) -> Self {
        Self::new(rpc::READ_REPLICA, message)
    }

    /// A replica method asked for from an address that is not a configured
    /// replica.
    pub fn peer_not_allowed() -> Self {
        Self::new(rpc::PEER_NOT_ALLOWED, rpc::PEER_NOT_ALLOWED_MESSAGE)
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
}

impl From<Refusal> for rpc::RpcError {
    fn from(refusal: Refusal) -> Self {
        rpc::RpcError {
            code: refusal.code,
            message: refusal.message,
        }
    }
}

impl From<Refusal> for ResponseError {
    fn from(refusal: Refusal) -> Self {
        ResponseError {
            code: refusal.code,
            message: refusal.message,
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
