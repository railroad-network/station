//! Stable reason codes for refusals (ADR-0037 §1).
//!
//! A refusal a member can meet and act on carries a `reason` slug and its
//! `params`, so a reader can say what went wrong in its own words. An error
//! enum declares its codes with [`reasons!`], which sorts every variant into
//! one of four lists:
//!
//! - `coded`: has a permanent slug of its own.
//! - `wraps`: carries another coded error, whose reason it reports.
//! - `internal`: the station failed. It reports [`INTERNAL`], with no detail.
//! - `unassigned`: sends no reason.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use serde_json::{Map, Value};

/// One permanent code and the names of the params sent with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Code {
    /// `<crate>.<enum>.<variant>`, or `<crate>.<variant>` where the crate has
    /// one error enum. Never renamed.
    pub slug: &'static str,
    /// The keys of `params`. Every value is an integer.
    pub params: &'static [&'static str],
}

/// The one code every internal failure reports.
pub const INTERNAL: Code = Code {
    slug: "station.internal",
    params: &[],
};

/// The code and values a particular refusal carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reason {
    slug: &'static str,
    params: Map<String, Value>,
}

impl Reason {
    #[doc(hidden)]
    pub fn new(slug: &'static str, params: &[(&str, &dyn Param)]) -> Self {
        Reason {
            slug,
            params: params
                .iter()
                .map(|(name, value)| ((*name).to_string(), value.to_value()))
                .collect(),
        }
    }

    /// [`INTERNAL`] as a reason.
    pub fn internal() -> Self {
        Self::new(INTERNAL.slug, &[])
    }

    /// Whether this is [`INTERNAL`].
    pub fn is_internal(&self) -> bool {
        self.slug == INTERNAL.slug
    }

    /// The slug.
    pub fn slug(&self) -> &'static str {
        self.slug
    }

    /// The params, empty when the code has none.
    pub fn params(&self) -> &Map<String, Value> {
        &self.params
    }
}

/// An error enum with a reason table, declared by [`reasons!`].
pub trait HasReason {
    /// The codes this enum assigns itself, in declaration order.
    const CODES: &'static [Code];

    /// The reason this value reports, or `None` if its variant is unassigned.
    fn reason(&self) -> Option<Reason>;
}

/// A value that may be published in `params`.
///
/// Implemented for integers only (amounts are integer centicommons), so a
/// table cannot name an address, a memo or any other text.
pub trait Param: sealed::Sealed {
    /// The JSON form.
    fn to_value(&self) -> Value;
}

mod sealed {
    pub trait Sealed {}
}

macro_rules! integer_params {
    ($($ty:ty),+) => {$(
        impl sealed::Sealed for $ty {}
        impl Param for $ty {
            fn to_value(&self) -> Value {
                Value::from(*self)
            }
        }
    )+};
}
integer_params!(u8, u32, u64, usize, i64);

/// Declares the reason table of one error enum. See the crate docs.
///
/// ```
/// enum Error {
///     TooMuch { limit_centi: i64, memo: String },
///     NotYours,
///     Disk(std::io::Error),
/// }
///
/// rrn_reason::reasons! {
///     Error = "demo";
///     coded { TooMuch { limit_centi } => "too_much", }
///     internal { Disk }
///     unassigned { NotYours }
/// }
///
/// use rrn_reason::HasReason;
/// let refused = Error::TooMuch { limit_centi: 50, memo: "private".into() };
/// let reason = refused.reason().unwrap();
/// assert_eq!(reason.slug(), "demo.too_much");
/// assert_eq!(reason.params().len(), 1);
/// assert!(Error::NotYours.reason().is_none());
/// ```
///
/// A variant left out of every list is a compile error:
///
/// ```compile_fail,E0004
/// enum Error {
///     Listed,
///     Forgotten,
/// }
///
/// rrn_reason::reasons! {
///     Error = "demo";
///     unassigned { Listed }
/// }
/// ```
///
/// So is publishing a field that is not an integer:
///
/// ```compile_fail,E0277
/// enum Error {
///     Bad { memo: String },
/// }
///
/// rrn_reason::reasons! {
///     Error = "demo";
///     coded { Bad { memo } => "bad", }
/// }
/// ```
#[macro_export]
macro_rules! reasons {
    (
        $ty:ident = $prefix:literal;
        $(coded { $($coded:ident $({ $($field:ident),+ })? => $name:literal,)+ })?
        $(wraps { $($wraps:ident),+ })?
        $(internal { $($internal:ident),+ })?
        $(unassigned { $($unassigned:ident),+ $(,)? })?
    ) => {
        impl $crate::HasReason for $ty {
            const CODES: &'static [$crate::Code] = &[$($(
                $crate::Code {
                    slug: ::core::concat!($prefix, ".", $name),
                    params: &[$($(::core::stringify!($field)),+)?],
                },
            )+)?];

            fn reason(&self) -> ::core::option::Option<$crate::Reason> {
                match self {
                    $($($ty::$coded { $($($field,)+)? .. } => {
                        ::core::option::Option::Some($crate::Reason::new(
                            ::core::concat!($prefix, ".", $name),
                            &[$($(
                                (::core::stringify!($field), $field as &dyn $crate::Param),
                            )+)?],
                        ))
                    })+)?
                    $($($ty::$wraps(inner) => {
                        use $crate::HasReason as _;
                        inner.reason()
                    })+)?
                    $($($ty::$internal { .. } => {
                        ::core::option::Option::Some($crate::Reason::internal())
                    })+)?
                    $($($ty::$unassigned { .. } => ::core::option::Option::None,)+)?
                }
            }
        }
    };
}
