//! Single integration-test binary for `rrn-mobile-ffi`.
//!
//! Each former `tests/<name>.rs` file is a module here, so the crate links and
//! stalls once for all its integration tests instead of once per file. Test
//! names keep a `<name>::` prefix; run one former file with
//! `cargo test -p rrn-mobile-ffi --test it <name>`.
mod cross_platform_canonical;
mod cross_platform_dispute_statements;
mod cross_platform_dtn_certs;
mod cross_platform_governance_records;
mod cross_platform_market_records;
mod pairing_v2;
mod recovery_ceremony;
