//! Single integration-test binary for `rrn-station`.
//!
//! Each former `tests/<name>.rs` file is a module here, so the crate links and
//! stalls once for all its integration tests instead of once per file. Test
//! names keep a `<name>::` prefix; run one former file with
//! `cargo test -p rrn-station --test it <name>`.
#[cfg(target_os = "linux")]
mod at_rest_dmcrypt;
mod at_rest_hygiene;
mod audit_regressions;
mod backup_archive;
mod backup_recover;
mod cached_readers;
#[cfg(unix)]
mod ceremony_console;
mod charter_changes;
mod cross_platform_channel;
mod cross_platform_contract;
mod cross_platform_inquiry;
mod cross_platform_listing;
mod cross_platform_listing_update;
mod cross_platform_vouch;
#[cfg(unix)]
mod data_dir_lock;
#[cfg(unix)]
mod enrollment_console;
#[cfg(unix)]
mod field_test_lora_dryrun;
mod ipc;
mod jury_rules;
mod offline_lifecycle;
mod outage_72h;
mod pairing;
mod peer_port;
#[cfg(unix)]
mod radio_adapter;
mod reason_registry;
mod record_sizes;
mod refusals;
#[cfg(unix)]
mod restore_review;
mod reticulum_spike;
mod rpc_channel;
#[cfg(unix)]
mod settlement_windows;
mod sms_carrier;
mod trouble;
mod two_station_e2e;
mod version;
