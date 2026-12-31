# SEC.13 — Peer port: authenticated reads, bounded request line, bounded per-request load

**Repo:** station
**Fixes:** RRN-A-025 (Medium); closes August RRN-A-003 (Medium) for disclosure and availability.
**Crates / paths:** `rrn-station` (`src/gossip.rs`, `src/rpc_client.rs`, `src/server.rs`,
`src/rpc.rs`, `src/core.rs` — `do_log_range`, `Command::LogRange`; `src/config.rs`,
`src/station.rs`, `src/main.rs` — `cmd_peers_list`), `rrn-storage` (`src/log.rs` — new
`AppendLog::range`), tests in `crates/rrn-station/tests/it/` (new `peer_port` module).
**Depends on:** none. **Needs maintainer decision** (who may read the chain over the peer
port → an ADR-0020 Clarification). **Peer-protocol change** (station↔station only:
`log_range` params/result) — no mobile consumer, no fixture.
**Branch:** `fix/peer-port-bounds-and-replica-allowlist`
**PR title:** `fix(station): bound peer-port reads and serve the chain only to configured replicas`

> **Provenance.** Traced by reading. `handle_peer_conn` (`gossip.rs:214-239`) calls
> `read_line` into a `String` with no cap, so a connection that never sends `\n` grows a
> buffer without limit; the Unix socket (`server.rs:75-111`) and the client side
> (`rpc_client.rs:18-40`, used by the replica's `peer_call` and the CLI) do the same.
> `log_range` (`core.rs:2839-2853`) goes through `AppendLog::iter_from` →
> `collect_from` (`log.rs:363-365, 397-412`), which loads **every row from `from_seq`
> to the tail** on the single core thread before filtering by `to_seq`, so a one-entry
> request costs a whole-log read. `dispatch_peer` (`gossip.rs:242-273`) serves
> `peer_handshake`/`log_tail`/`log_range` to any source; the handshake's `our_address`
> is parsed and ignored (`:245-246`). Anyone who reaches `[network] listen` gets the
> whole chain — vouch graph, memos, dispute statements, inquiry threads. The replica
> client also re-pulls `1..=tail` every round (`gossip.rs:353-364`).

## Goal

1. No line-JSON surface (peer port, Unix socket, replica client, CLI client) reads an
   unbounded line; an oversize line is refused and the connection closed.
2. One `log_range` call costs at most one bounded SQL page on the core thread; the
   replica pulls in pages from a per-peer cursor instead of the whole log each round.
3. (After ratification) the replica method set is served only to loopback and to the
   operator's configured replica addresses; everyone else gets a typed refusal.
4. The threat model and runbook state what a replica copy discloses and who may read it.

## Pre-decisions (maintainer-recorded; implement as written)

1. **Shared bounded line reader** in `rpc_client.rs` (the module already owns the line
   codec): `pub async fn read_line_bounded<R: AsyncBufRead + Unpin>(r: &mut R, buf: &mut
   Vec<u8>, max: usize) -> Result<usize, LineError>`, implemented as
   `(&mut *r).take(max as u64 + 1).read_until(b'\n', buf)`; `0` = EOF; more than `max`
   bytes without a newline → `LineError::TooLong { max }`; non-UTF-8 → `LineError::NotUtf8`;
   I/O → `LineError::Io`. Callers decode with `std::str::from_utf8` after the cap check.
2. **Constants** (`pub const`, in `rpc_client.rs` beside the reader):
   - `PEER_REQUEST_LINE_LIMIT: usize = 4 * 1024` — peer requests are three tiny methods.
     (ADR-0029 §6's future `fed_*` methods raise it per method in their own ticket.)
   - `LOCAL_REQUEST_LINE_LIMIT: usize = MAX_BUNDLE_BYTES * 2 + 256 * 1024` — the same
     formula as `MOBILE_BODY_LIMIT` (`mobile_server.rs:38`): the largest socket request
     is `bundle_submit` with a hex bundle. Make `MOBILE_BODY_LIMIT` reference it.
   - `PEER_RESPONSE_LINE_LIMIT: usize = 4 * LOCAL_REQUEST_LINE_LIMIT + 1024 * 1024` — any
     log entry entered through a surface bounded by `LOCAL_REQUEST_LINE_LIMIT`, and a
     `WireEntry` serializes bytes as JSON number arrays (≤ 4 bytes per byte).
   - `LOCAL_RESPONSE_LINE_LIMIT: usize = 64 * 1024 * 1024` — CLI sanity bound.
   - `PEER_IDLE_TIMEOUT: Duration = 10s` per line read on the peer port.
   - `MAX_PEER_CONNECTIONS: usize = 8` concurrent peer connections (tokio `Semaphore`,
     `try_acquire_owned`; when full the accepted stream is dropped at once).
   - `MAX_LOG_RANGE_ENTRIES: u32 = 256`, `MAX_LOG_RANGE_PAGE_BYTES: usize = 1024 * 1024`
     (sum of `payload.bytes.len()`; always at least one entry, so a single entry larger
     than the budget is still served), `MAX_PAGES_PER_ROUND: usize = 64`.
3. **Oversize handling.** Server sides answer one `INVALID_REQUEST` line
   `"request line exceeds {max} bytes"` and close the connection (it cannot resync). The
   peer port also closes on `PEER_IDLE_TIMEOUT` with no reply. Client sides fail the call
   with an `anyhow` error naming the cap (a failed gossip round, as today).
4. **Paged `log_range` — peer-protocol change, both stations upgrade together.**
   `LogRangeParams` gains a required `limit: u32`; `LogRangeResult` gains a required
   `next_from_seq: u64` (the seq after the last entry served; `from_seq` when empty). The
   server clamps `limit` to `1..=MAX_LOG_RANGE_ENTRIES`. No `serde(default)`: an old
   replica's request without `limit` gets `INVALID_PARAMS` ("missing field `limit`") and
   shows as an unreachable peer in `rrn status`, instead of silently stalling at page one.
   The PR body states the upgrade order (writer and replicas together).
5. **`AppendLog::range(from_seq, to_seq, limit) -> Result<Vec<LogEntry>>`** in
   `rrn-storage/src/log.rs`: `WHERE seq >= ?1 AND seq <= ?2 ORDER BY seq LIMIT ?3`.
   `do_log_range` uses it and applies the byte budget. `iter_from`/`collect_from` stay
   (other readers use them; their eagerness is out of scope).
6. **Replica cursor** in `gossip_loop`: in-memory `HashMap<String, u64>` per peer,
   starting at 1 (a restart re-pulls once; `append_raw` dedups). Each round pulls pages
   from the cursor until `next_from_seq > tail`, an empty page, or `MAX_PAGES_PER_ROUND`,
   checking `shutdown` between pages; the cursor advances only after `append_entries`
   returns. If the handshake tail is below `cursor - 1` (writer restored from an older
   backup), warn once and reset the cursor to 1.
7. **(Gated on the decision below.)** `[network] replicas: Vec<IpAddr>` (serde default
   empty; exact addresses, no CIDR — no new dependency). Loopback (`127.0.0.0/8`, `::1`,
   and IPv4-mapped forms via `to_canonical()`) is always allowed. The check is per method
   for the replica set only (`peer_handshake`, `log_tail`, `log_range`), so ADR-0029 §6
   federation methods can carry their own `rrn.fed.hello` authentication later. Refusal:
   new `rpc::PEER_NOT_ALLOWED: i32 = -32011` with the constant message `"this address is
   not a configured replica"`; `tracing::warn!` once per source address per process
   (a `HashSet` capped at 256), `debug` thereafter. Startup warns when `[network] listen`
   is non-loopback and `replicas` is empty. `station peers list` prints the allowlist.

## Needs maintainer decision

**Who may read the chain over the peer port.** Today: anyone who can reach it. ADR-0020
§7 and its 2026-09-14 Clarification say a writer "still serves its peer port so replicas
can copy the chain" but do not say who counts as a replica. Options:
- **(A, recommended)** loopback + `[network] replicas` source addresses (pre-decision 7),
  identified by network position until Phase 3 extends the ADR-0029 §6 hello to replicas.
  No signed-record change. Residual: an on-LAN attacker who takes over a listed IP.
- **(B)** a signed challenge-response under the replica's station key
  (`[network] replica_keys`): a new signed kind with a CBOR fixture and a second
  round trip on a one-shot protocol — Phase 3 machinery built early.
- **(C)** keep it open and only document the disclosure.

The session implements Steps 1–3 (bounds, paging, docs for them — none depend on the
decision), drafts a dated **"Clarification (<date>) — who may read the chain over the
peer port"** appended to `docs/adr/0020-single-writer-log-dtn-submission.md` stating
option A (the replica method set is served to loopback and configured replica addresses
only; federation partners never receive `log_range`, consistent with ADR-0029's
"never full partner logs" decision), opens the PR as a **draft**, and STOPS. After
ratification it implements Step 4 in the same PR.

## Read first

- `crates/rrn-station/src/gossip.rs` — whole file (443 lines): `serve_peers` 186-211,
  `handle_peer_conn` 214-239, `dispatch_peer` 242-273, `gossip_loop` 290-334,
  `gossip_with_peer` 338-374, `peer_call` 378-403.
- `crates/rrn-station/src/rpc_client.rs:18-40`; `src/server.rs:75-111`; `src/rpc.rs:19-31`.
- `crates/rrn-station/src/core.rs`: `Command::LogRange` 190-197, `CoreHandle::log_range`
  519-534, run arm 907-913, `do_log_range` 2839-2853, `do_append_entries` 2855-2920;
  tests `test_core` (~7637), `wire_vouch` 7653, `gossip_apply_accepts_valid…` 7668.
- `crates/rrn-storage/src/log.rs`: `append_raw` 235-270, `iter_from` 363, `collect_from`
  397-412, test helper `append_note`.
- `crates/rrn-station/src/config.rs`: `NetworkConfig` 419-429, `check_role_peers` 910;
  `src/station.rs:343-386` (peer listener + gossip spawn); `src/main.rs:451-465`.
- `crates/rrn-station/tests/it/two_station_e2e.rs` (writer/replica configs,
  `log_content_set`, `wait_until`) and `tests/it/ipc.rs` (raw socket lines).
- ADR-0020 §7 + Clarification (`docs/adr/0020-…md:111-187`); ADR-0029 §6 item 1 and the
  context bullet at `:47-53`.
- `docs/threat-model.md:1702-1726` (Spoofing), `:1776-1793` (DoS), `:1798-1806`;
  `docs/community-setup.md:128-131`, `:150-180`.

## Design (implement exactly)

### Step 1 — bounded line reader everywhere
Add pre-decisions 1–3 to `rpc_client.rs`. `handle_peer_conn`: `read_line_bounded(…,
PEER_REQUEST_LINE_LIMIT)` under `timeout(PEER_IDLE_TIMEOUT, …)`; `serve_peers`: the
semaphore. `server.rs::handle_conn`: `LOCAL_REQUEST_LINE_LIMIT`, no idle timeout (the
socket is owner-only). `request_response` takes `max_line: usize`; `UnixClient::call`
passes `LOCAL_RESPONSE_LINE_LIMIT`, `peer_call` passes `PEER_RESPONSE_LINE_LIMIT`.
Check: `cargo test -p rrn-station --test it ipc`.

### Step 2 — paged `log_range`
`AppendLog::range` (pre-decision 5); `Command::LogRange`/`CoreHandle::log_range` carry
`limit` and return `(Vec<WireEntry>, u64)`; `do_log_range` clamps, pages, applies the
byte budget. Params/result per pre-decision 4; client cursor per pre-decision 6. Correct
the module doc of `gossip.rs` ("Pull the peer's whole log") and `gossip_with_peer`'s
comment. Check: `cargo test -p rrn-storage log::` and `--test it two_station_e2e`.

### Step 3 — docs for Steps 1–2, the ADR-0020 Clarification draft; open draft PR; STOP.

### Step 4 — (after ratification) replica allowlist
Pre-decision 7: config field + parse test, `peer_allowed(ip, &replicas) -> bool` pure fn,
the per-method gate in `dispatch_peer` (thread the source `SocketAddr` from `accept`),
`PEER_NOT_ALLOWED`, the startup warning, `station peers list`. Check: unit tests below.

## Tests (must exist and pass)

- **`peer_port::oversize_request_line_is_refused_and_closed`** (integration, new
  `tests/it/peer_port.rs`, `mod peer_port;` in `main.rs`): raw TCP to a writer's peer
  port, write `PEER_REQUEST_LINE_LIMIT + 1` bytes with no newline; within 5 s read one
  `INVALID_REQUEST` line then EOF; `whoami` over the socket still answers. **Fails on
  `main`** (no reply ever; the 5 s read times out).
- **`peer_port::replica_converges_on_a_log_longer_than_one_page`**: seed the writer's DB
  before start with 600 entries (`AppendLog::append`), start writer + replica, wait until
  `log_content_set` matches; with `MAX_LOG_RANGE_ENTRIES = 256` that is ≥ 3 pages.
- **`peer_port::unix_socket_oversize_line_is_refused`**: `LOCAL_REQUEST_LINE_LIMIT + 1`
  bytes → `INVALID_REQUEST` + EOF; a fresh connection still works.
- **`core::log_range_is_one_bounded_page`** (unit): replica `test_core`, 600 `wire_vouch`
  entries; `do_log_range(1, u64::MAX, 10_000)` returns 256 entries and
  `next_from_seq == 257`; `(599, 1_000, 256)` returns 2 and `601`; `(700, 800, 10)` empty, `700`.
- **`core::log_range_respects_the_byte_budget`**: five 300 KiB `SignedPayload<dcbor::CBOR>`
  byte-string entries → a page of 3 (≤ 1 MiB); a single 2 MiB entry is still served alone.
- **`log::range_is_bounded_in_sql`** (rrn-storage unit): `range(5, 3, 10)` empty,
  `range(1, 10, 4)` returns seqs 1–4.
- **`rpc_client::read_line_bounded_caps_and_eofs`** (unit, `tokio::io::duplex`): exact-max
  line ok; max+1 without newline → `TooLong`; non-UTF-8 → `NotUtf8`; EOF → 0.
- **`rpc_client::peer_response_cap_fits_the_largest_entry`**: a `LogRangeResult` holding
  one entry of `LOCAL_REQUEST_LINE_LIMIT` payload bytes serializes under
  `PEER_RESPONSE_LINE_LIMIT`.
- (Step 4) **`gossip::peer_allowed_loopback_and_listed_only`**: `127.0.0.2`, `::1`,
  `::ffff:127.0.0.1` allowed; listed `192.168.1.20` and `::ffff:192.168.1.20` allowed;
  unlisted refused. **`gossip::unlisted_source_gets_peer_not_allowed`**: `dispatch_peer`
  with a refused source returns `-32011` for all three methods and serves nothing.
  **`config::network_replicas_parse`**: valid list parses; `"not-an-ip"` is a config error.

## Docs

- `docs/threat-model.md` DoS (`:1776-1793`): replace "Peer reads are bounded by line
  framing" with: "Every line-JSON surface caps its line (peer requests 4 KiB, local
  socket ≈ 8.25 MiB, peer responses ≈ 34 MiB) and closes the connection on overflow; the
  peer port also caps concurrent connections at 8 and idle reads at 10 s; one
  `log_range` call reads at most 256 entries / 1 MiB in one bounded SQL page, and a
  replica pulls in pages from a cursor." Drop "a replica still pulls the writer's whole
  log each round" from the residual; keep the no-rate-limiting residual.
- `docs/threat-model.md` `rrn-station`: add **"Information disclosure — the replica
  copy"**: the peer port serves the whole chain (vouch graph, memos, dispute statements,
  inquiry threads); served only to loopback and `[network] replicas`; *Residual:* source
  address is network position, not cryptographic identity, and the TCP stream is
  plaintext — run a non-local replica over a VPN or SSH tunnel. Update the Spoofing
  residual (`:1724-1726`) to point at it.
- `docs/community-setup.md:128-131, 150-180`: keep loopback as the default; in the
  replica paragraph say the writer must bind a LAN address **and** list the replica's IP
  under `[network] replicas`, that the replica receives every record on the log, and to
  prefer a tunnel off the LAN. Fix "Port 7400 should stay unreachable" to "unreachable
  except from your configured replicas".
- `docs/adr/0020-…md`: the Clarification (decision section). Append-only; no edit above it.
- `docs/security/audit-2026-10.md`: an **Update (date, PR #N)** paragraph under
  RRN-A-025 (bounds, paging, allowlist, docs; residual: no crypto peer auth until Phase
  3, no transport encryption). Same one-line Update under RRN-A-003 in
  `docs/security/audit-2026-08.md`.

## Acceptance

- Verification gate green; the tests above pass; `oversize_request_line_is_refused_and_closed`
  fails on `main`.
- `grep -n "read_line(" crates/rrn-station/src/{gossip,server,rpc_client}.rs` → nothing.
- `grep -n "iter_from" crates/rrn-station/src/core.rs` shows no use inside `do_log_range`.
- `./scripts/demo-phase-0.sh` (writer + replica converge) still passes.
- Draft PR stops after Step 3 with the Clarification; Step 4 only after ratification.

## Out of scope

- Phase 3 federation methods on the peer port and their hello auth — ADR-0029 tickets.
- Eager `iter_from` in `/subscribe` (`events.rs`) and other readers — SEC.20 (long-poll).
- Rate limiting per source; transport encryption (ADR-0029: none added).
- Panic containment / `after_seq + 1` — SEC.1. Channel-side read scoping — SEC.20.

## Reviewer prompt must include

1. No `read_line`/unbounded `read_to_end` remains on any line-JSON surface; oversize →
   one error line + close (server) or a typed failure (client); the idle timeout cannot
   fire on the owner-only Unix socket.
2. `do_log_range` issues one SQL query with `LIMIT`, clamps `limit`, always serves ≥ 1
   entry when one exists, and `next_from_seq` is right for empty, partial and full pages.
3. The replica cursor cannot skip entries (advances only after apply; resets when the
   writer's tail shrinks) and a round is bounded by `MAX_PAGES_PER_ROUND`.
4. Step 4 did not land before ratification; the allowlist gates only the three replica
   methods, normalizes IPv4-mapped addresses, and the refusal leaks nothing.
5. `PEER_RESPONSE_LINE_LIMIT` really exceeds the largest servable entry's JSON size.
