# SEC.34 — The radio sidecar runs as its own OS user; same-user mode warns at every start

**Repo:** station
**Fixes:** RRN-A-048 residual (Low; PR #105 review). Not a pilot gate.
**Crates / paths:** `rrn-station` (`src/reticulum.rs`, `src/station.rs`, `src/config.rs`,
`src/sidecar.rs`, `src/main.rs`); `docs/lora-radio-bringup.md`, `docs/community-setup.md`,
`docs/threat-model.md`, `docs/adr/0026-reticulum-sidecar-ratified.md` (dated Clarification),
audit report. `scripts/reticulum/lxmf_adapter.py` should need **no change** (Pre-decision 1).
**Depends on:** PR #105 merged (SEC.22: `ChildEnv`, `child_command`, `poll_dropped`,
`route_inbound`). ADR-0026 gets an appended Clarification. **No peer wire or fixture
change.** The station↔adapter line protocol is byte-identical; only its carrier changes
from pipes to a unix socket. No mobile ticket.
**Branch:** `fix/sidecar-separate-user`
**PR title:** `fix(station): run the radio sidecar as its own user and warn at every same-user start`

> **Provenance.** PR #105 starts `rnsd`, its version probe and the LXMF adapter with an
> allowlisted environment, so `RRN_PASSPHRASE` is no longer inherited. Its review noted
> the children still run as the station's user. A same-user process can read the parent's
> environment (`ps -E` on macOS, `/proc/<ppid>/environ` on Linux), the wallet file, and a
> passphrase file named by `RRN_PASSPHRASE_FILE`. ADR-0026's "a separately-supervised
> carrier that cannot compromise the station's integrity" therefore holds only across a
> user boundary. `rnsd` and the adapter are third-party Python that parses radio input.

## Goal

A: On Linux, `rnsd` and the LXMF adapter can run as the `rrn-radio` user under systemd.
The station connects to the adapter over a unix socket and runs no Reticulum code itself.
The runbooks make this the recommended radio deployment.
B: Same-user mode warns at every start. A station that spawns `rnsd` and the adapter as
its own user says so loudly, whatever the passphrase source.

## Pre-decisions (maintainer-recorded; implement as written)

1. **Topology: systemd services plus socket activation (recommended).** Units, all
   `User=rrn-radio`:
   - `rrn-radio-rnsd.service` runs `rnsd --config /var/lib/rrn-radio/reticulum`.
   - `rrn-radio-adapter.socket` has `ListenStream=/run/rrn-radio/adapter.sock`,
     `SocketUser=rrn-radio`, `SocketGroup=<station group>`, `SocketMode=0660` and
     `Accept=yes`.
   - `rrn-radio-adapter@.service` gets one instance per connection, with
     `StandardInput=socket`, `StandardOutput=socket` and `StandardError=journal`, and
     runs `python lxmf_adapter.py --config … --identity … --max-frame …`.
   The adapter already reads stdin and writes stdout (`lxmf_adapter.py:127`, `:175`), so
   the inetd-style socket is its pipe and it needs no code change. A station disconnect
   EOFs it, and it exits. Verify that during the session. Rejected alternatives: a
   `sudo -u rrn-radio` launcher prefix (the station could no longer signal children across
   the user boundary, so `stop_child`'s `killpg` gets `EPERM` and `rnsd` supervision
   breaks); `CAP_SETUID` on the station (equivalent to root).
2. **Config.** New `[lora] adapter_socket: Option<String>`, an absolute path. Config errors:
   `adapter_socket` together with `adapter_script` → `config: set one of [lora]
   adapter_script (the station runs the adapter as itself) or adapter_socket (the adapter
   runs as its own user), not both`. `adapter_socket` with `[sidecar] enabled = true` →
   `config: [lora] adapter_socket means rnsd runs as the rrn-radio-rnsd service; set
   [sidecar] enabled = false`. `dtn_enabled` (`station.rs:367`) becomes
   `(sidecar.enabled && adapter_script.is_some()) || adapter_socket.is_some()`.
3. **Transport.** `ReticulumTransport::connect(path, max_frame_bytes,
   sustained_bytes_per_sec) -> io::Result<Self>` over `std::os::unix::net::UnixStream`.
   The reader thread gets a `try_clone()`. `send` writes the same `codec::encode` bytes.
   `is_alive` means the reader thread has not ended. `shutdown` calls
   `UnixStream::shutdown(Both)`. Inbox, `dropped`, `route_inbound` and `poll_dropped` are
   shared with the spawn path. Factor the child-vs-socket difference into one private enum
   (`Link::{Child{..}, Socket(UnixStream)}`), not two transport types. `reticulum_dtn_loop`
   (`station.rs:919`) takes `enum AdapterLink { Spawn(AdapterConfig), Socket { path,
   max_frame_bytes, sustained_bytes_per_sec } }`. In `Socket` mode it skips the
   sidecar-`Running` wait, and a connect failure takes the existing backoff (2 s doubling,
   300 s cap).
4. **Status.** New `SidecarState::External`, described as `("external", None, None)`. It is
   set at open when `adapter_socket` is configured. `rrn status` shows `external`. Adapter
   connect failures are `tracing::warn!` lines, as spawn failures are today. The phone does
   not read `connectivity.sidecar`.
5. **The station runs no Reticulum code in socket mode.** No version probe, no `rnsd`, no
   adapter. The version pin moves into the rnsd unit:
   `ExecStartPre=/opt/railroad/reticulum/bin/python -c 'import RNS,sys;
   sys.exit(0 if RNS.__version__.startswith("1.5.") else 1)'`. Reticulum is installed once
   in a root-owned venv, `/opt/railroad/reticulum` (`python3 -m venv` + `pip install
   "rns==1.5.2" "lxmf==1.1.1"`), not with per-user `pipx`. New `station sidecar config`
   prints `render_reticulum_config` (`sidecar.rs:541`) for this station's `[sidecar]` and
   `[lora.rnode]` settings to stdout, for the operator to install as rrn-radio's config.
6. **Unit hardening and identity.** Both services: `NoNewPrivileges=yes`,
   `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `StateDirectory=rrn-radio`,
   `ReadWritePaths=/var/lib/rrn-radio`, `InaccessiblePaths=<station data dir>`. rnsd adds
   `SupplementaryGroups=dialout` (the RNode serial port) and `Restart=on-failure`. The
   adapter's `--max-frame` must equal `[lora] frame_bytes`. The station cannot check this,
   so the runbook says it in bold. Migration keeps the station's LXMF address, which
   members' `rrn.net.binding` records point at. Move `<data_dir>/reticulum/adapter.identity`
   to `/var/lib/rrn-radio/adapter.identity` (owner `rrn-radio`, `0600`) and `shred` the old
   copy.
7. **Same-user mode stays.** macOS, development and a single-user Pi keep
   `[sidecar] enabled = true` + `adapter_script`. Part B applies to that mode only.
8. **Part B: same-user mode warns at every start; never refuse.** Decided 2026-12-08
   (operator delegated). Trigger: `[sidecar] enabled = true`, meaning the station spawns
   `rnsd` and the adapter as its own user, whatever the passphrase source. The exposure
   comes from the missing user boundary, not from where the passphrase came from. Socket
   mode never fires it, because `[sidecar]` is off there. Refusing would stop every
   station on today's runbook unit (`community-setup.md:241-256`) and break macOS and dev,
   where same-user is the only mode. **No config knob silences it.** The cost the operator
   accepts is that it prints on every same-user start, including on macOS, where there is
   no fix. `read_run_passphrase` (`main.rs:941`) keeps its signature. After
   `Station::open` succeeds (config is mounted and valid), `cmd_run` (`:525`) checks only
   `station.config().sidecar.enabled` through a pure `fn
   same_user_sidecar_warning(sidecar_enabled: bool) -> Option<&'static str>`, prints it to
   stderr and logs it once at `warn`. The existing encrypted-profile environment warning
   (`main.rs:948-957`) stays. The text, exactly:
   `warning: the Reticulum sidecar runs as the station's own user. rnsd and the LXMF
   adapter are third-party programs that parse radio input, and as this user they can
   read this process's environment, the wallet file, the data directory, and any
   passphrase file this user can read. Changing how the passphrase is supplied does not
   contain them. On Linux, run the radio as its own user (docs/lora-radio-bringup.md, "Run
   the radio as its own user"). On other systems this mode has no such separation.`
9. **Scrub-after-use is not the fix** (SEC.22 Pre-decision 7 rejected it). Besides the
   race (`std::env::remove_var` is unsound once threads run), it would not remove the
   value from what a same-user process reads. proc(5) says `/proc/<pid>/environ` does not
   reflect changes made after `execve`, and macOS `ps -E` reads the exec-time argument
   block (`KERN_PROCARGS2`). Confirm the macOS half on a Mac during the session. The
   wallet file and any passphrase file stay readable regardless. The user boundary is the
   fix.

## Read first

- ADR-0026 §3 and Alternatives (the "cannot compromise the station's integrity" sentence,
  `:224-226`); ADR-0013 (dumb carrier); ADR-0024 (passphrase file inside the volume).
- PR #105 body (`gh pr view 105 -R railroad-network/station`) and SEC.22 Pre-decision 7.
- At #105 head (re-grep after merge): `sidecar.rs` `SidecarState` 80-125, `SidecarConfig`
  134-159, `ChildEnv`/`child_command` 333-368, `spawn_rnsd` 370, `stop_child`,
  `check_version` 442, `write_config_if_absent`/`render_reticulum_config` 517-560;
  `reticulum.rs` `codec` 36-90, `AdapterConfig` 124-140, `ReticulumTransport` 150-300;
  `station.rs` 360-370, 552-630, `reticulum_dtn_loop` 919-990; `config.rs` `LoraSection`
  267-300, `SidecarSection` 660-700; `main.rs` 1-13, `cmd_run` 525-541,
  `read_run_passphrase` 941-961.
- `scripts/reticulum/lxmf_adapter.py:112-180`; `docs/lora-radio-bringup.md` §Prerequisites
  and §3; `docs/community-setup.md:220-262` and the Reticulum section (≈1010-1045).

## Design (implement exactly)

### Step 1 — config fields and validation (Pre-decision 2). Check: `cargo test -p rrn-station --lib config`.
### Step 2 — socket transport and `AdapterLink` (3). Check: `cargo test -p rrn-station --lib reticulum`.
### Step 3 — `SidecarState::External`, the DTN loop's socket arm, `station sidecar config` (4, 5).
### Step 4 — Part B: the same-user warning (8). Check: `cargo test -p rrn-station --bin station`.
### Step 5 — runbooks, ADR Clarification, threat model, audit Update (below)
Extract each unit from the doc into a temp dir and run `systemd-analyze verify` on it (any
Linux host or the ubuntu runner).

## Tests (must exist and pass)

- `reticulum::socket_transport_round_trips_frames_and_drop_notices`: a test `UnixListener`
  plays the adapter. A frame sent arrives `codec`-encoded. A frame written back arrives in
  `poll_recv`. A `!dropped:` message arrives in `poll_dropped`.
- `reticulum::socket_transport_is_dead_after_the_peer_closes`.
- `station::the_dtn_loop_reconnects_to_the_adapter_socket`: the listener accepts, closes,
  then accepts again within the backoff. Two connections are seen. No process is spawned
  (the test's `PATH` has no `rnsd`/`python`).
- `config::adapter_socket_with_the_sidecar_enabled_is_refused`,
  `config::adapter_script_and_adapter_socket_together_are_refused`.
- `tests::same_user_sidecar_warns` and `tests::no_spawned_sidecar_is_silent` in
  `main.rs`: enabled → `Some` with the exact text; disabled (which covers socket mode) →
  `None`.
- `sidecar::status_reports_external`. Every existing `sidecar`, `reticulum`, `dtn_sync`,
  `dtn_loop` and `outage_72h` test stays green.

## Docs

- `docs/lora-radio-bringup.md`: new section **"Run the radio as its own user (recommended
  on Linux)"**. It covers `useradd --system rrn-radio`, the venv, the three units in full,
  `station sidecar config | install -D -o rrn-radio -m 0640 /dev/stdin
  /var/lib/rrn-radio/reticulum/config`, the identity move, the `config.toml` change
  (`[sidecar] enabled = false`, `[lora] adapter_socket`), and the station unit's ordering
  (`After=rrn-radio-adapter.socket`). It ends with a check that `sudo -u rrn-radio cat
  /proc/$(pidof station)/environ` and reading the station wallet file both fail with
  permission denied. §Prerequisites points here. Same-user mode stays documented as the
  macOS/dev path.
- `docs/community-setup.md`: the Reticulum section points to the new section. The
  passphrase paragraph (≈224-262) adds that with the radio on, run it as its own user,
  because no passphrase source protects the passphrase from a same-user sidecar.
- **ADR-0026**, append `## Clarification (<date>) — the carrier's integrity claim needs a
  user boundary`. (a) "Cannot compromise the station's integrity" holds when `rnsd` and the
  adapter run as another OS user. A same-user child can read the station's environment,
  wallet file and passphrase file. (b) In separate-user mode, systemd supervises both
  processes and the station reaches the adapter over a unix socket with §3's line protocol
  unchanged. §3's "the station stays the master process that supervises it" describes
  same-user mode. (c) Same-user mode stays supported and warns at every start. Status
  stays Accepted.
- `docs/threat-model.md` sidecar spoofing/EoP paragraph (#105 ≈3550-3570): *Mitigation:*
  the separate-user deployment. *Residual:* same-user mode exposes the passphrase and the
  wallet file to the sidecar whatever the passphrase source.
- `docs/security/audit-2026-10.md` under RRN-A-048: **Update (<date>, PR #N)**. The
  separate-user deployment closes the same-user residual where it is used. Same-user mode
  remains and warns.

## Acceptance

- Gate green. `git grep -n "adapter_socket" crates/rrn-station/src` shows config,
  validation, `station.rs` and the loop.
- `systemd-analyze verify` passes on the three extracted units.
- On a Linux host (a Pi, or an ubuntu VM with sudo), follow the new runbook section. Show
  both services active, one frame carried over the loopback TCP pair or the radio, and the
  two permission-denied checks. Record the output in the PR body, or state it was not run.
- `python3 -m py_compile scripts/reticulum/lxmf_adapter.py` passes, and `git diff --stat`
  shows the adapter unchanged (or the PR body says why it changed).
- No change under any `tests/fixtures/`. `RRNF`/`RRNC` bytes are unchanged.

## Out of scope

- launchd units for macOS (same-user mode stays the macOS path).
- LXMF stamps, `PROPAGATED` delivery, `request_path` budgeting (SEC.22 residuals).
- Other subprocess hygiene (`cryptsetup`, `losetup`, `shred`): SEC.16.
- Moving the station's own passphrase into a credential store.

## Reviewer prompt must include

1. In socket mode the station spawns no process (no `rnsd`, no version probe, no adapter),
   and the config refuses socket mode with `[sidecar] enabled`.
2. The socket transport reuses `codec`, `route_inbound` and the drop-notice refund path
   unchanged. One transport type, and the line-protocol bytes are identical.
3. A dropped socket is a connectivity event with the existing backoff, never a panic or a
   daemon exit.
4. Same-user mode warns at every start: the warning fires exactly when `[sidecar] enabled`
   is true, whatever the passphrase source, with the exact text, no silencing knob, and
   never a refusal. `read_run_passphrase` is unchanged.
5. The runbook units run both processes as `rrn-radio` with the listed hardening, keep the
   socket `0660` to the station's group only, and move (not copy) the adapter identity.
