# SEC.25 — Supply chain and CI hardening

**Repo:** station
**Fixes:** RRN-A-052 (Low), which carries August RRN-A-008 (`lru`).
**Crates / paths:** `.github/workflows/{ci,audit-prep}.yml`, new
`.github/dependabot.yml`, `deny.toml`, `fuzz/` (`Cargo.toml`, `fuzz_targets/`,
`corpus/`, `README.md`), new `scripts/reticulum/requirements.{in,txt}`, install
docs (`docs/lora-radio-bringup.md`, `docs/community-setup.md`,
`docs/lora-field-acceptance-runbook.md`), `crates/rrn-station/tests/it/reticulum_spike.rs`
(doc comment only), `docs/threat-model.md`.
**Depends on:** none. No ADR, wire, or fixture change; no Rust source change outside
`fuzz/`. **Human-gated part:** branch protection, the repository's default token
setting, Dependabot alerts/security updates and secret scanning need repository
admin — the session documents them and STOPS short of them (Pre-decision 8).
**Branch:** `fix/ci-supply-chain-hardening`
**PR title:** `ci: read-only workflow token, SHA-pinned actions, hash-pinned Reticulum, protocol and FFI fuzz targets`

> **Provenance.** Traced at `791db58` by reading the workflows and repository
> settings. Neither workflow declares top-level `permissions`, so every job but
> `changes` gets the repository default token (write-scoped, may approve PRs);
> all third-party actions are pinned by mutable tag (`@v4`, `@v2`, `@stable`,
> `@nextest`), so a moved tag runs with that token on `main`. `main` has no
> protection. `lru 0.16.4` (RUSTSEC-2026-0253, unsound) is still in the tree via
> `tantivy`. The Reticulum install (`ci.yml:226-234` and three runbooks) pins
> `rns`/`lxmf` by version, not hash. `fuzz/` covers crypto/storage/identity/ledger
> but nothing in `rrn-protocol` or `rrn-mobile-ffi`, both of which decode bytes
> from couriers, radios and QR codes, and the existing address/round-trip targets
> assert only "no panic".

## Goal

Every workflow job runs with a read-only token unless it declares more; every
action is pinned to a commit SHA and kept fresh by Dependabot; cargo-installed CI
tools are version-pinned; the Reticulum Python install is hash-locked everywhere
it is documented; the `lru` advisory is either gone or documented as unreachable
with a revisit date; `rrn-protocol` and `rrn-mobile-ffi` decoders have fuzz
targets with real properties; and the maintainer has an exact checklist for the
admin-only settings.

## Pre-decisions (maintainer-recorded; implement as written)

1. **Token scope.** Add at the top of `ci.yml` and `audit-prep.yml`:
   `permissions:\n  contents: read`. Keep the `changes` job's own block
   (`contents: read`, `pull-requests: read`, `ci.yml:36-38`). No job needs more:
   `upload-artifact` and `rust-cache` use the runtime token, not
   `GITHUB_TOKEN` scopes.
2. **Actions pinned by full 40-hex SHA** with a trailing `# vX.Y.Z` comment, for
   every `uses:` in both workflows: `actions/checkout@v4`,
   `dorny/paths-filter@v3`, `Swatinem/rust-cache@v2`,
   `actions/upload-artifact@v4`, `actions/setup-python@v5`,
   `dtolnay/rust-toolchain@stable|@nightly`, `taiki-e/install-action@nextest|@cargo-llvm-cov`.
   Resolve each with `git ls-remote https://github.com/<owner>/<repo> refs/tags/<tag> 'refs/tags/<tag>^{}'`
   (take the peeled `^{}` SHA when present) at implementation time — the latest
   release of the current major. Branch-ref actions change shape:
   `dtolnay/rust-toolchain@<sha>` + `with: toolchain: stable` (or `nightly`; the
   repo's `rust-toolchain.toml` still pins 1.96.0 for cargo), and
   `taiki-e/install-action@<sha>` + `with: tool: nextest` (resp. `cargo-llvm-cov`).
   Behavior must be identical; the PR lists tag → SHA.
3. **Cargo-installed tools pinned:** `cargo install cargo-deny --locked --version <v>`,
   same for `cargo-audit` and `cargo-fuzz` (both workflows), `<v>` = latest on
   crates.io at implementation time, stated in a one-line comment. (Local
   reference: cargo-deny 0.19.8.)
4. **Dependabot for actions only.** New `.github/dependabot.yml`, `version: 2`,
   one entry: `package-ecosystem: github-actions`, `directory: /`, weekly, one
   grouped PR (`groups: actions: patterns: ["*"]`). No cargo *version* updates
   (pre-audit change freeze, CONTRIBUTING.md); cargo *security* updates are the
   repository setting in Pre-decision 8.
5. **`lru` (RUSTSEC-2026-0253).** Fixed in `lru >= 0.18.2`, but every `tantivy`
   release through 0.26.2 requires `lru ^0.16.3` (checked 2026-10-03 against the
   crates.io index). At implementation: `cargo update -p tantivy --dry-run` and
   the index; **if** a tantivy release accepts `lru >= 0.18.2`, bump to it (a
   `Cargo.lock`/`rrn-marketplace` change; run the marketplace and index tests)
   and the finding closes. **Otherwise** no fork, no `[patch]`: add a commented
   entry to `deny.toml` `[advisories]` stating the advisory, that the only use is
   `LruCache<usize, Block>` in `tantivy::store::reader` (a `usize` key's `Drop`
   cannot panic, the advisory's precondition — so unreachable even with the core's
   `catch_unwind`), and `revisit: 2027-01-01 or the next tantivy release`. Do
   **not** add it to `ignore` unless `cargo deny check advisories` starts failing
   on it (0.19 reports `unsound` only for direct deps; it passes today); do not
   silence it in `cargo audit` — the warning stays visible.
6. **Hash-locked Reticulum.** New `scripts/reticulum/requirements.in`
   (`rns==1.5.2`, `lxmf==1.1.1`) and `scripts/reticulum/requirements.txt`
   generated by `pip-compile --generate-hashes --allow-unsafe` (pip-tools
   version and Python 3.11 recorded in its header) — every transitive dep
   (`cryptography`, `pyserial`, …) pinned with `--hash=sha256:` for all wheels
   and the sdist. CI: `pip install --require-hashes --no-deps -r scripts/reticulum/requirements.txt`
   replaces both `ci.yml:232-233` lines (drop the unpinned `pip install --upgrade pip`).
   Docs replace `pipx install "rns==1.5.2" "lxmf==1.1.1"` (`lora-radio-bringup.md:24`,
   `:252`; `community-setup.md:835`; `lora-field-acceptance-runbook.md:58`) with:
   ```sh
   python3 -m venv ~/.local/share/rrn-reticulum
   ~/.local/share/rrn-reticulum/bin/pip install --require-hashes --no-deps \
       -r scripts/reticulum/requirements.txt
   ```
   plus one sentence: set `[sidecar] rnsd_path` and `[lora] adapter_python` to
   that venv's `bin/rnsd` and `bin/python`. Update the `reticulum_spike.rs:22`
   doc comment the same way. ADR-0026 is not edited (its version pins are unchanged).
7. **Fuzz targets.** `fuzz/Cargo.toml` adds `rrn-protocol` and `rrn-mobile-ffi`
   path deps and seven `[[bin]]`s; each new target gets a seed corpus under
   `fuzz/corpus/<target>/` built from that crate's committed fixtures (state the
   source of each seed in `fuzz/README.md`). Targets and their properties:
   - `bundle_decode` — `Bundle::decode(data)`; on `Ok(b)`, `Bundle::decode(&b.encode())`
     is `Ok` and re-encodes byte-identically (idempotence).
   - `receipt_decode` / `binding_decode` — `receipt::decode_signed` /
     `binding::decode_signed`; on `Ok`, `e1 = encode_signed(..)` and
     `encode_signed(&decode_signed(&e1)?) == e1`.
   - `framing_reassemble` — a `Reassembler` with `ReassemblerConfig {
     max_payload_bytes: 64 * 1024, ..Default::default() }` fed length-prefixed
     slices of `data` at increasing `now`; every completed payload `p` satisfies
     `payload_id(&p) == frame_payload_id(completing_frame)`.
   - `paper_decode` — `data` as UTF-8 lines into `PaperReassembler::accept`, and
     each line through `paper::classify`, `decode_certificate`,
     `decode_spend_voucher`; on a completed `(kind, payload)`,
     `payload_id8(&payload)` equals the sheets' id8 (re-derived by
     `encode_chunks(kind, &payload)`).
   - `ffi_canonical_bytes` — `data` as UTF-8 into `rrn_mobile_ffi::canonical_bytes`;
     on `Ok(b)`, `rrn_crypto::serialize::from_canonical_bytes::<dcbor::CBOR>(&b)`
     is `Ok` and `to_cbor_data()` equals `b` (the JSON bridge only ever emits
     canonical dCBOR).
   - `ffi_parsers` — first byte selects `bundle_parse`, `receipt_parse`,
     `certificate_parse` (with a fixed 32-byte station key), `parse_shard_payload`,
     or `parse_recovery_request` over the rest; no panic.
   Strengthen two existing targets: `address_parse` — on `Ok(a)`,
   `Address::from_str(&a.to_string()) == Ok(a)`; `canonical_roundtrip` — on
   `Ok(c)`, `c.to_cbor_data() == data`. (SEC.24 adds the stronger
   one-spelling address property as a proptest; do not depend on it here.)
   If `rrn-mobile-ffi` (crate-type `cdylib`/`staticlib`) fails to link under the
   default AddressSanitizer build, build and run the two `ffi_*` targets with
   `--sanitizer none` only, and say so in the README and PR.
8. **CI wiring.** `fuzz-smoke` and the `audit-prep` matrix gain the seven targets
   (60 s each in smoke). The `changes` filter adds `crates/rrn-mobile-ffi/**`
   (now compiled into the fuzz build); fix the filter comment (`ci.yml:50-54`,
   "rrn-mobile-ffi is only a dev-dep … so it is not"). `rrn-protocol` is already
   listed.
9. **Human-gated (do not run; list in the PR body under "Maintainer actions",
   and mark each "pending" in the audit Update):** for `station`, `mobile` and
   `railroad-network.github.io`:
   - (H1) default token read-only, cannot approve PRs:
     `gh api -X PUT repos/railroad-network/<repo>/actions/permissions/workflow -f default_workflow_permissions=read -F can_approve_pull_request_reviews=false`
   - (H2) a ruleset on `main`: PR required (0 approvals — single maintainer),
     required checks `test`, `clippy`, `fmt`, `deny`, `audit`, `at-rest-dmcrypt`
     (station; path-gated `fuzz-smoke` reports *skipped* and is not required),
     block force-push and deletion.
   - (H3) Dependabot alerts + security updates, secret scanning + push protection
     (`gh api -X PUT repos/…/vulnerability-alerts`, `…/automated-security-fixes`,
     `gh api -X PATCH repos/… -f 'security_and_analysis[secret_scanning][status]=enabled'`
     and `…[secret_scanning_push_protection][status]=enabled`).
   Mobile CI workflow changes are SEC.M9's, not this ticket's.

## Read first

- `.github/workflows/ci.yml` (whole; `changes` 32-62, `fuzz-smoke` 184-211,
  `reticulum-spike` 213-239), `.github/workflows/audit-prep.yml`; `deny.toml`.
- `fuzz/Cargo.toml`, `fuzz/fuzz_targets/{address_parse,canonical_roundtrip}.rs`,
  `fuzz/README.md` (targets table, smoke list, the "Scope" section).
- `crates/rrn-protocol/src/{bundle.rs:150-260, receipt.rs:340-380, binding.rs:110-140,
  framing.rs:225-260, 305-400, paper.rs:300-420, 500-760}`;
  `crates/rrn-mobile-ffi/src/{payload.rs:60-80, dtn.rs:234-300, cert.rs:97-110,
  recovery.rs:181-240}` and `lib.rs:29-50` (re-exports).
- `~/.cargo/registry/src/*/tantivy-0.26.1/src/store/reader.rs:74` (the only `LruCache`).
- `docs/security/audit-2026-08.md` RRN-A-008; `docs/threat-model.md:109-121`
  (Trust Assumptions, "mitigated by `cargo audit` and `cargo deny`").

## Design (implement exactly)

### Step 1 — `permissions`, SHA pins, tool versions, `dependabot.yml`
Check: `python3 -c "import yaml,sys;[yaml.safe_load(open(f)) for f in sys.argv[1:]]" .github/workflows/*.yml .github/dependabot.yml`
(a trailing-`::` YAML slip has broken this file before — lint before push), and
`grep -nE 'uses: [^@]+@(v[0-9]|stable|nightly|nextest|cargo-llvm-cov)\b' .github/workflows/*.yml` is empty.
### Step 2 — `lru`: upgrade if possible, else the `deny.toml` note.
Check: `cargo deny check` and `cargo audit` (the warning may remain).
### Step 3 — Reticulum lock file, CI install, docs.
Check: in a scratch venv, `pip install --require-hashes --no-deps -r scripts/reticulum/requirements.txt && bin/rnsd --version` reports 1.5.2.
### Step 4 — fuzz targets, corpora, README, CI lists.
Check: `cd fuzz && cargo +nightly fuzz build` and each new target
`-- -max_total_time=60` locally (or in the draft PR's CI).
### Step 5 — docs and the PR's maintainer checklist.

## Tests (must exist and pass)

- The seven new targets and the two strengthened ones build and survive 60 s in
  `fuzz-smoke` on the PR (open it as draft to get CI; `Cargo.lock` / `fuzz/`
  changes trigger the lane).
- `reticulum-spike` run once via `workflow_dispatch` on the branch with the
  hash-locked install — green (link the run in the PR).
- Every standard job green with the SHA-pinned actions (identical behavior).
- No regression test "fails on `main`" applies (configuration finding); the
  greps in Step 1 are the regression guard.

## Docs

- `docs/threat-model.md` Trust Assumptions (`:113-115`): "Supply-chain risk on the
  dependency tree is mitigated by `cargo audit` and `cargo deny`; CI runs with a
  read-only token, actions are pinned by commit SHA and refreshed by Dependabot,
  and the Reticulum Python dependencies are hash-locked
  (`scripts/reticulum/requirements.txt`)." Add to Known limitations → "Cryptographic
  edges" or a new "Supply chain" bullet: the `lru` advisory status per
  Pre-decision 5, and "branch protection and repository security settings are
  maintainer-applied, not enforced by this repository's files".
- `fuzz/README.md`: targets table + smoke list + crate-coverage sentence
  ("…extend the same discipline across `rrn-storage`, `rrn-identity`,
  `rrn-ledger`, `rrn-protocol` and `rrn-mobile-ffi`"), and the property each new
  or strengthened target asserts.
- `docs/security/audit-2026-10.md`: **Update (<date>, PR #N)** under RRN-A-052
  (token, pins, Dependabot, pip hashes, fuzz targets shipped; `lru` outcome;
  H1–H3 "pending maintainer action" until applied) and one line in the
  August-status table row for RRN-A-008.

## Acceptance

- Verification gate green; Step 1 greps clean; YAML lint clean.
- `cargo +nightly fuzz build` (in `fuzz/`) builds 15 targets.
- `grep -n "require-hashes" .github/workflows/ci.yml docs/lora-radio-bringup.md docs/community-setup.md docs/lora-field-acceptance-runbook.md`
  hits each file; `grep -rn 'pipx install "rns' docs` is empty.
- PR body: tag → SHA table, tool versions, `lru` outcome with the tantivy
  evidence, the H1–H3 checklist marked human-gated.

## Out of scope

- Mobile CI, APK signing, R8 (SEC.M9). Any Rust change outside `fuzz/` (a fuzz
  crash found here is filed as a new finding, not fixed in this branch unless it
  is a one-line bound — then say so). The SMS codec (lives in `rrn-station`, not
  fuzzed by this ticket). Applying H1–H3 (human).

## Reviewer prompt must include

1. Every `uses:` in both workflows is a 40-hex SHA with a version comment;
   branch-ref actions got the equivalent `with:` input; top-level `permissions:
   contents: read` in both files and no job widened beyond `changes`.
2. The fuzz path filter matches the fuzz build's new compiled closure
   (`rrn-mobile-ffi` added) and every new target is in both the smoke list and
   the audit-prep matrix.
3. Each new or strengthened target asserts the stated property, not just
   "no panic", and its corpus seed decodes successfully.
4. `requirements.txt` pins every transitive dependency with hashes, CI uses
   `--require-hashes --no-deps`, and no doc still says `pipx install "rns…"`.
5. The `lru` outcome matches the evidence (upgrade, or a dated `deny.toml` note
   with the reachability argument — no silent `ignore`); no admin setting was
   changed by the session.
