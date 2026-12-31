# Phase 3 ticket process — read this before every ticket, every session

You are Opus 4.8, executing one ticket per session in the `station` repo
— or, for the three tickets marked **(mobile repo)**, in `../mobile`. These rules apply to EVERY
ticket in this folder. Each ticket assumes you have read this file, the repo's
`CLAUDE.md`, and the ADRs the ticket names, in that order.

Phase 3 is multi-community federation (ADR-0017 numbering: Phase 2 =
single-community resilience, done; Phase 3 = federation). The governing ADRs
are **0029–0036**, all `Accepted — ratified 2026-09-23`, merged to `main` in
PR #70 (`5f15007`). Tickets were written 2026-09-23 against that commit, with
every API sketch verified in the tree on that commit.

## Ground rules

1. **One ticket per session.** Finish, verify, review, open the PR, stop. Do
   not start the next ticket even if it seems small.
2. **Dependency order is mandatory.** The ticket's `Depends on:` line lists
   tickets whose PRs must be MERGED to `main` before you start (check with
   `gh pr view <n>` and `git log main`). If a dependency is unmerged, stop
   and say so instead of working around it.
3. **ADR wins over ticket.** If the code has moved and a ticket's API sketch
   no longer matches reality, the ADRs and the current code win; adapt the
   sketch, preserve the ticket's *behavioral* requirements exactly, and note
   the divergence in the PR description. If a behavioral requirement itself
   seems wrong or contradicts an ADR, STOP and surface the question — do not
   guess. Every ticket's **§2 Pre-decisions** are maintainer-recorded
   resolutions of things the ADRs left open; implement them as written and
   cite them in the PR body. Anything *else* that contradicts an ADR → stop.
4. **Out of scope means out of scope.** Every ticket lists exclusions;
   another ticket covers them. Do not "improve" adjacent code.
5. **Verify before coding.** Check existing in-repo APIs and crate versions
   before writing code from a sketch — specs in this project have repeatedly
   proven stale on exact signatures. The tickets cite `file:line` as of
   `5f15007`; treat line numbers as hints and re-grep.
6. **The federation spine is a name registry, not a spec.**
   `.tickets/phase_3/federation-spine.md` predates the ratification review;
   where it and an ADR disagree, the ADR wins (its §5/§6 list the deltas).
   Use it only to find a name; read the ADR for the rule.

## Rules that a reviewer will grep for (enforced on every PR)

- **No ticket identifiers** (`T3.x.y`, `M3.x`, `TP.n`, `T2.x.y`) in source,
  comments, doc-comments, migrations, commit messages, or the PR body. Cite
  the ADR (`ADR-00NN §n`) or describe the behavior. Gate before `git add`:
  `! git grep -nE "\bT[0-9]+\.[0-9]+(\.[0-9]+)?\b|\bM3\.[0-9]+\b" -- ':!.tickets' ':!*.lock'`
  (the pre-`T2.1.4` legacy hits in the tree are grandfathered; the gate is
  "no *new* hits" — compare against `main`).
- **No AI model or tool names** (Claude, Fable, Opus, Sonnet, `CLAUDE.md`,
  "the model", "the agent") in source, ADRs, docs, commit messages, or PR
  bodies, except the single attribution line below. Describe process
  neutrally ("the maintainer delegated the review", "the implementing
  ticket"). Gate: `! git diff main --name-only | xargs grep -nE "Claude|Fable|Opus|Sonnet|CLAUDE\.md"`
  (the attribution line in the PR body is the one exception and is not in
  the diff).
- **No session link** in the PR body — only
  `🤖 Generated with [Claude Code](https://claude.com/claude-code)`.
- **Commit trailer:** exactly the `Co-Authored-By:` attribution line the
  session's system reminder specifies, and nothing else — never a
  `Claude-Session:` trailer, never a session URL.

## Repo conventions that tickets rely on (enforced, not optional)

- Amounts: integer **centicommons** everywhere in signed payloads. Never
  floats (ADR-0036 scores are never signed).
- Time: Unix seconds as `i64`; **injected clocks** — library code takes
  `now: i64`, never reads the system clock. Only the daemon edge
  (`rrn-station/src/clock.rs`) and CLI edges read real time. Anything
  window-bearing reads the **admission clock** (ADR-0022) and, across
  communities, **each station's own** admission clock (ADR-0029 §8): a
  partner-signed instant is testimony and never enters our arithmetic.
- Anything signed goes through `rrn_crypto::signed::SignedPayload<T>`;
  signatures cover canonical dCBOR bytes (ADR-0002). **New signed record
  kinds need:** a distinct `kind` string (`"rrn.<area>.<name>"`), `From<T>
  for CBOR` + `TryFrom<CBOR>` following `crates/rrn-ledger/src/transaction.rs`,
  roundtrip tests, and a **CBOR fixture** (hex of canonical bytes + signer
  seed + signature) under the owning crate's `tests/fixtures/` (see each
  crate's `tests/fixtures/README.md`), plus a copy handed to `../mobile/__tests__/fixtures/`
  when a device signs or verifies the kind.
- **Additive fields** on existing content-addressed records are omitted
  from the CBOR map when `None` — never null (ADR-0010; see `listing_id` in
  `transaction.rs` and its guard test). Every such field gets a guard test
  proving the absent form is byte-identical to before.
- **Every writer-signed `rrn.fed.*` record carries `home_seq`** (ADR-0029 §3):
  the issuer's own log seq at which it is appended, appended in the same
  `LogBatch` as the admission that triggers it. Exceptions: `rrn.fed.checkpoint`
  (carries `seq`) and `rrn.fed.hello` (never appended).
- **`LogBatch` for every "atomically with"** in an ADR (`AppendLog::begin_batch`,
  `crates/rrn-storage/src/log.rs:199`). A crash between two records that an
  ADR says land together must never be observable.
- **Skip, never halt** at every station-signed pinning boundary, and every
  pin is **lineage-aware** (`WriterLineage::writer_at(seq)`, ADR-0035 §5)
  from the first federation ticket on — never a single frozen key.
- **The log is the source of truth.** Every new table is either a log
  (never) or a **cache / evidence store** documented as such in its
  migration header and rebuildable by replay or re-carriage. ADR-0029 §4
  lists what is and is not on the log; tickets restate it.
- **Foreign records** on our log are admitted by *our* writer, in arrival
  order, after verification, through federation ingest (ADR-0029 §4). No
  ticket introduces a second writer or merges logs.
- **Refusal slugs** are a closed set: `rrn_protocol::receipt::RefusalReason`
  (`crates/rrn-protocol/src/receipt.rs`) + the registry in
  `docs/spec/dtn-bundles.md` §3. The federation slugs are registered in
  ADR-0029 §4; a ticket that issues one adds the variant, the encode/decode
  arm, and the spec row in the same PR. Never free text.
- No `unsafe` outside `rrn-crypto` (workspace lint). `rrn-crypto` is never
  touched by a Phase 3 ticket (`CommunityId`/`TreatyId` live in `rrn-storage`).
- Errors: `thiserror` in library crates, `anyhow` in `rrn-station`/`rrn-cli`.
  Logging: `tracing` with structured fields.
- **Threat model:** any ticket that adds a crate module, record kind, cache
  table, or network surface must add/extend the corresponding STRIDE section
  in `docs/threat-model.md` (assets, threats, mitigations, *Residual:*
  lines, known limitations) in the same PR. The federation ADRs each end
  with a "Threat-model obligations" list; the ticket that implements a rule
  writes its obligation.
- Commits: lightweight conventional commits (`feat(federation): …`,
  `docs: …`, `test: …`).
- Crate layering after Phase 3 (ADR-0029 §9):
  `rrn-crypto → rrn-storage → rrn-identity → rrn-ledger → {rrn-reputation,
  rrn-governance, rrn-marketplace} → rrn-dispute → rrn-federation →
  rrn-station / rrn-cli`. `rrn-marketplace` never depends on
  `rrn-federation` (ADR-0036 reads through a trait). `cargo deny check`
  enforces nothing about layering — the reviewer greps `Cargo.toml`s.

## Per-ticket workflow

1. `git checkout main && git pull`, confirm dependencies merged, then
   `git checkout -b <branch>` using the ticket's `Branch:` name.
2. Read the ticket fully. Read every file under "Read first". Read the named
   ADR sections (the ADRs are long; read the cited sections, not the
   summaries). Only then code.
3. Implement in the ticket's step order. Each step lists checks — run them
   as you go.
4. **Verification gate** (all must pass locally before review):

   ```sh
   cargo build --workspace
   cargo nextest run --workspace        # or cargo test --workspace
   cargo test --workspace --doc         # nextest does not run doc-tests
   cargo clippy --workspace --all-targets -- -D warnings
   cargo fmt --check
   cargo deny check
   cargo audit
   ```

   plus every command in the ticket's **Acceptance** section, plus the two
   grep gates above. If `cargo audit`/`deny` fail on a pre-existing advisory
   unrelated to your change, note it in the PR body rather than fixing it
   in-branch. `nextest` may stall in a sandbox with a huge `target/`
   (`scripts/target-hygiene.sh --sweep`); libtest mode is the fallback.
5. **Code review by subagent.** After the gate passes, run the
   `code-reviewer` agent (read-only, high effort) on the branch diff. The
   prompt must include: the ticket file, the ADR sections it implements,
   the §2 pre-decisions, and the explicit checks each ticket lists under
   "Reviewer prompt must include". The reviewer checks: ADR conformance,
   acceptance criteria, fixture/discriminator discipline, `home_seq` and
   `LogBatch` discipline, lineage-aware pinning, skip-not-halt, test
   coverage of the listed edge cases, and the two grep gates. Fix every
   finding you agree with; re-run the gate; document any finding you reject
   (with reasoning) in the PR body. Iterate until clean.
6. **PR.** Push and open a PR to `main` with `gh pr create` (CI runs on the
   PR, not the branch push; open a draft PR if you want CI early). Title =
   the ticket's `PR title`. Body must contain: a one-paragraph summary; the
   ADR(s) implemented (by number and section — never the ticket id); the
   ADR conformance checklist the ticket asks for; the §2 pre-decisions as
   "resolutions" with the ADR point each touches; gate output summary;
   review findings and resolutions; divergences from the ticket sketch;
   the mobile handoff section when the ticket has one; the attribution
   line. Do not merge; the human merges.
7. Update `.tickets/phase_3/README.md`: mark the ticket's row `PR open (#N)`.
   The human flips it to `merged`. (Tracked — commit it in the ticket's PR.)

## Mobile-repo tickets (`../mobile`)

Three tickets run in the mobile repo (T3.10.1's *handoff* is produced here;
T3.10.2 and T3.10.3 execute there). Rules for a mobile session:

- Read `../mobile/README.md`, `../mobile/CONTRIBUTING.md`, `../mobile/SECURITY.md`,
  `../mobile/docs/security/audit-2026-08.md`, and — if present —
  `../mobile/CLAUDE.md` first. The app is React Native + TypeScript over the
  `rrn-mobile-ffi` uniffi bindings (ADR-0006/0007); record CBOR is built in
  TypeScript (`src/wallet/*.ts`, `src/crypto/cbor.ts`) and signed through the
  FFI, so a new record kind on the phone is a TypeScript builder + a
  cross-platform jest test against the station's fixture.
- **FFI lands in `station` first.** A mobile ticket never edits Rust; if the
  bindings lack something, stop and say which station ticket must grow it.
  Regenerate bindings with `yarn ubrn:android` / `yarn ubrn:ios` after the
  station PR merges.
- **Fixtures are copied, never regenerated, on the mobile side:**
  `../mobile/__tests__/fixtures/<name>.json` is a byte-for-byte copy of
  `crates/<crate>/tests/fixtures/<name>.json`. A cross-platform jest test
  (`__tests__/*CrossPlatform.test.ts`, pattern: `listingCrossPlatform.test.ts`)
  asserts the TypeScript builder emits the exact canonical bytes, signature,
  and content id the station recorded.
- **Gate:** `yarn lint && yarn test` green; every new screen has a jest
  render test; every new record builder has a cross-platform test.
- **Separate PR per repo.** Never one PR spanning both. The mobile PR body
  names the station PR whose fixtures it consumes.
- **Docs honesty:** the app is **online-only for signing** (no outbox,
  certificate, or paper screens). Phase 3 mobile tickets do not change that
  and must not describe it otherwise. Every screen that shows a
  cross-community state renders the ADR-0031 "awaiting the other
  community" wording.
- Threat-model obligations for mobile changes go in `../mobile/SECURITY.md`
  and, where the station's `docs/threat-model.md` has a mobile section, a
  cross-reference there (done in the station docs pass, T3.11.2).

## The three-repo status rule

`station/README.md` + `CLAUDE.md`, `../mobile/README.md`, and the docs site
(`../railroad-network.github.io`) must agree on what ships. During Phase 3
every one of them says "Phase 3 (federation) in progress; nothing here is
usable across communities yet" until T3.11.2 flips them together. A ticket
that lands a user-visible federation feature updates the station docs it
names; it does **not** touch the other two repos (T3.11.2 does, once).

## When to stop and ask

- A dependency ticket is unmerged, or its landed API differs so much the
  ticket plan does not survive contact.
- A behavioral requirement conflicts with an ADR or with observed behavior.
- A step requires a secret, hardware, an external account, or a human
  action (T3.2.2 marks its radio half; treaty forum choice and pilot
  partners are human).
- Anything would require touching `rrn-crypto`, adding `unsafe`, adding a
  second log writer, reading a partner-signed timestamp into a window, or
  putting a cache on the log.
