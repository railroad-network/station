# SEC.26 — Documentation the code does not back

**Repo:** station (Parts A, B) and the docs site `../railroad-network.github.io` (Parts C, D). Four PRs, one repo each.
**Fixes:** no finding by itself. Closes the audit section "Documentation that the code does not back"
(`docs/security/audit-2026-10.md:1096-1134`) plus every doc mismatch named inside a finding that no other
ticket owns, and checks that the owned ones landed.
**Crates / paths:** `docs/threat-model.md`, `docs/security/phase-2-redteam.md`, `docs/community-setup.md`,
`docs/spec/dtn-bundles.md`, `docs/phase-2-exit-evidence.md`, `docs/design/Railroad-Network-Overview.md`,
`docs/adr/{0005,0010,0014,0016,0022,0024}-*.md` (appended Clarifications only), `docs/security/audit-2026-{08,10}.md`,
`CLAUDE.md`, `README.md`, `SECURITY.md`, comments in `crates/rrn-mobile-ffi/src/{recovery.rs,rrn_mobile_ffi.udl}`;
site `src/**/*.md` except the generated `src/reference/cli/*.md` and `src/reference/adrs.md`.
**Depends on:** Part A — none (lands once the audit report is on `main`). Part B — every station ticket
SEC.1–SEC.25 merged (SEC.27 not needed). Part C — none. Part D — Part B merged, plus SEC.M5, SEC.M6, SEC.M7,
SEC.M9 (and SEC.M10 if shipped). No code behaviour, wire, or fixture change. No maintainer stop (see below).
**Branches / PR titles:**
- A: `docs/stale-security-claims` — `docs: correct security claims that are stale or were never backed by the code`
- B: `docs/security-claims-after-remediation` — `docs: align the threat model, runbook, red-team checklist and ADRs with the remediated code`
- C (site): `docs/correct-shard-and-standing-claims` — `docs: correct recovery-shard, standing-speed and audit-status claims`
- D (site): `docs/align-with-security-remediation` — `docs: align member and operator guides with the October security fixes`

> **Provenance.** The October audit checked every security claim in the threat model, red-team checklist and
> runbook against the code at `791db58` and lists the ones that fail (`audit-2026-10.md:1096-1134`); more are
> named inside findings, and the mobile report points at station doc lines (`../mobile/docs/security/audit-2026-10.md:521-542`).
> Most are fixed by the ticket that fixes the code. This ticket owns the rest. Some are wrong today whatever
> gets fixed (the ledger signer pin is described as missing; three refusal slugs are unregistered; CLAUDE.md
> says overflow checks are on everywhere), so they go out early in Part A. The audit names the red-team
> checklist as the priority: it goes to outside reviewers and must not describe defenses that are not there.

## Goal
After Part B, no sentence in the station docs, ADRs (read with their Clarifications) or repo guidance claims a
defense the merged code lacks. After Part D the same holds for the site. The audit's doc section carries an
Update listing where each item was fixed.

## Pre-decisions (maintainer-recorded; implement as written)
1. **ADRs are append-only.** Every ADR change is a dated `## Clarification (<date>) — <topic>` placed after the
   ADR's last existing Clarification (if none, at the end of the file). Do not edit text above it. No status changes.
2. **Write for the merged tree.** Replacement sentences below are written to be true once every SEC ticket has merged.
   Where a sentence depends on a decision ticket (SEC.3, SEC.6B, SEC.8B, SEC.11, SEC.13, SEC.14, SEC.18, SEC.20, SEC.24E),
   it uses that ticket's recommended option. **Read the ratified ADR/Clarification first, then adapt the wording
   to what was ratified and shipped.** Re-check every constant against source (`git grep` the const) before writing it.
3. **Placeholders.** `PR #N` means the merged PR that made the change; look it up with `gh pr list --state merged --search`.
   Repo text never names a SEC id, ticket id, or AI model. Finding ids (`RRN-A-0xx`) are allowed in docs and ADRs,
   not in code comments.
4. **Owned items are not re-done.** If an owned row's check fails in the sweep (Step B9), fix the straggler here and
   list it in the PR body as "missed by #N".
5. **Generated site pages are never hand-edited.** Part D runs `scripts/gen-reference.sh` after a fresh
   `cargo build -p rrn-cli -p rrn-station` of station `main` (the script reuses stale binaries if they exist).
6. **The escalation tie rule is documented as shipped**, not changed (Step A7). The PR body asks the maintainer
   whether a tie should leave the status quo standing. Changing that is a code ticket, not this one.
7. **Status lines** (Step A8) may already have been updated by the audit-report PR. Skip any that were.

## Needs maintainer decision
None of its own. Every decision this ticket depends on is ratified by an earlier ticket before Part B starts.
One non-blocking question goes in the Part A PR body: the escalation tie (pre-decision 6).

## Ownership table (verified against every SEC ticket's Docs section)
Owned rows: Part B Step B9 runs the check. `TM` = `docs/threat-model.md`, `RT` = `docs/security/phase-2-redteam.md`,
`RB` = `docs/community-setup.md`. Line numbers are as of `791db58`.

| # | Item | Owner | Sweep check / SEC.26 step |
|---|---|---|---|
| D1 | TM ≈1780 "one bad line never takes down the daemon" | SEC.1 | TM names hex fields and restart-on-panic |
| D2 | TM ≈1783 "peer reads are bounded by line framing" | SEC.13 | `! grep -n "Peer reads are bounded by line" TM` |
| D3 | TM ≈4296 "bounded the *size* of every input" | SEC.20 A | `! grep -n "size\* of every" TM`; then B5 merges the bullet |
| D4 | TM 3194-3203 pairing code "catches" MITM | SEC.11 | `! grep -n "so the comparison catches it" TM` |
| D5 | TM 3306-3311 re-issue "harmless by design" | SEC.7 | `! grep -rn "harmless by design" docs` |
| D6 | TM 3329-3333 "pairing gate bounds *who*" | SEC.20 | bundle residual names enrollment (B5 does 4302) |
| D7 | TM 3782-3783 membership "at ingest and in the ledger" | SEC.4 | `! grep -n "at ingest and in the ledger" TM` |
| D8 | TM 3611-3613 "RF interception yields only ciphertext" | SEC.22 | `! grep -n "only ciphertext" TM` |
| D9 | TM 1832-1846 marketplace writes "operator's Unix socket only"; contracts/charges/stock coverage | SEC.2, SEC.10 | `! grep -n "socket only" TM`; inquiries = F20 |
| D10 | TM ≈2084, ≈2204 velocity "caps", "ten weeks" | SEC.5 | `! grep -n "ten weeks" TM` |
| D11 | TM ≈382 `balances` "overwritten by replay" | SEC.6 | `! grep -n "overwritten by replay" TM` |
| D12 | TM ≈379 tampering "detected by `verify_chain`" | SEC.15 | TM says when the chain is verified |
| D13 | TM ≈1302, ≈4259 operator is the juror who can act | SEC.23 | `! grep -n "juror that can act" TM` |
| D14 | TM 3101-3104 planted shard "harmless" | **SEC.26** | B3 |
| D15 | TM 166-169 "the one signer-pin gap that remains" | **SEC.26** | A1 |
| D16 | RT:45 "Forge" → "Refused `bad-signature`" | SEC.4 | row names `not-enrolled` |
| D17 | RT:125 "Impersonate the station" "pairing codes differ" | SEC.11 | `! grep -n "pairing codes differ" RT` |
| D18 | RT:42 "Duplicate" byte-identical cache | SEC.7 | row says "entry envelopes" |
| D19 | RT:103 "Phish the unlock ceremony" | SEC.14 | row names the unified fingerprint |
| D20 | RT:139 residual 6 (stale) | **SEC.26** | A1 |
| D21 | RB 937-940 `paper show` "verifies" a voucher | SEC.19 | `! grep -n "paper show\` verifies it" RB` |
| D22 | RB 349-351 restored wallet "must sync" | SEC.21 | RB says the wallet notices a copy |
| D23 | RB 327-329 `export RRN_WALLET_PASSPHRASE` | SEC.21 | `! grep -n "export RRN_WALLET_PASSPHRASE" RB` |
| D24 | RB 155-171 port 7400 vs. the replica | SEC.13 | `! grep -n "unreachable from other machines" RB` |
| D25 | RB passphrase file under the encrypted profile | SEC.16 | RB §4.4 "Where the passphrase lives" |
| D26 | ADR-0018 "contract terms are bounded" | SEC.6 (Clarif.), SEC.2 (code) | ADR-0018 Clarification; B1 ADR-0010 cross-ref |
| D27 | ADR-0018 −20 worst case per key | SEC.3 | ADR-0018 "Amended by ADR-0038" |
| D28 | ADR-0021 "admitted unconditionally", "provably dishonest" | SEC.8 | ADR-0021 Clarification |
| D29 | ADR-0022 party timestamps: jury, contract, governance | **SEC.26** | B1 |
| D30 | ADR-0024 "no station passphrase on the plaintext boot medium" | SEC.16 | ADR-0024 Clarification |
| D31 | ADR-0024 cipher rule vs `/proc/cpuinfo` | **SEC.26** | A6 |
| D32 | ADR-0028 phone-to-laptop migration | SEC.21 | ADR-0028 Clarification (c) |
| D33 | ADR-0028 wallet home path | SEC.21 | ADR-0028 Clarification (f) |
| D34 | ADR-0015 "adds no sybil surface" | SEC.3 | ADR-0015 amendment note |
| D35 | `dtn-bundles.md` §3 missing three slugs | **SEC.26** | A2 |
| D36 | CLAUDE.md "overflow checks remain on everywhere" | **SEC.26** | A3 |
| F1 | `core.rs:7365` "a handful of periods" comment | SEC.2 | `! grep -n "handful of periods" crates/rrn-station/src/core.rs` |
| F2 | `ledger_view.rs` "only ever charges in that direction" | SEC.2 | `! git grep -n "only ever charges in that direction"` |
| F3 | `outage_72h.rs` unknown key "harmless" | SEC.4 | leg renamed `outage_unknown_key_refused` |
| F4 | `sms-carrier.md` §5–§6 cached receipt "harmless" | SEC.7 | §5/§6 restated |
| F5 | CLAUDE.md glossary: courier "needs no trust" | **SEC.26** | B4 |
| F6 | ADR-0005 Consequences: balances "recoverable by replay" | **SEC.26** | B1 |
| F7 | CLAUDE.md glossary: balances "a PN-Counter derived from settlement records" (flagged by SEC.6) | **SEC.26** | B4 |
| F8 | TM ≈1003 "not a per-member timestamp attack" | SEC.9 | verdict-anchoring paragraph present |
| F9 | TM: the peer-port disclosure is missing | SEC.13 | TM "Information disclosure — the replica copy" |
| F10 | `qr-payloads.md` §7; TM 3457-3464 "stated in the command output" | SEC.19 | both name `verified: false` |
| F11 | ADR-0028 Consequences "honest paths … no equivocation record" | SEC.21 | ADR-0028 Clarification (e) |
| F12 | ADR-0016 fingerprint text | SEC.14 | ADR-0016 Clarification |
| F13 | `vmk-boot-ceremony.md` "must reproduce" | SEC.14 | `! grep -n "must reproduce" docs/spec/vmk-boot-ceremony.md` |
| F14 | RB §4.1 archives "safe to copy anywhere" | SEC.15 | RB says restore checks the signature |
| F15 | RB :219-223, :619, :714-719 (encrypted profile) | SEC.16 | `/media/<usb>` in §4.4 |
| F16 | ADR-0012/0015 founder set unchanged | SEC.17 | ADR-0012 Clarification |
| F17 | TM governance "no rate limit" / O(N) | SEC.18 | `! grep -n "no per-identity rate limit" TM` |
| F18 | No read-transparency policy in TM/RB | SEC.20 C | TM transport paragraph |
| F19 | ADR-0011 "≥ 50 blocked" vs contract charges; no ADR records the new contract bounds | SEC.2 (code), **SEC.26** | B1 (ADR-0010) |
| F20 | TM marketplace: requirements "arrive with the inquiry flow"; reputation-cache re-decision (A-041); plaintext threads (A-011) | **SEC.26** | A5 |
| F21 | Freeze claims in comments and TM (A-043) | SEC.18 | ADR-0023 Clarification; "inclusive" |
| F22 | ADR-0016 Clarification: phone-origin key "re-anchors" (A-044) | **SEC.26** (ADR-0028 half: SEC.21) | B1 |
| F23 | TM carrier compromise "wallet passphrase-encrypted" (A-048) | SEC.22 | env-allowlist sentence |
| F24 | CLAUDE.md "a workspace-wide lint" (A-050) | SEC.24 B | `grep -n unsafe_code Cargo.toml` |
| F25 | TM 4326-4327 KDF "accepted: you only decrypt your own wallet" | **SEC.26** | B5 |
| F26 | `cancel_proposal` has no caller vs the documented lifecycle (A-053) | **SEC.26** | A4, B1 |
| F27 | ADR-0014 states no escalation tie rule (A-053) | **SEC.26** | A7 |
| F28 | Outbox fork is avoidable (A-053) | **SEC.26** | A4 |
| F29 | Portable export omits disputes/equivocations (A-053) | **SEC.26** | B5 |
| F30 | Governance future-dating; `opened_at` label (A-053) | SEC.24 D | per SEC.24 |
| F31 | August RRN-A-002 "still undocumented for ordinary disputes" | **SEC.26** | A4 |
| F32 | August report: A-012 "tampered archive fails closed"; Updates for closed August findings | **SEC.26** | B8 |
| M1 | TM mobile custody claims: Android gates, `BIOMETRY_ANY` unconditional, uninstall wipe, biometric-first (mobile report) | **SEC.26** | A5 |
| M2 | TM 3233-3238 background credential "device-unlock accessibility", cleared on unpair | **SEC.26** | B3 |
| M3 | TM 3179 lock "drops the unlocked wallet" | **SEC.26** | B3 |
| M4 | FFI comments: holder app "confirms the shard is addressed to it" (handed over by SEC.M6) | **SEC.26** | B3 |
| X1–X7 | RT rows the audit refutes but does not name: principle (:29-30), Withhold (:46), Flood (:49), Clock (:87), Seize-encrypted (:101), Forge `RRNC` (:122), Compromise `rnsd` (:124) | **SEC.26** | B6 |
| X8 | TM 4296-4304 rate-limit bullet edited by three tickets | **SEC.26** | B5 |
| X9 | TM 4216-4221 "Partial Sybil resistance" (not in SEC.5's list) | **SEC.26** | B5 |
| X10 | TM 4190-4192 "a jury path exists" / provable | **SEC.26** | B5 |
| X11 | TM 4194-4196 "what is still unpinned" | **SEC.26** | A1 |
| X12 | `phase-2-exit-evidence.md:98-99` "Forged … inputs are all refused" | **SEC.26** | B7 |
| X13 | RB 941-950 every double-spend is "provable" | **SEC.26** | B7 |
| X14 | RB 557-558 recovered wallet re-anchors with one sync | **SEC.26** | B7 |
| X15 | RB 1116-1119 drill uses "a throwaway identity" for a certificate | **SEC.26** | B7 |
| X16 | Status lines: README:10-11, :228-245; SECURITY.md:6, :39-40; CLAUDE.md:47-50, :87; TM:14, :4390 | **SEC.26** | A8 |
| X17 | README:66 pairing, :143-147 replica and rate limits | **SEC.26** | B4 |
| X18 | CLAUDE.md debt floor, established member, writer/replica, admission clock, offline spending, ADR range | **SEC.26** | B4 |
| X19 | Design overview :515 "auto-cancels", :947 "encrypted brick" | **SEC.26** | A4, B7 |
| X20 | TM Mitigations summary 4347-4373 | **SEC.26** | B5 |
| X21 | Audit doc section Update; August-status table | **SEC.26** | B8 |
| S1–S21 | Docs site: see Parts C and D | **SEC.26** | C, D |

**Counts.** Station: 48 rows owned elsewhere (29 from the audit's doc section, 19 from inside findings) and 45 SEC.26
rows (7 + 13 + 4 mobile pointers + 21 the audit refutes without naming). Site: 21 page rows, all SEC.26.

## Read first
- `docs/security/audit-2026-10.md:1016-1134`; `../mobile/docs/security/audit-2026-10.md:297-320, 438-463, 521-542`.
- Every merged SEC PR's diff to `docs/` and `CLAUDE.md` (Part B), and the ratified Clarifications/ADR-0038.
- `crates/rrn-protocol/src/receipt.rs:91-107, 113-132` (slugs); `crates/rrn-station/src/storage/volume.rs:373-410, 643-660`
  (cipher); `crates/rrn-dispute/src/escalation.rs:276-327`, `src/lib.rs:65-69` (tie); `crates/rrn-dispute/src/sortition.rs:111-121`
  (seed); `crates/rrn-ledger/src/engine.rs:488` (`cancel_proposal`, test-only callers); `crates/rrn-marketplace/src/inquiry.rs:78, 465-492`.

## Design (implement exactly)

### Part A — true today, whatever else merges (station)
**A1. Signer pinning is complete.** TM 163-169: from "a delivery receipt," to "(`rrn-governance`, residual list)."
→ "a delivery receipt, a headroom certificate, an equivocation record, and every governance attestation are
station-signed, and every station-signed kind (the five governance attestations, and the ledger's settlement,
cancellation, certificate, contract-charge, equivocation and verdict records) is **signer-pinned** to the community
station key on replay, skipped and never halted on when the signer differs (`rrn-governance` residual list, items 1–2)."
TM 4194-4196 → "- **Forged station-signed records are invisible on replay** (station-signer pinning on all five
governance attestation kinds and on the ledger's station-signed records; the `rrn-governance` residual list records
the replica consequence)." RT:139 → "6. ~~Ledger station-signed records unpinned on replay~~: CLOSED. They are pinned
to the community station key at every replay reader (§4 "Forge a settlement / certificate / contract charge"). What
survives is a replica's empty derived views: threat model `rrn-governance` residual list, item 3." RT:140: "(see
item 6 / `rrn-governance` residual list)" → "(see item 6)".

**A2. Register the three slugs.** `docs/spec/dtn-bundles.md`, insert after line 189 (`cert-overspent`), before `rejected`:
```
| `declaration-dead` | a co-signature targets an emergency declaration whose first threshold crossing was refused by a cap; it never revives. Declare afresh after the cooldown, or with a shorter duration (ADR-0027 D1/D3) |
| `declaration-expired` | a co-signature targets an emergency declaration that did not reach its first crossing within the declaration TTL of its admission (ADR-0027 D2/D3) |
| `already-activated` | a co-signature targets an emergency declaration that has already taken force; it adds nothing (ADR-0027 D3) |
```
If the `Final?` column from the receipt-cache change has landed, all three read `yes` (that ticket's pre-decision 3).
Keep any `not-enrolled` row above `rejected` too.

**A3. CLAUDE.md:224-225.** If `[profile.release] overflow-checks = true` is on `main` (the panic-containment change):
"Debug assertions stay on in the `dev` and `test` profiles; overflow checks are on in every profile, including
`release` (`[profile.release] overflow-checks = true`). Both are separate profile keys, unaffected by `opt-level`."
If not, use this instead: "Debug assertions and overflow checks remain on in the `dev` and `test` profiles (they are separate
profile keys, unaffected by `opt-level`); a `release` build has neither."

**A4. Open residuals the docs never stated.**
- TM after 1006 (end of "Resolution-layer re-anchoring"), new bullet: "- *Residual — the ordinary jury draw can be
  previewed and ground (open; August RRN-A-002).* An ordinary dispute's seed is `Blake3(domain ‖ tx_id ‖ anchor)` with
  an empty community anchor (`rrn-dispute::sortition::sortition_seed`). Either party can therefore compute the panel
  before filing, and the sender can re-sign with a different memo until `tx_id` draws a friendly panel. Pinning the
  pool, weights and recusal at the dispute's admission position closed the back-dating lever, not this one. The
  equivocation path's content-independent seed is the model, and adopting it needs its own decision record."
  RT §3, new row after :73: `| **Preview or grind the jury draw** for an ordinary dispute | **Accepted residual (open,
  August RRN-A-002).** Seed `Blake3(domain ‖ tx_id ‖ anchor)`, empty anchor (`sortition::sortition_seed`); pool,
  weights and recusal pinned at admission. | Either party computes the panel before filing; the sender re-signs with a
  new memo until it suits. | Run `draw_sequence` for a candidate `tx_id` before proposing. |`. Add it to the §7 index.
- TM 1438-1441 ("Repudiation — and its inverse"), append to the *Residual risk*: "A fork is also **avoidable**: an
  entry's author need not be the carried record's signer (`record_signer`, `docs/spec/dtn-bundles.md` §1), so a member
  can carry a conflicting record in a second chain (another key of their own, or an accomplice's) and no fork arises.
  Fork detection catches the careless case. The certificate cap and the overspend record (ADR-0021 §5) are the
  double-spend defense."
- TM "Resilience surface (standing)", after the "Debt is bounded" bullet (≈4261): "- **No path cancels a proposal.**
  `Engine::cancel_proposal` has no caller outside tests, so no `CancellationRecord` is appended and a proposal nobody
  confirms stays `Proposed`. It is inert: past expiry plus skew it no longer counts against its sender's committed
  position (ADR-0018) and can no longer be confirmed (ADR-0022 §4). The withdrawal, rejection and expiry
  cancellations that ADR-0005 and the design overview describe cannot be reached." Design overview :515, append:
  "*(Updated <date>: no shipped path appends a cancellation yet. An expired proposal stays `Proposed` but is inert;
  see the threat model's known limitations.)*"

**A5. Marketplace and mobile custody facts.**
- TM 2032 heading → "#### Requirements on a buyer". TM 2045-2055 (*Residual risk* through "for a gate.") → "- *Mitigation
  (shipped with the inquiry flow):* `rrn_marketplace::inquiry::check_requirements` enforces `min_reputation` (against
  the buyer's **capped** composite) and `community_member_only` when an inquiry opens, on the write path and on
  replay. *Residual risk:* the composite comes from the station's reputation snapshot cache, and an inquiry's (and its
  contract's) validity is re-decided on every read. A buyer whose cached standing dips below the bar makes the inquiry
  and its contract disappear from the views, and charges skipped meanwhile resume as a backlog when the standing
  returns (RRN-A-041). The read API hides inquiry threads from non-parties, but every message is plaintext on the
  permanent log that every replica copies (RRN-A-011)." TM 4316-4319: replace "a listing's `Requirements` are provider
  intent, not access control, until the inquiry flow enforces them" with "a listing's `Requirements` are checked when
  an inquiry opens, against the reputation snapshot cache, and re-decided on read". TM 1854-1857: append "(It has
  arrived: see *Requirements on a buyer*.)".
- TM 2826-2831 (from "*iOS:*" to "(`WHEN_UNLOCKED`).") → "*iOS:* items are stored with `WHEN_UNLOCKED_THIS_DEVICE_ONLY`
  (readable only while the device is unlocked; never synced or migrated) and access-controlled by `BIOMETRY_ANY`
  **only when the member turns the biometric gate on**. *Android:* the Keystore entry prefers `SECURE_HARDWARE`,
  falling back to `SECURE_SOFTWARE`. `react-native-keychain` ignores the accessibility option on Android and sets no
  unlocked-device requirement, so an un-gated entry is readable whenever the app process runs, **locked or not**.
  The opt-in gate is `BIOMETRIC_STRONG | DEVICE_CREDENTIAL` with a five-second validity, so the screen-lock PIN
  satisfies it." TM 2860-2864 → "- **Data lifetime.** Android deletes an app's keystore entries on uninstall. iOS
  keychain items normally **survive** uninstall; they are device-only, so they never reach backups or other devices.
  Do not treat uninstall as a wipe on iOS." TM 2802-2805 (shoulder surfing) → "...secure (non-echoing) text entry. As
  built, the app asks for the passphrase every time it returns to the foreground, and biometrics are an optional
  extra gate, not a replacement, so the passphrase is typed often. *Residual risk:* direct observation is a real risk."
  TM 3084: "biometric-first with passphrase fallback" → describe what `RecoveryUnlock.tsx` on mobile `main` does
  (read it first). Keep "*Planned mitigation*" labels where they stand.

**A6. ADR-0024 Clarification: how the cipher is chosen.** "The Decision says the cipher is chosen by a
deterministic rule keyed on a `/proc/crypto` capability check and `cryptsetup benchmark` at provisioning. As built
(`storage::volume::choose_cipher`), the rule is simpler. If `/proc/cpuinfo` has a `Features`/`flags` line and its
text contains `aes` anywhere, the cipher is `aes-xts-plain64`; otherwise it is `xchacha12,aes-adiantum-plain64` with
`--sector-size 4096`. There is no `/proc/crypto` check and no benchmark. Both are formatted with `--key-size 256`,
so the VMK is the volume key (for AES-XTS that is two AES-128 halves). Both are sound, so the rule decides speed,
not security: a false positive (an unrelated `aes` substring) leaves a Pi on software AES, and a false negative puts
Adiantum on a CPU that has AES instructions. The chosen cipher is in the LUKS2 header (`cryptsetup luksDump`), and an
operator can check it after `encrypt-in-place`. Implementing the check this ADR describes is follow-up work. This
Clarification changes no rule." Read `cryptsetup_with_key` before writing any sentence about what happens when the
kernel lacks Adiantum. Omit that sentence unless the code shows it.

**A7. ADR-0014 Clarification: the escalation tie.** "§5 says overturning a confirmed transaction takes an affirmative
ruling. It does not say how a tied escalation or appeal vote counts. As built (`rrn-dispute::escalation::count_escalation`,
`EscalationTally::terminal_outcome`), approval is `uphold × 100 ≥ escalation_approval_pct × decisive` with a default
of 50 (`DEFAULT_ESCALATION_APPROVAL_PCT`). An exact tie that meets quorum therefore **upholds** the dispute and voids
the transfer. A three-juror panel cannot tie (§3). This records the shipped rule. Whether a tie should leave the
status quo standing, the reading §5's wording favours, is an open question, and changing it would be a code change."
(Re-grep the names. The jury-timestamp change may have changed `count_escalation`'s signature.)

**A8. Status lines** (pre-decision 7). README:10-11 → "An internal AI-assisted review in August 2026 found no
High-severity issues. A second, in October 2026 over the whole Phase 0–2 tree, found five, and its report records
each finding's remediation (see [Audit status](#audit-status))." README Audit status, after the August paragraph:
"**October 2026.** A second internal AI-assisted review, at commit `791db58`, reported five High, twenty Medium,
fifteen Low and one Info finding ([`docs/security/audit-2026-10.md`](docs/security/audit-2026-10.md)). Each finding
carries an Update naming the change that addressed it, and what it lists as open remains open. The mobile client's
companion report is in the mobile repository." Keep the "code review by an AI model" caveat and make it cover both.
SECURITY.md:6 "an internal AI-assisted security review" → "two internal AI-assisted security reviews", and add a
bullet after :39-40 for `audit-2026-10.md`. CLAUDE.md:47-50 → "Two internal AI-assisted security reviews are done,
August 2026 (`docs/security/audit-2026-08.md`, no High-severity findings) and October 2026
(`docs/security/audit-2026-10.md`, five High, each with its remediation recorded), and the Phase 2 surface has a
red-team checklist (`docs/security/phase-2-redteam.md`). The independent professional audit is still pending. **Do not
use with real value.**" CLAUDE.md:87 adds `audit-2026-10.md`. TM:14 and the References list (≈4390) add the October report.

Part A checks: `! grep -n "one signer-pin gap" docs/threat-model.md`; `grep -c "declaration-dead\|declaration-expired\|already-activated" docs/spec/dtn-bundles.md` → 3;
`! grep -n "overflow checks remain on$" CLAUDE.md`; `! grep -n "until the inquiry flow enforces" docs/threat-model.md`.

### Part B — after every station ticket (station)
**B1. ADR Clarifications.**
- **ADR-0022, "conformance gaps found in October 2026, and the one exception."** "The Decision says no party-asserted timestamp reaches a window, deadline,
  ordering or eligibility computation, and §3 refuses future-dated testimony. An internal review at `791db58` found
  three records outside that rule: ordinary jury verdicts and escalation ballots were windowed, seated and tallied on
  the voter's signed `cast_at` (RRN-A-021); a contract's charges ran from the buyer's `started_at` and its notice
  from a termination's `requested_at` (RRN-A-014, RRN-A-041); and governance records' timestamps were never refused
  when future-dated (RRN-A-053). Since PR #N, PR #N and PR #N, each reads its entry's admission time and keeps the signed
  time as testimony, and §3's future-dating refusal covers verdicts, escalation and equivocation ballots, and
  governance records. Reputation event times and the vouch `issued_at` bound are ADR-0038's. One exception is accepted:
  a marketplace inquiry's idle timeout (`INQUIRY_TTL_SECS`, seven days) runs from the parties' message timestamps. It
  decides only when the station closes an idle negotiation, never an amount, a balance or an electorate. The Decision
  is unchanged." (Drop the exception if inquiry TTL was re-anchored by then.)
- **ADR-0005, "the balances cache and the unreachable cancellation."** "(1) Consequences says a crash between the settlement append and the
  `balances` write leaves balances 'recoverable by replay'. Nothing replayed the table until PR #N, and the debt floor
  read it (RRN-A-020). Since then the ledger reads no balance table. Every balance, including the floor's, is folded
  from station-pinned settlement and contract-charge records (ADR-0018 Clarification <date>). (2) Context lists
  `→ Cancelled` (withdrawal, rejection, expiry). No shipped path calls `Engine::cancel_proposal`, so no
  `CancellationRecord` is appended, and an expired proposal stays `Proposed`, inert (threat model, known
  limitations). The signing rule stands for when a path is wired." (Adapt (1) if the debt-floor change rebuilt the table rather than retiring it.)
- **ADR-0010, "what a buyer may offer, how long a contract may run, which payment consumes stock."** One numbered
  list of what shipped, per the marketplace-bounds and stock changes. (1) Offers, counter-offers and agreed prices are ≥ 0 on Goods
  and Services and on a Commons listing priced ≥ 0. Only a Commons listing the provider signed with a negative price
  admits a negative one, so a buyer never reverses who pays whom (`InquiryError::NegativeAmountNotAllowed`). (2) A
  member cannot inquire on their own listing. (3) Recurring terms: custom period ≥ 3600 s (`MIN_CUSTOM_PERIOD_SECS`),
  ≤ 366 periods (`MAX_DURATION_PERIODS`), notice ≤ 366 days (`MAX_NOTICE_PERIOD_DAYS`), per-period amount > 0 and
  penalty ≥ 0, both below the Tier-3 floor. A contract charge is station-signed and never passes the proposal tier
  gate (ADR-0011), so the ceiling is enforced here. (4) Periods count from the contract entry's admission and notice
  from the termination's admission (ADR-0022). (5) `StockConsumed` is signed only for a positive buyer→provider
  payment matching an unused agreed inquiry at that price. A violating record already admitted is skipped on replay.
  ADR-0018's "contract terms are bounded and visible" holds from these PRs on. Cite RRN-A-014/015/022/041.
- **ADR-0016, "a key that has only ever lived on a phone."** The 2026-09-17 Clarification's "refuses to sign until one `sync`
  re-anchors it" has no anchor for a key that only ever signed over the live channel. Until PR #N that left the
  wallet unable to sign (RRN-A-044). Such a member starts the laptop chain with `rrn wallet sync --start-new-chain`
  (ADR-0028 Clarification <date>, (c)), and the same applies to a phone export restored with `init --restore`. Use
  the flag name that shipped.

**B2. Recommended-option wording to adapt** (pre-decision 2): SEC.3 (enrollment and accrual), SEC.6B (contract charge
at the floor), SEC.8B (which void levers are equivocation), SEC.11 (code length; operator types it), SEC.13 (replica
allowlist), SEC.14 (16-character fingerprint; relayed read-back), SEC.18 (three-member deadlock), SEC.20 C
(live verdicts hidden), SEC.24 E (owner-signed shards).

**B3. Shard, lock, credential, FFI comments.** TM 3101-3104, without owner-signed shards → "*Residual risk:* a
shard payload is not authenticated: anyone can build one naming any owner and holder. The holder app shows the
owner's full address, refuses a payload that does not name this wallet as holder, and asks before replacing a piece
it holds for that owner (mobile, PR #N). A holder talked into replacing a genuine piece with a fabricated one has
silently left the owner's circle, and N − K + 1 such holders make the owner unrecoverable, discovered only at recovery.
Owners should re-check their circle after any 'scan my new piece' request they did not make." If owner-signed shards
shipped, say a fabricated payload is refused (ADR-0016 Clarification) and keep only the replace-with-an-older-genuine-piece residual.
TM 3179 → "the app gates on a lock screen. Locking (by hand, on backgrounding, or at factory reset) frees the native
wallet handle, so the key is zeroized then rather than at garbage collection (mobile, PR #N)". TM 3233-3238 → "...stored
at the platform's device-only class: on iOS `WHEN_UNLOCKED_THIS_DEVICE_ONLY`; on Android readable whenever the app
process runs, **including while the phone is locked**. ... cleared when the user turns background sync off,
factory-resets, or unpairs the last station." (If SEC.M7 option C shipped, describe the read-scoped token.)
`crates/rrn-mobile-ffi/src/recovery.rs:7-8`, `:177-179` and `rrn_mobile_ffi.udl:31-35`: "so the holder app can
confirm the shard is addressed to it" → "so the holder app can check that the payload *names* this wallet as holder
and file it under the original address. The payload is not authenticated, so the check catches a mis-scan, not a
forgery." Comments only, no finding id. UDL `//` comments are not emitted into bindings: no regeneration.

**B4. Repo guidance and README.** CLAUDE.md :145-147 and :328-330 → "only an enrolled identity (ADR-0038) may sign
itself below zero. The engine refuses a debit committing an enrolled signer below −20 Commons (default; `[credit]
debt_floor_centi`), or an unenrolled one below 0, counting the log-derived settled balance (settlements and contract
charges) plus pending signed debits (ADR-0018 and its Clarification)." :331 → "enrolled, anchored composite ≥ 2.0
(`BAND_MEMBER_MIN`), the anchor reached through a voucher chain from the founders (ADR-0038)". :325 → "...needs no
trust: it can delay or drop what it carries, never forge, alter, or poison its receipt (ADR-0020 Clarification)."
:334-335 → "Balances are folded from the log (station-pinned settlements and contract charges) on each operation; the
ledger reads no balance table (ADR-0018 Clarification)." :152 and :323-324 add "a writer serves its chain only to
its configured replica addresses (ADR-0020 Clarification)". :154-156 adds "refused only when future-dated; one stated
exception is a marketplace inquiry's idle timeout (ADR-0022 Clarification)". :157-160 per SEC.8B ("...an overspend,
a conflicting outbox entry, or a spend its own signer voids by returning the certificate or reusing its nonce").
:85, :117 → the highest ADR number. README:66 → "in-person pairing with a commit-then-reveal 10-character code
(ADR-0008 Clarification)". README:143-145 add "The writer serves its chain only to the replica addresses it is
configured with, and a replica receives every record." README:146-147 → "**Rate limits are partial.** Pairing,
long-poll subscriptions and open proposals are capped per caller. Bundle submission, receipt fetch, marketplace
writes and vouches are not. Accepted at pilot scale."

**B5. TM reconciliation.** 4296-4304 becomes one true bullet: "- **Rate limits are partial.** Every member-writable
field that reaches the log is byte-bounded at admission. The pending-pairing table, long-poll subscribers and open
proposals per author are capped, and the peer port caps line length, connections and idle time and pages `log_range`.
Nothing limits how often one identity submits bundles, fetches receipts, writes marketplace records or vouches.
The transport-level exceptions are the SMS per-sender cap and the LoRa airtime budget. Enrollment (ADR-0038) bounds
whose debits a courier can carry, not how many records. `seen_outbox_*`/`outbox_forks` are kept as fork evidence;
O(N) replay has no snapshotting." Give each cap its shipped number. 4216-4221 → "**Partial Sybil resistance.** Only enrolled
identities' activity earns standing, self-payments are refused, the scorer credits at most one event per dimension
per trailing week, and an anchoring voucher must be anchored back to the founders (ADR-0038), so standing takes about
eight weeks of real activity with other enrolled members. Enrolled members can still trade among themselves, and the
operator can enroll one person twice. Graph analysis is Phase 3." 4190-4192 → the ratified ADR-0021/0025
Clarifications plus "jurors rule over the sealed channel and the operator socket; the phone screen is <shipped / not
yet shipped>". 4326-4327 → delete (the identity section now states the clamp). After 2242, new *Residual risk
(completeness):* "the export omits dispute verdicts and equivocation records, so a remote verifier derives a cleaner
profile than the home log holds. Nothing consumes an export today. Recognition (ADR-0032) must add them first."
(Confirm in `portability.rs` after the accrual change.) Mitigations summary 4347-4373: replay → "the envelope-keyed
receipt cache"; tampering → when `verify_chain` runs; time → the inquiry exception; offline double-spend → the
Clarifications; courier → "a receipt cannot be poisoned by a re-wrapped copy"; carrier → "spawned with a cleared
environment"; physical → "the station passphrase lives inside the volume"; new bullet "**Credit minting by throwaway
keys** → enrollment (ADR-0038): an unenrolled key's floor is zero".

**B6. Red-team rows.** :10 add "**Revised:** <date>, after the October 2026 review (`audit-2026-10.md`)." :29-30 → "If
an attack does not obtain an enrolled member's key, it can at most delay, drop, or observe. A key nobody enrolled can
sign, but cannot go into debt or earn standing (ADR-0038)." :46 → receipts queued per `(record_hash, author)`. :49 adds
"the submitting device is logged per bundle; the *authors* inside need no pairing, so enrollment, not pairing, bounds
whose debits are admitted". :87 → "...never read party clocks (ADR-0022), except a marketplace inquiry's idle timeout
(ADR-0022 Clarification)." :101 adds "the station passphrase is read from inside the volume or typed after unlock, and
`station backup` refuses the node's own disk (ADR-0024 Clarification). **Residual:** a passphrase file or
pre-migration archive once kept on the old medium survives wear-levelling, so destroy the medium." :122 → control frames ride
the capped control lane with backoff and a per-payload request cap, and the adapter forwards only signature-validated
messages. :124 adds "spawned with a cleared environment, so the wallet passphrase never reaches it". §7: one line per
new accepted residual each SEC ticket recorded (replica stream plaintext and address-based allowlist, DTN-store
pruning, SMS-relay receipts and LXMF stamps, the log content hash excluding the signer, any void lever SEC.8B left open,
the escalation tie), each pointing at its record.

**B7. Runbook, exit evidence, overview.** RB 941-950: after "**provable equivocation** when the records reach the
station" add "and so is a spend its payer later tries to void by returning the certificate or reusing its nonce (ADR-0021 Clarification)".
Adapt to SEC.8B. RB 557-558 adds "(a key that has only ever been used on a phone starts its laptop chain with `rrn
wallet sync --start-new-chain`)". RB 1117-1119 → "(...standing gone. Use an enrolled test identity you are willing to
lose; an unenrolled throwaway key cannot hold a certificate)", plus brief item: "Have a never-enrolled key pay
someone in a bundle (expect: refused `not-enrolled`)." `phase-2-exit-evidence.md` after :99: "*Correction (<date>).* At
`791db58` the harness's unknown-key leg was admitted, not refused. It was inert only because nobody confirmed it, and a
colluding confirmer made it settle (RRN-A-016). Since PR #N an unenrolled key's debit is refused `not-enrolled`
(`outage_unknown_key_refused`)." Overview :947 adds "provided the station passphrase is kept inside the volume, not
on the boot medium (ADR-0024 Clarification <date>)".

**B8. Audit records.** Under `audit-2026-10.md` "## Documentation that the code does not back", append "**Update
(<date>, PR #N).** Every item above is corrected:" followed by one line per bullet naming the PR that corrected it. The
"Status of the August findings" table: add "(closed, PR #N)" to each row whose fix merged and whose owner left it
unchanged (A-003, A-004, A-005, A-006, A-007, A-008, A-010, A-012). In `audit-2026-08.md`, add a one-line **Update** under each
of those findings that lacks one. Under RRN-A-012 add: "the 'tampered archive fails closed' note held for a modified genuine archive, not for
a substituted one (October RRN-A-031). Archives are station-signed since PR #N."

**B9. Sweep.** Run every owned row's check from the table. Grep the whole `docs/`, `README.md`, `SECURITY.md`,
`CLAUDE.md` for: `harmless`, `needs no trust`, `8-character`, `8-hex`, `ten weeks`, `velocity`, `catches`, `verified:
true`, `station.env`, `7400`, `outbox` (phone context), `unconditionally`. Every hit is either true or fixed here.

### Part C — site, true today (`../railroad-network.github.io`)
- **S1** `members/keep-your-keys-safe.md:109-112` → "Splitting again does **not** cancel your old shards. Any three
  old pieces can still rebuild your key, because it is the same key. Ask everyone you are dropping to delete theirs
  (Shards you hold → **Forget**), hand new pieces to everyone you keep, and if you no longer trust three or more old
  holders together, the only clean fix is a new identity." `:128-129` → "unless the owner asks you to. An old piece
  does not stop working when the owner re-splits. Forgetting it is what retires it."
- **S6** `members/vouching-and-standing.md:52-55` → "…the software flags an identity whose standing grows unusually
  fast for the operator to review. Nothing is refused for speed." **S9** `operators/troubleshooting.md:56` (velocity row):
  delete. **S17** `project/security.md:7-16`: add the October paragraph and both October report links (station, mobile).
  **S18** `project/status.md:61` adds the October link; `:3` date. **S20** `operators/keeping-phones-in-sync.md:64-66` →
  "On iOS the credential is readable only while the phone is unlocked. On Android it is readable whenever the app
  process runs, including while the phone is locked. Either way it is a full-power signing wallet."

### Part D — site, after the fixes ship
First `cargo build -p rrn-cli -p rrn-station` in station `main`, then `STATION=../station scripts/gen-reference.sh` (**S21**).
Mirror the station wording; do not invent behaviour.
- **S1** keep-your-keys-safe: `:80-81` and `:120-122` → "The app accepts only a real recovery shard that names you as
  holder, shows the owner's full address, and asks before replacing a piece you already hold for them. It cannot tell
  who made the shard." (Use the owner-signed wording if that shipped.) `:143` "the station is showing" → "the requester's device
  is showing". `:147-158` relay rule per the ratified ceremony-fingerprint Clarification. `:175-177` "short" → the shipped format
  (`XXXX-XXXX-XXXX-XXXX`). `:190` re-pair → the new code. `:281-285` per the station runbook's restore paragraph.
- **S2** `members/install-the-app.md`: new step 2 "**Check the file before installing**", mirroring the mobile
  SIDELOAD.md pilot-user step (SHA-256 against the release notes; an update must install over the existing app).
- **S3** `members/join-your-community.md:18-23`; **S4** `operators/pair-phones-and-wallets.md:12-13, 21-31, 57-65, 69-75`:
  10-character code, `station pair-mobile <addr> --code <code>`, no `export` passphrase line, restore paragraph from the
  runbook, and "pairing enrolls the member; `station enroll <addr>` enrolls one who never pairs".
- **S5** `members/using-a-computer.md`: `:50-53` (no export; 8-character minimum), `:84-87` (code), `:107` (confirm shows who pays
  whom; `--accept-debit`; `--from voucher.txt`), `:184` (`rrn paper show --station … --receiver …`), `:193-196`
  (void levers per SEC.8B), `:198-219` (copies detected; certificates do not carry over), `:213-214` and `:238-240`
  (`--start-new-chain` for a phone-origin key), `:230-232` (fingerprint format).
- **S6** vouching-and-standing: `:3-5` adds that joining in person enrolls you; `:40-43` founder-anchored chain;
  `:50-55` → "Standing grows at most one step a week for each kind of activity, so becoming established takes about
  eight weeks of real trade with other members. Paying yourself counts for nothing."
- **S7** `members/when-the-network-is-down.md:58-63` (how the receiver checks), `:79-91` (per SEC.8B).
- **S8** `operators/courier-desk.md`: `:60`, `:67-69` (`--station`), `:79-81` → "…returns the same receipt when every outcome
  in it is final; a record refused for a reason that can change (`nonce-gap`, `not-proposed`, `debt-floor`) is checked
  again." Table `:92-98`: add `not-enrolled` and `not-proposed` rows.
- **S9** troubleshooting: `:25` (7400 open only to configured replicas), `:52` + a `not-enrolled` row, `:59` (the wallet
  now enforces the sync), `:85` (final receipts), `:100` (a shorter code means update the app), and new rows for:
  refuses to start because the chain does not verify; `station backup` refuses the node's own disk; "pairing list
  is full"; the daemon restarted after an internal error.
- **S10** `reference/glossary.md`: `:3-6` (inquiry exception), `:20-23`, `:40-42`, `:56-57`, `:82-84`, `:96-98`.
- **S11** `operators/run-a-station.md`: `:60`, `:71-72`, `:77-80` (replicas), `:98-127` (plaintext-profile label; encrypted
  profile → passphrase file inside the volume; restart-on-failure because the daemon exits on an internal error;
  chain checked at every start). **S12** `operators/backups-and-key-recovery.md:21-23, 46-50, 92-97` (signed archives;
  `config.toml.restored`; holders compare the fingerprint). **S13** `operators/encrypted-at-rest.md:98, 133, 139-163, 193-194`.
- **S14** `members/the-marketplace.md:16-17, 59-60, 70-73` (sign rule, stock, contract bounds). **S15** `organizers/disputes.md`:
  `:19-22` add the preview residual, verdict visibility per SEC.20 C, `:53-60` who can rule on an equivocation case.
  **S16** `organizers/how-decisions-get-made.md:46-47` (voters see the replacement charter).
- **S17** security.md `:42-44` (partial rate limits), `:48-49` (replica disclosure), plus a "who can read what" bullet.
  **S18** status.md `:29-30` (inquiry exception), `:59-60`. **S19** `reference/configuration.md`: `[network] replicas`,
  `RRN_PASSPHRASE_FILE`, `:109` (enrolled floor), `:245`. **S20** keeping-phones-in-sync: cleared on last unpair.

## Tests (must exist and pass)
Docs-only. Part B touches comments in `rrn-mobile-ffi`: `cargo build -p rrn-mobile-ffi` and the PROCESS.md gate. Parts
C and D: `mdbook build` (mdBook 0.5.4, as the site's CI pins) with no broken links.

## Docs
This ticket is the docs. Each station PR adds the B8 Update entry for what it fixed (Part A's lines go in under the same
heading, which Part B completes).

## Acceptance
- A: the Part A checks; the PR body lists A1–A8 and the tie question.
- B: every table row's check passes; the B9 grep list is clean or justified; `! git grep -nE "\bSEC\.M?[0-9]+\b" -- ':!.tickets'`;
  `! git grep -niE "claude|opus|sonnet|fable" -- docs README.md SECURITY.md crates` except the audit reports' "Performed by" lines.
- C/D: `mdbook build` green; `! grep -rn "stops working\|velocity message" src`; D: `! grep -rn "8-character" src`;
  `git diff --stat src/reference/cli src/reference/adrs.md` changes only through the script.

## Out of scope
- Each owned row: its owner. Mobile repo copy: SEC.M6/SEC.M9. Behaviour changes, including the tie rule: none here.
- The audit report's own "Performed by" line naming the model, and CLAUDE.md's exception that names only
  `audit-2026-08.md`, belong to the audit-report PR, not this ticket.

## Reviewer prompt must include
1. No ADR text above a Clarification changed; each Clarification is dated, appended, and matches merged code.
2. Spot-check every constant and flag named (`MIN_CUSTOM_PERIOD_SECS`, caps, code and fingerprint formats,
   `--start-new-chain`, slugs) against source on `main`.
3. Decision-dependent sentences match the ratified option, not this ticket's recommendation.
4. No phone outbox or offline signing claimed; SMS not switchable; no AI model, SEC id or ticket id added.
5. Generated site pages changed only by `gen-reference.sh` from a fresh build.
6. Every owned row's check was actually run (output in the PR body).
