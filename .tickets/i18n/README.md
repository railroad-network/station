# Localization (i18n) — ticket index

Machine-executor tickets for Opus. Written 2026-09-25 against `station`
`main` @ `3a1cb88`, `mobile` `main` @ `23db157`, and the docs site @
`c3cf11a`, by a Fable 5.1 planning session. **Read `docs/adr/0037-…md` (the
decision), then `.tickets/phase_3/PROCESS.md` (the rules), then this file,
then the ticket.** The Phase 3 process applies unchanged except for the
deltas in §2. Tickets marked **(mobile repo)** run in `../mobile`; the one
marked **(docs repo)** runs in `../railroad-network.github.io`.

Goal: the phone app, and then the docs site, can be translated by editing
catalogs — with **no change to any signed payload, log record, receipt,
bundle or wire format**, and no station change per language. ADR-0037's
rule: the wire carries codes, readers translate.

**ADR-0037 is `Accepted` — ratified 2026-09-25** (delegated review,
accept-with-changes, folded in; PR #74). The tickets below were updated to
the ratified text the same day: slug rule `<crate>.<enum>.<variant>`,
wrapping/internal variants, the `rrn-reason` leaf crate, `params` privacy,
no `Accept-Language`, bundled catalogs, bidi isolation, verbatim
fingerprints, JSON v4 forms, and the safety-critical reviewer rule (§9).

## 1. Status board

Legend: `todo` → `PR open (#N)` → `merged` (human sets `merged`). Do tickets
in the order listed; dependencies are strict. I18N.1 and I18N.7 are
independent of everything else and may go first or in parallel sessions.

| Ticket | Title | Repo | Depends on | Status |
|---|---|---|---|---|
| I18N.1 | Stable `reason` slugs and `params` on `RpcError` / `ResponseError`; `rrn-reason` leaf crate; generated registry spec; threat-model section | station | ADR-0037 §1, §8, §9 | todo |
| I18N.2 | i18n foundation: runtime, locale detection, Settings override, catalog layout, lint + CI completeness, test harness | mobile | ADR-0037 §3 | todo |
| I18N.3 | Locale-aware formatting and parsing through `Intl` (amounts, dates, relative times, durations, plurals) | mobile | I18N.2 | todo |
| I18N.4 | Extract the onboarding, recovery, join, components, navigation and notifications strings | mobile | I18N.3 | todo |
| I18N.5 | Extract the main-screen strings (the bulk); rewrite fragment-built sentences and plurals as whole messages | mobile | I18N.4 | todo |
| I18N.6 | Station and FFI errors: map `reason` slugs and FFI variants to catalog messages; delete the English regexes | mobile | I18N.1, I18N.5 | todo |
| I18N.7 | Docs site: `mdbook-i18n-helpers` gettext pipeline, per-language build, fallback | docs | ADR-0037 §6 | todo |
| I18N.8 | Native shells and RTL readiness: `InfoPlist.strings`, `strings.xml`, missing Face ID usage string, `marginStart`, mirrored chevrons, gated `I18nManager` | mobile | I18N.5 | todo |
| I18N.9 | First non-English locale end to end (app + docs), machine-seeded and human-reviewed | mobile + docs | I18N.6, I18N.7, I18N.8, **human: language choice** | todo |
| — | **Human action:** merge PR #74 (ADR-0037 ratified, Accepted) and re-run `scripts/gen-reference.sh` in the docs-site repo | — | — | pending maintainer |
| — | **Human action:** name a reviewer who reads the target language for the safety-critical strings (ADR-0037 §9) before I18N.9 | — | — | pending maintainer |
| — | **Human action:** choose the first target language for I18N.9 (the pilot community's) | — | — | pending maintainer |
| — | **Human action:** decide where translations are edited (PRs of JSON/`.po` files in-repo vs. a hosted tool such as Weblate); the tickets assume in-repo PRs | — | — | pending maintainer |

Optional follow-ups, not ticketed (write a ticket only if the maintainer
asks): Fluent-based localization of the `rrn wallet` subcommand family
(needs its own ADR per ADR-0037 §7); embedding a Unicode-capable font in the
hand-rolled PDF writer so credential-card names can be non-ASCII (ADR-0037
§5); localized push-notification copy computed on the phone from the
background-sync event (falls out of I18N.4 if `eventNotification.ts` goes
through the catalog, which it does).

## 2. Process deltas for this folder

Everything in `.tickets/phase_3/PROCESS.md` applies (one ticket per
session, dependency order, ADR wins, out of scope means out of scope, review
by subagent, PR body contents, no ticket IDs and no AI-model names in code or
commits). Deltas:

1. **Mobile-repo gate.** For tickets marked (mobile repo) the verification
   gate is, from `../mobile`:

   ```sh
   yarn tsc --noEmit
   yarn lint
   yarn test
   ```

   plus the ticket's own acceptance commands. A device or simulator build is
   required only where a ticket says so (I18N.2 and I18N.8 say so).
2. **Docs-repo gate.** For I18N.7, `mdbook build` for every configured
   language must succeed with zero warnings, and `scripts/gen-reference.sh`
   must still produce byte-identical reference pages for `en`.
3. **No wire change, ever.** Every station PR in this set must state in its
   body that `cargo test -p rrn-protocol` and the cross-platform fixture
   tests in `rrn-mobile-ffi` pass unchanged, and that no fixture file was
   regenerated. I18N.1 adds optional JSON fields to two *unsigned-at-rest*
   error structs; it is the only station code change in the set.
4. **English stays the source.** Keys are stable identifiers; the `en`
   catalog is the source text translators work from. A ticket that changes
   English copy while extracting it must say so in the PR body, string by
   string, so the reviewer can check nothing was reworded by accident.
5. **Tests render English.** The Jest setup initializes the catalog with
   `en` and the existing `hasText` / `button` / `field` helpers keep matching
   English literals. Do not rewrite assertions to keys. A test that needs a
   second locale sets it explicitly for that test.
6. **The reviewer greps for raw text.** After I18N.2 the ESLint rule is the
   gate; until then the extraction tickets include the grep in their
   acceptance section.

## 3. Sizing (from the 2026-09-25 survey, grep-based, ±15%)

| Surface | Strings | Where |
|---|---|---|
| mobile JSX text lines | ~550 | 419 in `screens/main` |
| mobile string props (placeholder/label/accessibilityLabel/title) | ~420 | 308 in `screens/main` |
| mobile error/validation strings | ~95 | spread across ledger/marketplace/wallet/network/crypto |
| mobile hand-rolled plural sites | ~22 | listed in I18N.5 |
| mobile English-literal test assertions | ~590 | 40 of 44 screen tests — survive if tests render `en` |
| mobile regexes on station message text | 22 | `DisputeDetail` 9, `GovProposalDetail` 5, `TransactionDetail` 4, `SignCharter` 3, `stationSubscription` 1 |
| station `INVALID_PARAMS` sites | ~123 | `crates/rrn-station/src/core.rs` |
| station domain `#[error]` variants | ~300 | ledger 33, governance 68, marketplace 64, identity 35, protocol 34, dispute 18, station 18, reputation 12, crypto 11, storage 8 |
| docs site | ~7 800 lines of Markdown | `src/` |

## 4. Results log

Append one row per merged ticket: what landed, catalog key count after, and
any English copy that changed.

| After | Keys (`en`) | Notes |
|---|---|---|
| baseline | 0 | no i18n anywhere |
