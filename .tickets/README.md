# Work tickets

In-progress work briefs, published as they are. They describe planned or past
work, not what ships; the code, the [ADRs](../docs/adr/) and the
[README](../README.md) are the record of that. Where a ticket and an ADR
disagree, the ADR wins.

A ticket is a starting point, not a spec. It names a problem and one possible fix.
Each feature gets a design pass against the current code before anyone builds it,
and that design replaces the ticket's plan where they differ, including any
"pre-decisions" and any process rule that says to implement a ticket as written.

| Folder | Work | State |
|---|---|---|
| [`security-2026-10/`](security-2026-10/README.md) | Fixes for the October 2026 security review | in progress |
| [`i18n/`](i18n/README.md) | Localization (ADR-0037) | not started |
| [`phase_3/`](phase_3/README.md) | Federation (ADRs 0029-0036) | not started |
| [`phase_2/`](phase_2/README.md) | Single-community resilience | done, except the SMS modem gateway |
| [`test-perf/`](test-perf/README.md) | Test-suite speed | done |

Each folder's `README.md` is its status board. The rules for working a ticket are
in [`phase_3/PROCESS.md`](phase_3/PROCESS.md); a folder's README lists its own
exceptions. The boards also cover tickets that run in the mobile repo, whose files are
in that repo's [`.tickets/`](https://github.com/railroad-network/mobile/tree/main/.tickets).

To report a security problem, follow [SECURITY.md](../SECURITY.md) rather than
opening a ticket.
