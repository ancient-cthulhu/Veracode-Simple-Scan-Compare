# ADR 0004: Cross-check computed flaw counts against report totals

Date: 2026-12-01
Status: Accepted

## Context
`parse_detailed_report` recomputes open/not-mitigated SAST flaw counts by
walking individual `<flaw>` elements. Veracode's detailed report XML (this
tool reads it as a community client, not an official Veracode product) also
exposes its own aggregate `total_flaws` and `flaws_not_mitigated` attributes
on the report root, calculated independently by the platform.

## Decision
After tallying static and dynamic flaws locally, compare the local sums
against the report's own `total_flaws` / `flaws_not_mitigated` attributes.
Any mismatch is recorded as a warning in the application's `Notes` column
rather than failing the run, since a mismatch may indicate schema drift,
an edge case in the local counting logic, or an unexpected report shape.

## Consequences
Gives users a visible signal to investigate (via `--save-xml`/`--json`)
instead of silently trusting locally-computed counts. Adds a small amount
of extra parsing but no behavior change to the primary counts.
