# ADR 0006: Deduplicate static analysis results by static_unit_id

Date: 2026-12-01
Status: Accepted

## Context
In Veracode's platform (used here via a community client, not an official
Veracode product), the same underlying static analysis result can be
surfaced through more than one `build_id` in `getbuildlist.do` (e.g. a
rescan/promote flow that creates a new build record pointing at the same
analysis). Counting both builds would double-count one scan as two.

## Decision
`collect_app` keys each parsed result by `static_unit_id` (falling back to
`published_date|version` when absent) and skips any build whose key was
already seen, so only the first-seen build for a given underlying static
analysis counts toward the "two most recent scans" comparison.

## Consequences
Correct scan-to-scan comparison even when Veracode exposes one analysis
under multiple build IDs. If `static_unit_id` is ever missing and the
published-date/version fallback collides for two genuinely different scans,
one could be dropped; this hasn't been observed in practice.
