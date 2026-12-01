# ADR 0005: Keep scanning builds after a per-build report failure

Date: 2026-12-01
Status: Accepted

## Context
`collect_app` fetches `detailedreport.do` for each candidate build and
catches any `Exception`, including a 403 that can occur on a
team-restricted application (where some builds are visible via
`getbuildlist.do` but their individual detailed reports are not, depending
on the caller's team membership in Veracode — this project is a community
tool, not an official Veracode product).

## Decision
On a per-build report failure, record a note (`"build {id}: report failed
({e})"`) and continue scanning the remaining candidate builds instead of
aborting the whole application, since a single inaccessible build shouldn't
prevent finding the two most recent published results the caller *can* see.

## Consequences
An application with scattered access failures still produces a best-effort
result with visible notes, rather than an outright error. Risk: a genuine
systemic failure (e.g. bad credentials) looks the same as a one-off 403
until the user reads the Notes column; mitigated by raising `PermissionError`
separately for the top-level 401/403 case in `_get`.
