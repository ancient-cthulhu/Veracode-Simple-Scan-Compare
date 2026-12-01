# ADR 0003: Two-format date parsing for Veracode XML timestamps

Date: 2026-12-01
Status: Accepted

## Context
`_parse_date` tries a strict `strptime` first, then falls back to
`datetime.fromisoformat`. Veracode's Results XML API (this is community
tooling built on top of it, not an official Veracode product) represents
`published_date` as `"2019-08-13 18:08:35 UTC"` — a fixed, non-ISO format
that `fromisoformat` cannot parse directly.

## Decision
Parse the known Veracode XML date format explicitly first
(`%Y-%m-%d %H:%M:%S` with a trailing ` UTC` stripped), and only fall back to
ISO-8601 parsing for any other date string the function might receive
(e.g. from JSON API responses or future format changes).

## Consequences
Keeps the function tolerant of both the legacy XML date format and ISO
dates without needing a third-party date parser. If Veracode changes the
XML format, this function is the single place to update.
