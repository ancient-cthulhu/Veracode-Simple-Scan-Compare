# ADR 0001: Retries are implemented in the client, not via urllib3

Date: 2026-12-01
Status: Accepted

## Context
`VeracodeClient._get` retries network failures and transient HTTP statuses
itself rather than delegating to a `urllib3.Retry` adapter. This is a
community tool (not an official Veracode product) built against Veracode's
HMAC-based API authentication.

## Decision
Each outgoing request must carry a fresh HMAC signature generated from a
timestamp and nonce (via `RequestsAuthPluginVeracodeHMAC`). If a transport-level
retry layer like urllib3 replayed the exact same signed request bytes, the
replayed signature would be stale and Veracode's API would reject it as a
replay. Retries are therefore driven explicitly in `_get`, so every retry
attempt goes back through `requests`' auth hook and gets a newly signed
request.

## Consequences
Slightly more retry/backoff logic to maintain in application code instead of
relying on `urllib3.util.retry.Retry`, but correct behavior against
Veracode's signing scheme. Any future change to swap in a lower-level retry
adapter must preserve per-attempt re-signing.
