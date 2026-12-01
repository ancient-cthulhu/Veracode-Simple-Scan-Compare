# ADR 0002: Manual gzip fallback for detailedreport.do responses

Date: 2026-12-01
Status: Accepted

## Context
This is community tooling around Veracode's Results XML API, not an
official Veracode product. `detailedreport.do` is documented and generally
well-behaved, but some gateways/proxies in front of it can return a raw
gzip-compressed body without the `Content-Encoding` header that would let
`requests` auto-decompress it.

## Decision
After fetching the response body, `VeracodeClient._get` checks for the gzip
magic bytes (`\x1f\x8b`) and decompresses manually if present, instead of
trusting `requests` to always have decoded it.

## Consequences
One extra guard per request body; cheap and harmless when the body is
already plain XML (the magic-byte check just won't match). Protects against
a specific transport quirk without depending on upstream header correctness.
