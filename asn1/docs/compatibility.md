# Compatibility and verification

## Platforms

The tests are run on Windows x64 (native build and `daomai run`) and Linux x64 (cross-built, run in WSL Debian). Other targets have not been verified.

## Differences from Go and Rust

DER:

- Go `encoding/asn1` accepts some times this module rejects (numeric offsets, missing seconds). Only the RFC 5280 forms are accepted here.
- Go accepts BIT STRING values with non-zero padding bits; this module rejects them.
- Go accepts `*` and `&` in PrintableString; this module rejects them.
- Go refuses OID arcs above 2^31-1. This module reads larger arcs (below 2^62). `encode_oid` accepts at most 15 digits per arc.
- Go's reflection-based `Unmarshal` and the derive macros of the Rust `der` crate have no counterpart: Tigr has no reflection, so structures are read explicitly.

PEM: the decoder and encoder agree with Go's `encoding/pem` on every recorded case.

## Verification

- DER known-answer and rejection checks built from X.690 vectors.
- 61 encoding cases and 2806 decoding cases (valid values and mutations of them) with output recorded from Go 1.27.4 `encoding/asn1`.
- 1251 PEM decode cases (hand-written edge cases and 1200 seeded mutations) and 13 encode cases recorded from Go `encoding/pem`.
- 4254 checks in total, 0 failures.

How to run them: [developing](developers.md#tests).

## Origin and licences

- PEM decoder and encoder: ported from Go `encoding/pem` (Go 1.27.4, BSD-3-Clause, https://go.dev); licence text in [LICENSE-UPSTREAM](../LICENSE-UPSTREAM).
- DER reader and writer: implemented from ITU-T X.690 (DER) and RFC 5280 section 4.1. Go `encoding/asn1` and the Rust `der` crate (Apache-2.0 OR MIT, https://github.com/RustCrypto/formats) were studied for behaviour, and the golden vectors come from running Go; no code was copied from them.
- This module: [MIT](../LICENSE-MIT) or [Apache-2.0](../LICENSE-APACHE).
