# tigr-asn1

ASN.1 DER reader and writer for the types X.509 and PKCS use, plus PEM encode and decode. Two imports: `asn1` and `pem`.

```sh
daomai install tigr-asn1
```

```python
from asn1 import parse, children, decode_oid, encode_sequence, encode_oid, encode_int, hex_of
from pem import encode_data, decode_text

der = encode_sequence([encode_oid("1.3.101.112"), encode_int(7)])
root = parse(der)
kids = children(der, root)
print(decode_oid(der, kids[0]))      # 1.3.101.112
print(encode_data("TEST", der))      # -----BEGIN TEST----- ... -----END TEST-----
```

## Design

* Sans-IO and offset based. A DER document is one `list[int]` (bytes 0..255). `read_tlv(data, pos, end)` returns a `Tlv` holding offsets, nothing is copied while walking a structure, and the `decode_*` functions take the list plus the `Tlv`. This avoids the quadratic copying a reader object per level would cost, and suits Tigr's ownership rules (the data list is only borrowed).
* Strict DER on input: definite and minimal lengths, minimal INTEGERs, BOOLEAN 0x00 or 0xFF, zero BIT STRING padding, no trailing bytes after `parse`. Single byte tags only (tag numbers above 30 are rejected; no certificate uses them).
* Errors are exceptions: `Asn1Error` (and `PemError`) carry a message in `.msg`.
* The writer is a set of `encode_*` functions returning complete encodings, composed with `encode_sequence`, `encode_set_of` (sorted as DER requires), `encode_explicit` and `encode_implicit`.
* PEM is a rule-for-rule port of Go's `encoding/pem` decoder, so it tolerates the same real-world mess (text around blocks, CRLF, trailing blanks, spaces inside base64, headers) and skips damaged candidates the same way. It works on bytes (`decode`) and on `str` (`decode_text`).

## API

`asn1`

| Area | Names |
| --- | --- |
| Reading | `read_tlv(data, pos, end) -> Tlv`, `parse(data) -> Tlv` (one element, no trailing bytes), `children(data, tlv) -> list[Tlv]`, `content`, `raw`, `expect(tlv, tag)`, `Tlv.tag/start/body/end` |
| Decoders | `decode_bool`, `decode_null`, `decode_int` (64-bit), `decode_integer_bytes`, `decode_integer_unsigned`, `integer_is_negative`, `decode_oid` (dotted text), `decode_bit_string -> BitString(data, unused, bit_length(), bit(i))`, `decode_octet_string`, `decode_string` (UTF8, Printable, IA5, Numeric, Visible, T61 as Latin-1, BMP), `decode_time` (UTCTime and GeneralizedTime to Unix seconds) |
| Writing | `encode_tlv`, `encode_length`, `encode_bool`, `encode_null`, `encode_int`, `encode_integer_unsigned`, `encode_integer_raw`, `encode_oid`, `encode_bit_string`, `encode_bit_string_from_bits`, `encode_octet_string`, `encode_utf8_string`, `encode_printable_string`, `encode_ia5_string`, `encode_bmp_string`, `encode_utc_time`, `encode_generalized_time`, `encode_time`, `encode_sequence`, `encode_set`, `encode_set_of`, `encode_explicit`, `encode_implicit`, `concat` |
| Calendar | `unix_from_civil`, `civil_from_unix`, `days_from_civil`, `days_in_month` |
| Helpers | `hex_of`, `bytes_of_hex`, `utf8_encode`, `utf8_decode` (strict), `utf16be_decode`, `latin1_decode`, `dump(data) -> str` (outline like `openssl asn1parse`), tag constants `TAG_*`, `context_tag(n, constructed)` |

`pem`

| Names | Behavior |
| --- | --- |
| `decode(data, start=0) -> Decoded(found, block, rest)` | next block of a byte list, `rest` is the offset after it |
| `decode_text(text, start=0)`, `decode_all(data)`, `decode_all_text(text)`, `decode_first_of_type(data, type)` | convenience forms |
| `Block(type, header_keys, header_values, data)` | one block; type and headers are one character per byte |
| `encode(block) -> str`, `encode_data(type, data) -> str` | 64 column lines, `Proc-Type` header first, other headers sorted |
| `base64_encode`, `base64_decode` | standard padded base64 (Go `StdEncoding` rules) |

## Differences from the originals

* Go `encoding/asn1` accepts some malformed times (numeric offsets, missing seconds) and non-zero BIT STRING padding; this package accepts only the RFC 5280 forms. Go refuses OID arcs above 2^31-1, this package reads arcs up to 2^55. See `tests/test_der_golden.tg`.
* `Tlv` offsets replace Go's reflection based `Unmarshal` and Rust `der`'s derive macros: Tigr has no reflection, so structures are read explicitly (see `tigr-x509`).

## Tests

```sh
powershell -NoProfile -ExecutionPolicy Bypass -File tests/run_tests.ps1   # needs daomai on PATH or $env:DAOMAI
```

* `tests/test_asn1.tg`: 115 known-answer and rejection checks (X.690 vectors).
* `tests/test_der_golden.tg`: 61 encoding cases and 2806 decoding cases (valid values plus mutations) with output recorded from Go 1.27.4 `encoding/asn1` (`tests/golden/gen_der.go`).
* `tests/test_pem.tg`: 1251 decode cases (hand written edge cases and 1200 seeded mutations) and 13 encode cases recorded from Go `encoding/pem` (`tests/golden/gen_pem.go`). All agree exactly.
* Result: 4254 checks, 0 failures on windows-x64 (native and `daomai run`) and linux-x64 (cross-built, run in WSL Debian).

## Performance

Native release build on Windows x64 (`tests/bench_der.tg`, a 149 KB document of 3000 records): writing 4.9 MB/s, reading and decoding 9.8 MB/s. A certificate is about 1 KB, so a parse takes roughly 0.1 ms.

## Origin

* PEM decoder and encoder: ported from Go `encoding/pem` (Go 1.27.4, BSD-3-Clause, https://go.dev, license text in `LICENSE-UPSTREAM`).
* DER reader and writer: implemented from ITU-T X.690 (DER) and RFC 5280 section 4.1. Go `encoding/asn1` and the Rust `der` crate (Apache-2.0 OR MIT, https://github.com/RustCrypto/formats) were studied for behavior and the golden vectors come from running Go; no code was copied from them.
