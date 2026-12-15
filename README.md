# tigr_asn1

ASN.1 DER reader and writer for the types X.509 and PKCS use, plus PEM encode and decode, written in Tigr with no dependencies. Tested on Windows x64 and Linux x64.

## Install

```sh
daomai install tigr_asn1
```

## Quick start

```tigr
from asn1 import parse, children, decode_oid, encode_sequence, encode_oid, encode_int
from pem import encode_data

def main() -> None:
    der: list[int] = encode_sequence([encode_oid("1.3.101.112"), encode_int(7)])
    kids = children(der, parse(der))
    print(decode_oid(der, kids[0]))    # 1.3.101.112
    print(encode_data("TEST", der))    # -----BEGIN TEST----- ... -----END TEST-----

main()
```

Data is a `list[int]` of bytes (0 to 255).

## Imports

| Import | Gives | Pages |
|---|---|---|
| `asn1` | strict DER reader and writer, OIDs, times, text helpers, `dump` | [Reading DER](asn1/docs/reading.md), [Writing DER](asn1/docs/writing.md), [Time, text and hex](asn1/docs/helpers.md) |
| `pem` | PEM decode and encode (Go `encoding/pem` rules), base64 | [PEM](asn1/docs/pem.md) |

Full index: [asn1/docs/README.md](asn1/docs/README.md). Licence: MIT or Apache-2.0 ([MIT](asn1/LICENSE-MIT), [Apache-2.0](asn1/LICENSE-APACHE)); the PEM code is ported from Go and carries its [BSD-3-Clause notice](asn1/LICENSE-UPSTREAM).
