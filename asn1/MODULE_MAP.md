# Module map

## Capabilities

Distribution `tigr_asn1` exposes `import asn1` and `import pem`.

| Capability | Public API | Verified targets |
| --- | --- | --- |
| Read strict DER: elements as offsets, typed decoders for BOOLEAN, INTEGER, OID, BIT STRING, OCTET STRING, strings, UTCTime and GeneralizedTime | `asn1.read_tlv`, `parse`, `children`, `decode_*` | windows-x64, linux-x64 |
| Write DER | `asn1.encode_*`, `concat` | windows-x64, linux-x64 |
| Outline of a DER structure | `asn1.dump` | windows-x64, linux-x64 |
| Hex, UTF-8, UTF-16BE, Latin-1 helpers; calendar conversion | `asn1.hex_of`, `bytes_of_hex`, `utf8_*`, `unix_from_civil`, `civil_from_unix` | windows-x64, linux-x64 |
| PEM decode and encode (Go `encoding/pem` rules) | `pem.decode`, `decode_text`, `decode_all`, `encode`, `encode_data`, `Block` | windows-x64, linux-x64 |

## Source ownership

| Path | Owns |
| --- | --- |
| `asn1/_reader.tg` | `Tlv`, `read_tlv`, `children`, `decode_*`, tags, calendar |
| `asn1/_writer.tg` | `encode_*` |
| `asn1/_text.tg` | `Asn1Error`, UTF-8, UTF-16BE, Latin-1 |
| `asn1/_hex.tg` | `hex_of`, `bytes_of_hex` |
| `asn1/_dump.tg` | `dump` |
| `pem/_pem.tg` | `Block`, `Decoded`, `PemError`, decode, encode, base64 |
| `tests/golden/` | Go generators and their recorded output |

## Documentation, tests and benchmarks

Paths above are relative to the repository root.

- `asn1/docs/`: user documentation; [index](docs/README.md).
- `tests/`: run `tests/run_tests.ps1`; the benchmark is in `tests/benchmarks/`.

## Dependencies

- No dependencies on other Tigr modules.
