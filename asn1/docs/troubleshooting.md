# Errors and troubleshooting

Failures are exceptions with the message in `.msg`.

| Exception | From |
|---|---|
| `Asn1Error` | DER reading, writing, text and calendar conversion |
| `PemError` | `encode` (bad header key), `base64_decode`, `decode_first_of_type` |
| `ValueError` | `bytes_of_hex` |

`pem.decode`, `decode_text` and the `decode_all*` functions do not raise for damaged input: the damaged block is skipped. Check `found`, or the length of the list.

```tigr
from asn1 import parse, Asn1Error, bytes_of_hex

def main() -> None:
    try:
        parse(bytes_of_hex("020101ff"))
    except Asn1Error as e:
        print(e.msg)    # asn1: trailing data after element

main()
```

## Common rejections

| Message | Cause |
|---|---|
| `asn1: indefinite length is not allowed in DER`, `asn1: non-minimal length` | the input is BER, not DER; this module does not read BER |
| `asn1: trailing data after element` | `parse` wants exactly one element; use `read_tlv` in a loop for a series |
| `asn1: high tag numbers are not supported` | tag number above 30 |
| `asn1: length exceeds available data` | truncated input |
| `asn1: element is not constructed` | `children` on a primitive element; for DER nested inside an OCTET STRING or BIT STRING, decode it first and `parse` the result |
| `asn1: INTEGER too large for int` | use `decode_integer_bytes` or `decode_integer_unsigned` |
| `asn1: invalid UTCTime`, `asn1: invalid GeneralizedTime` | the time is not in the `...SSZ` form |
| `asn1: non-zero BIT STRING padding bits` | the producer left padding bits set |

If a PEM file is read but nothing is found, check that the `-----BEGIN` and `-----END` labels match and that each marker starts its own line.
