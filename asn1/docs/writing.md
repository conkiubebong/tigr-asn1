# Writing DER

Every `encode_*` function returns one complete encoding (header and content) as a `list[int]`. Compose structures by passing encodings to `encode_sequence`, `encode_set_of`, `encode_explicit` and `encode_implicit`.

```tigr
from asn1 import encode_sequence, encode_set_of, encode_explicit, encode_int, encode_oid, encode_utf8_string, encode_null, hex_of

def main() -> None:
    name = encode_set_of([encode_sequence([encode_oid("2.5.4.3"), encode_utf8_string("Tigr")])])
    algorithm = encode_sequence([encode_oid("1.2.840.113549.1.1.11"), encode_null()])
    doc = encode_sequence([encode_explicit(0, encode_int(2)), algorithm, name])
    print(hex_of(doc))

main()
```

## Functions

| Value | Function |
|---|---|
| BOOLEAN, NULL | `encode_bool(v)`, `encode_null()` |
| INTEGER | `encode_int(v)` (signed 64-bit), `encode_integer_unsigned(magnitude)` (drops leading zeros, adds the sign zero when needed), `encode_integer_raw(twos_complement)` (rejects empty or non-minimal input) |
| OBJECT IDENTIFIER | `encode_oid("1.2.840...")`: at least two arcs, first 0 to 2, second 0 to 39 when the first is 0 or 1; each arc at most 15 digits |
| BIT STRING | `encode_bit_string(data, unused)` (padding bits must be zero), `encode_bit_string_from_bits(bits)` (named-bit list, trailing zero bits removed) |
| OCTET STRING | `encode_octet_string(data)` |
| Strings | `encode_utf8_string`, `encode_printable_string`, `encode_ia5_string`, `encode_bmp_string` |
| Times | `encode_time(t)` (UTCTime for years 1950 to 2049, otherwise GeneralizedTime), `encode_utc_time(t)`, `encode_generalized_time(t)` (years 0 to 9999); `t` is Unix seconds |
| Structures | `encode_sequence(parts)`, `encode_set(parts)` (keeps your order), `encode_set_of(parts)` (sorted as DER requires) |
| Context tags | `encode_explicit(number, inner)`, `encode_implicit(number, constructed, body)` |
| Low level | `encode_tlv(tag, body)`, `encode_length(n)`, `concat(parts)` |

`is_printable_text(text)` says whether `encode_printable_string` will accept a string.

`encode_implicit` takes the content bytes, not a complete encoding: pass the `body` of the value you are re-tagging.

The `number` of `encode_explicit` and `encode_implicit`, and the arguments of `encode_tlv`, are not validated. Keep tag numbers in 0 to 30 and bytes in 0 to 255.

```tigr
from asn1 import encode_implicit, encode_bit_string_from_bits, encode_integer_unsigned, encode_time, hex_of

def main() -> None:
    # [2] IMPLICIT IA5String, as in a subjectAltName dNSName
    print(hex_of(encode_implicit(2, False, [97, 46, 105, 111])))      # 8204612e696f
    print(hex_of(encode_bit_string_from_bits([True, False, True])))   # 030205a0
    print(hex_of(encode_integer_unsigned([0, 0, 200])))               # 020200c8
    print(hex_of(encode_time(0)))                                     # 170d3730303130313030303030305a

main()
```

Next: [PEM](pem.md) to wrap the result for a file.
