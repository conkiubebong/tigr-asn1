# Reading DER

Reading is offset based. A DER document is one `list[int]`. Parsing returns a `Tlv` that holds offsets into that list (`tag`, `start` of the header, `body`, `end`), and the `decode_*` functions take the list plus the `Tlv`. Nothing is copied while you walk a structure.

```tigr
from asn1 import parse, children, expect, decode_oid, decode_int, decode_string, bytes_of_hex, TAG_SEQUENCE

def main() -> None:
    # SEQUENCE { OID 2.5.4.3, INTEGER 7, UTF8String "hi" }
    der: list[int] = bytes_of_hex("300c06035504030201070c026869")
    root = parse(der)
    expect(root, TAG_SEQUENCE)
    kids = children(der, root)
    print(decode_oid(der, kids[0]))       # 2.5.4.3
    print(decode_int(der, kids[1]))       # 7
    print(decode_string(der, kids[2]))    # hi

main()
```

## Walking

| Function | Does |
|---|---|
| `parse(data) -> Tlv` | exactly one element; trailing bytes are an error |
| `read_tlv(data, pos, end) -> Tlv` | one element starting at `pos`, inside `[pos, end)`; use it to read a series of elements |
| `children(data, tlv) -> list[Tlv]` | the elements inside a constructed element (SEQUENCE, SET, explicit context tag) |
| `content(data, tlv)` | copy of the content bytes |
| `raw(data, tlv)` | copy of the whole encoding, header included (for example the signed part of a certificate) |
| `expect(tlv, tag)` | raises unless the identifier byte is `tag` |

Tag constants are `TAG_BOOLEAN`, `TAG_INTEGER`, `TAG_BIT_STRING`, `TAG_OCTET_STRING`, `TAG_NULL`, `TAG_OID`, `TAG_ENUMERATED`, `TAG_UTF8_STRING`, `TAG_NUMERIC_STRING`, `TAG_PRINTABLE_STRING`, `TAG_T61_STRING`, `TAG_IA5_STRING`, `TAG_UTC_TIME`, `TAG_GENERALIZED_TIME`, `TAG_VISIBLE_STRING`, `TAG_BMP_STRING`, `TAG_SEQUENCE` (0x30) and `TAG_SET` (0x31). `context_tag(number, constructed)` gives the identifier byte of a context-specific tag, `number` 0 to 30.

There is no schema or derive mechanism: structures are read field by field.

```tigr
from asn1 import parse, children, context_tag, decode_int, raw, hex_of, bytes_of_hex

def main() -> None:
    # SEQUENCE { [0] EXPLICIT INTEGER 2, INTEGER 5 }, the start of an X.509 v3 body
    der: list[int] = bytes_of_hex("3008a003020102020105")
    kids = children(der, parse(der))
    index: int = 0
    if kids[0].tag == context_tag(0, True):
        version = children(der, kids[0])
        print(decode_int(der, version[0]))    # 2
        index = 1
    print(decode_int(der, kids[index]))       # 5
    print(hex_of(raw(der, kids[index])))      # 020105

main()
```

## Decoders

| Function | Returns |
|---|---|
| `decode_bool` | `bool`; only 0x00 and 0xFF are accepted |
| `decode_null` | nothing; raises if it is not an empty NULL |
| `decode_int` | `int`; at most 8 content bytes (signed 64-bit) |
| `decode_integer_bytes` | two's complement big-endian bytes, any size; accepts INTEGER and ENUMERATED |
| `decode_integer_unsigned` | magnitude bytes without the leading sign zero; negative values raise |
| `integer_is_negative` | the sign bit; call it on an INTEGER already checked by `decode_integer_bytes` |
| `decode_oid` | dotted text such as `"2.5.4.3"` |
| `decode_bit_string` | `BitString` with `data`, `unused`, `bit_length()`, `bit(i)` |
| `decode_octet_string` | `list[int]` |
| `decode_string` | `str`, see [character sets](helpers.md#character-sets) |
| `decode_time` | Unix seconds, see [time](helpers.md#time) |

`is_string_tag(tag)` tells whether `decode_string` handles a tag.

`BitString.bit(i)` counts from the most significant bit of the first byte and returns `False` past the end, which suits named-bit fields such as key usage.

```tigr
from asn1 import parse, decode_bit_string, decode_integer_unsigned, hex_of, bytes_of_hex

def main() -> None:
    bits: list[int] = bytes_of_hex("03020186")
    value = decode_bit_string(bits, parse(bits))
    print(value.bit_length())    # 7
    print(value.bit(0))          # True
    print(value.bit(1))          # False

    number: list[int] = bytes_of_hex("020300ffee")
    print(hex_of(decode_integer_unsigned(number, parse(number))))    # ffee

main()
```

## What is rejected

The reader is strict DER: lengths must be definite and minimal (at most 4 length bytes), INTEGERs minimal, BOOLEAN 0x00 or 0xFF, BIT STRING padding bits zero, and only single-byte tags are read (tag numbers above 30 are rejected). See [errors](troubleshooting.md).

Next: [Writing DER](writing.md).
