# Time, text and hex

All of these are exported by `asn1`.

## Time

`decode_time` reads UTCTime (`YYMMDDHHMMSSZ`, years 1950 to 2049) and GeneralizedTime (`YYYYMMDDHHMMSSZ`) and returns Unix seconds. Only the RFC 5280 form is accepted: seconds present, no fraction, `Z`.

| Function | Does |
|---|---|
| `unix_from_civil(year, month, day, hour, minute, second)` | UTC date to Unix seconds; impossible dates raise `Asn1Error` |
| `civil_from_unix(t)` | `[year, month, day, hour, minute, second]` |
| `days_from_civil(year, month, day)` | days since 1970-01-01; does not validate |
| `days_in_month(year, month)` | 28 to 31 |

```tigr
from asn1 import parse, decode_time, encode_time, unix_from_civil, civil_from_unix, days_in_month

def main() -> None:
    t: int = unix_from_civil(2030, 6, 15, 12, 0, 0)
    der: list[int] = encode_time(t)
    print(decode_time(der, parse(der)) == t)    # True
    print(civil_from_unix(t))                   # [2030, 6, 15, 12, 0, 0]
    print(days_in_month(2028, 2))               # 29

main()
```

## Character sets

`decode_string` handles these types:

| Type | Rule |
|---|---|
| UTF8String | strict UTF-8 (no overlong forms or surrogates) |
| PrintableString | letters, digits, space and `' ( ) + , - . / : = ?` |
| IA5String | bytes below 128 |
| NumericString | digits and space |
| VisibleString | bytes 32 to 126 |
| T61String | read as Latin-1 |
| BMPString | UTF-16BE; odd length and unpaired surrogates rejected |

The converters are also available directly: `utf8_encode`, `utf8_decode`, `utf16be_encode`, `utf16be_decode`, `latin1_decode`.

## Hex

`hex_of(data)` gives lowercase hex. `bytes_of_hex(text)` accepts either case and raises `ValueError` on odd length or a non-hex digit.

## Looking at a structure

`dump(data)` returns an outline, one line per element, indented by depth, with the tag in hex and the content length. OIDs, integers, booleans and strings are shown decoded; times are marked `time`; other primitive values show their first 32 bytes.

```tigr
from asn1 import dump, encode_sequence, encode_oid, encode_int

def main() -> None:
    print(dump(encode_sequence([encode_oid("2.5.4.3"), encode_int(7)])))

main()
```

Output:

```text
tag=0x30 len=8
  tag=0x06 len=3 oid 2.5.4.3
  tag=0x02 len=1 int 7
```
