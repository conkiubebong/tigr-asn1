# PEM

`import pem` encodes and decodes PEM (RFC 7468 and the older RFC 1421 header form). The decoder follows Go's `encoding/pem` `Decode` rule for rule: it tolerates text before and between blocks, `\r\n` line ends, trailing blanks, spaces and tabs inside the base64 body and `Key: Value` headers, and it skips a damaged candidate and continues with the next one.

## Encode and decode

```tigr
from pem import encode_data, decode_text, decode_first_of_type, decode_all_text

def main() -> None:
    text: str = "a note\n" + encode_data("CERTIFICATE", [48, 3, 2, 1, 7]) + encode_data("PRIVATE KEY", [1, 2, 3])

    first = decode_text(text)
    print(first.found)                  # True
    print(first.block.type)             # CERTIFICATE
    print(first.block.data)             # [48, 3, 2, 1, 7]
    second = decode_text(text, first.rest)
    print(second.block.type)            # PRIVATE KEY

    print(len(decode_all_text(text)))   # 2
    data: list[int] = []
    for i in range(len(text)):
        data.append(ord(text[i]))
    print(decode_first_of_type(data, "PRIVATE KEY"))    # [1, 2, 3]

main()
```

| Function | Does |
|---|---|
| `decode(data, start=0) -> Decoded` | next block in a byte list |
| `decode_text(text, start=0) -> Decoded` | same for a `str`; offsets count characters |
| `decode_all(data)`, `decode_all_text(text)` | every block, in order |
| `decode_first_of_type(data, type)` | bytes of the first block with that label; raises `PemError` if there is none |
| `encode(block) -> str` | 64-column base64, LF line ends |
| `encode_data(type, data) -> str` | `encode` without headers |

`Decoded` has `found`, `block` and `rest` (where the unread remainder begins). When nothing is found, `found` is `False`, the block is empty and `rest` is the offset you passed in.

A `Block` has `type`, `header_keys`, `header_values` (parallel lists, file order) and `data`. Type and header text are read one character per byte. A header key repeated in the input keeps its last value.

## Headers

`encode` writes the `Proc-Type` header first and the others sorted by key. A key containing a colon raises `PemError`. Keys in a `Block` you build yourself must be unique: a repeated key is written more than once per occurrence.

```tigr
from pem import Block, encode

def main() -> None:
    block = Block("RSA PRIVATE KEY", ["DEK-Info", "Proc-Type"], ["AES-128-CBC,00", "4,ENCRYPTED"], [1, 2, 3])
    print(encode(block))

main()
```

Output:

```text
-----BEGIN RSA PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: AES-128-CBC,00

AQID
-----END RSA PRIVATE KEY-----
```

The module reads and writes the headers only; it does not encrypt or decrypt the data.

## Base64

`base64_encode(data)` and `base64_decode(text)` use the standard padded alphabet. Decoding ignores CR and LF and raises `PemError` for anything else outside the rules of Go's `StdEncoding`.

```tigr
from pem import base64_encode, base64_decode

def main() -> None:
    print(base64_encode([104, 105]))    # aGk=
    print(base64_decode("aGk="))        # [104, 105]

main()
```
