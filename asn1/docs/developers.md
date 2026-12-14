# Developing the module

## Design

- Sans-IO and offset based. `read_tlv` returns a `Tlv` of offsets and the decoders take the list plus the `Tlv`. This avoids the quadratic copying that a reader object per nesting level would cost, and suits Tigr's ownership rules (the data list is only borrowed).
- Strict DER on input.
- The writer is a set of functions that each return a complete encoding.
- PEM is a rule-for-rule port of Go's decoder, so it tolerates the same real-world input and skips damaged candidates the same way. It works on bytes (`decode`) and on `str` (`decode_text`).

Which file owns what is listed in the [module map](../MODULE_MAP.md).

## Tests

Run from the repository root. `daomai` must be on `PATH` or named in `$env:DAOMAI`.

```sh
powershell -NoProfile -ExecutionPolicy Bypass -File tests/run_tests.ps1
```

| File | Covers |
|---|---|
| `tests/test_asn1.tg` | DER known answers and rejections |
| `tests/test_der_golden.tg` | DER against Go, data from `tests/golden/gen_der.go` |
| `tests/test_pem.tg` | PEM against Go, data from `tests/golden/gen_pem.go` |

Regenerate the golden data with `go run tests/golden/gen_der.go tests/golden` and `go run tests/golden/gen_pem.go tests/golden`.

## Benchmark

```sh
daomai build tests/benchmarks/bench_der.tg --path . --release -o bench_der.exe
```

It writes and then reads a 149 KB document of 3000 records. Native release builds on Windows x64 have measured about 4 to 5 MB/s writing and 8.5 to 10 MB/s reading and decoding. A certificate is about 1 KB, so parsing one takes roughly 0.1 ms.
