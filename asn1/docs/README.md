# tigr-asn1 documentation

- [Reading DER](reading.md): walking a structure and decoding values.
- [Writing DER](writing.md): building encodings.
- [Time, text and hex](helpers.md): calendar conversion, character sets, hex, `dump`.
- [PEM](pem.md): the `pem` import.
- [Errors and troubleshooting](troubleshooting.md): exceptions and why input is rejected.
- [Compatibility and verification](compatibility.md): platforms, differences from Go and Rust, origin, licences.
- [Developing the module](developers.md): design, source layout, tests, benchmark.

Both imports take and return bytes as a `list[int]` with values 0 to 255. The [module map](../MODULE_MAP.md) lists which file owns what.
