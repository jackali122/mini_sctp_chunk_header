# mini_sctp_chunk_header

Parses and constructs SCTP chunk headers and parameter TLVs from raw bytes.

## Usage

```python
from mini_sctp_chunk_header import (
    ChunkHeader,
    Parameter,
    parse_chunk_header,
    build_chunk_header,
    parse_parameter,
    build_parameter,
)

# Chunk header round-trip
raw = bytes([0x00, 0x01, 0x00, 0x04])
hdr = parse_chunk_header(raw)
assert hdr.chunk_type == 0x00
assert hdr.flags == 0x01
assert hdr.length == 4
assert build_chunk_header(hdr) == raw

# Parameter TLV with padding
param = Parameter(0x0002, b"\xAA")
wire = build_parameter(param)
assert wire == bytes([0x00, 0x02, 0x00, 0x05, 0xAA, 0x00, 0x00, 0x00])
parsed, consumed = parse_parameter(wire)
assert parsed == param
assert consumed == 8
```

## Why this exists

SCTP chunk and parameter headers are small fixed-layout structures, but the
wire format has two easy-to-miss details: the length field in a parameter TLV
does *not* include padding, and padding is required to align the next TLV to a
4-byte boundary. Libraries that conflate these produce subtly wrong output.
This package keeps the two lengths separate and exposes the raw value bytes so
callers can decide whether to strip padding.

The trade-off: `parse_parameter` returns the value exactly as it appeared on
the wire, including any padding bytes. It does not strip them. This means a
caller who wants the logical value must slice it themselves, but it also means
non-zero padding (which some peers send) is preserved rather than silently
discarded. `build_parameter` always emits zero padding and sets the length
field to the unpadded length.

## Edge case

If you call `parse_parameter` on data that contains a TLV whose declared
length is not a multiple of 4, the function returns the unpadded value and
the *padded* consumed length. The padding bytes are not validated to be zero.
