"""SCTP chunk header and parameter TLV parsing/building.

This module implements the wire format described in RFC 4960 sections 3.1 and 3.2.
All multi-byte integers are big-endian (network byte order).
"""

import struct
from typing import List, Tuple


class ChunkHeader:
    """A parsed SCTP chunk header.

    Attributes:
        chunk_type: 8-bit chunk type.
        flags: 8-bit flags.
        length: 16-bit length including the header, in bytes.
    """

    __slots__ = ("chunk_type", "flags", "length")

    def __init__(self, chunk_type: int, flags: int, length: int) -> None:
        if not 0 <= chunk_type <= 0xFF:
            raise ValueError("chunk_type must be in range 0..255")
        if not 0 <= flags <= 0xFF:
            raise ValueError("flags must be in range 0..255")
        if not 4 <= length <= 0xFFFF:
            raise ValueError("length must be in range 4..65535")
        self.chunk_type = chunk_type
        self.flags = flags
        self.length = length

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ChunkHeader):
            return NotImplemented
        return (
            self.chunk_type == other.chunk_type
            and self.flags == other.flags
            and self.length == other.length
        )

    def __repr__(self) -> str:
        return (
            f"ChunkHeader(chunk_type={self.chunk_type}, "
            f"flags={self.flags}, length={self.length})"
        )


def parse_chunk_header(data: bytes) -> ChunkHeader:
    """Parse the first 4 bytes of *data* as an SCTP chunk header.

    Raises ValueError if fewer than 4 bytes are available or if the length
    field is smaller than the mandatory 4-byte header.
    """
    if len(data) < 4:
        raise ValueError("need at least 4 bytes for a chunk header")
    chunk_type, flags, length = struct.unpack(">BBH", data[:4])
    if length < 4:
        raise ValueError("chunk length must be at least 4")
    return ChunkHeader(chunk_type, flags, length)


def build_chunk_header(header: ChunkHeader) -> bytes:
    """Serialise *header* to its 4-byte wire representation."""
    return struct.pack(">BBH", header.chunk_type, header.flags, header.length)


class Parameter:
    """A parsed SCTP parameter TLV.

    The value is stored exactly as it appeared on the wire, including any
    padding bytes that were present. Padding is not stripped because SCTP
    padding is defined as zero bytes but some peers send non-zero padding;
    preserving it allows callers to inspect or reproduce the original bytes.

    Attributes:
        param_type: 16-bit parameter type.
        value: parameter value bytes (may include padding).
    """

    __slots__ = ("param_type", "value")

    def __init__(self, param_type: int, value: bytes) -> None:
        if not 0 <= param_type <= 0xFFFF:
            raise ValueError("param_type must be in range 0..65535")
        self.param_type = param_type
        self.value = value

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Parameter):
            return NotImplemented
        return self.param_type == other.param_type and self.value == other.value

    def __repr__(self) -> str:
        return f"Parameter(param_type={self.param_type}, value={self.value!r})"


def parse_parameter(data: bytes) -> Tuple[Parameter, int]:
    """Parse one parameter TLV from the start of *data*.

    Returns (parameter, total_length) where total_length is the number of bytes
    consumed from *data*, including the 4-byte TLV header and any padding to a
    4-byte boundary.

    Raises ValueError if *data* is too short for the TLV header or if the
    declared length is smaller than the header size.
    """
    if len(data) < 4:
        raise ValueError("need at least 4 bytes for a parameter TLV")
    param_type, length = struct.unpack(">HH", data[:4])
    if length < 4:
        raise ValueError("parameter length must be at least 4")
    if len(data) < length:
        raise ValueError("parameter value truncated")
    value = data[4:length]
    consumed = (length + 3) & ~3
    if len(data) < consumed:
        raise ValueError("parameter padding truncated")
    return Parameter(param_type, value), consumed


def build_parameter(param: Parameter) -> bytes:
    """Serialise *param* to its wire representation, adding zero padding.

    The length field is the unpadded length (4 + len(value)). Padding to a
    4-byte boundary is appended as zero bytes.
    """
    length = 4 + len(param.value)
    if length > 0xFFFF:
        raise ValueError("parameter length exceeds 65535 bytes")
    raw = struct.pack(">HH", param.param_type, length) + param.value
    pad = (-length) % 4
    return raw + b"\x00" * pad
