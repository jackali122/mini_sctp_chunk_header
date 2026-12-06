import unittest

from mini_sctp_chunk_header import (
    ChunkHeader,
    Parameter,
    parse_chunk_header,
    build_chunk_header,
    parse_parameter,
    build_parameter,
)


class TestChunkHeader(unittest.TestCase):
    def test_parse_minimal(self):
        data = bytes([0x00, 0x01, 0x00, 0x04])
        hdr = parse_chunk_header(data)
        self.assertEqual(hdr.chunk_type, 0x00)
        self.assertEqual(hdr.flags, 0x01)
        self.assertEqual(hdr.length, 4)

    def test_parse_with_extra_bytes(self):
        data = bytes([0x03, 0x00, 0x00, 0x08, 0xDE, 0xAD, 0xBE, 0xEF])
        hdr = parse_chunk_header(data)
        self.assertEqual(hdr.chunk_type, 0x03)
        self.assertEqual(hdr.flags, 0x00)
        self.assertEqual(hdr.length, 8)

    def test_parse_too_short(self):
        with self.assertRaises(ValueError):
            parse_chunk_header(b"\x01\x02\x03")

    def test_parse_length_less_than_header(self):
        with self.assertRaises(ValueError):
            parse_chunk_header(b"\x01\x02\x00\x03")

    def test_build(self):
        hdr = ChunkHeader(0x0A, 0x02, 0x0C)
        self.assertEqual(build_chunk_header(hdr), bytes([0x0A, 0x02, 0x00, 0x0C]))

    def test_roundtrip(self):
        hdr = ChunkHeader(0xFF, 0x00, 0x1000)
        self.assertEqual(parse_chunk_header(build_chunk_header(hdr)), hdr)

    def test_constructor_bounds(self):
        with self.assertRaises(ValueError):
            ChunkHeader(256, 0, 4)
        with self.assertRaises(ValueError):
            ChunkHeader(0, -1, 4)
        with self.assertRaises(ValueError):
            ChunkHeader(0, 0, 3)
        with self.assertRaises(ValueError):
            ChunkHeader(0, 0, 0x10000)


class TestParameter(unittest.TestCase):
    def test_parse_no_padding(self):
        # length = 4, no value, no padding
        data = bytes([0x00, 0x01, 0x00, 0x04])
        param, consumed = parse_parameter(data)
        self.assertEqual(param.param_type, 0x0001)
        self.assertEqual(param.value, b"")
        self.assertEqual(consumed, 4)

    def test_parse_with_padding(self):
        # length = 5, value = 1 byte, then 3 bytes padding
        data = bytes([0x00, 0x02, 0x00, 0x05, 0xAA, 0x00, 0x00, 0x00])
        param, consumed = parse_parameter(data)
        self.assertEqual(param.param_type, 0x0002)
        self.assertEqual(param.value, b"\xAA")
        self.assertEqual(consumed, 8)

    def test_parse_truncated_value(self):
        data = bytes([0x00, 0x03, 0x00, 0x08, 0x01, 0x02])
        with self.assertRaises(ValueError):
            parse_parameter(data)

    def test_parse_truncated_padding(self):
        # length = 5, but only 5 bytes total (missing 3 padding bytes)
        data = bytes([0x00, 0x04, 0x00, 0x05, 0xAA])
        with self.assertRaises(ValueError):
            parse_parameter(data)

    def test_parse_length_less_than_header(self):
        data = bytes([0x00, 0x05, 0x00, 0x03])
        with self.assertRaises(ValueError):
            parse_parameter(data)

    def test_build_no_padding(self):
        param = Parameter(0x0001, b"")
        self.assertEqual(build_parameter(param), bytes([0x00, 0x01, 0x00, 0x04]))

    def test_build_with_padding(self):
        param = Parameter(0x0002, b"\xAA")
        self.assertEqual(
            build_parameter(param),
            bytes([0x00, 0x02, 0x00, 0x05, 0xAA, 0x00, 0x00, 0x00]),
        )

    def test_roundtrip(self):
        param = Parameter(0x1234, b"\x01\x02\x03\x04\x05")
        parsed, consumed = parse_parameter(build_parameter(param))
        self.assertEqual(parsed, param)
        self.assertEqual(consumed, 12)

    def test_build_too_long(self):
        param = Parameter(0x0001, b"\x00" * 0xFFFC)
        with self.assertRaises(ValueError):
            build_parameter(param)


if __name__ == "__main__":
    unittest.main()
