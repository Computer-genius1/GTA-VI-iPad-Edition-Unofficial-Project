import struct
import tempfile
import unittest
from pathlib import Path

from tools.inspect_pe import PEFormatError, inspect_pe


def make_test_pe() -> bytes:
    data = bytearray(0x400)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    coff = 0x84
    struct.pack_into("<HHIIIHH", data, coff, 0x8664, 1, 0x12345678, 0, 0, 0xF0, 0x22)
    optional = coff + 20
    struct.pack_into("<H", data, optional, 0x20B)
    struct.pack_into("<I", data, optional + 16, 0x1010)
    struct.pack_into("<Q", data, optional + 24, 0x140000000)
    struct.pack_into("<I", data, optional + 56, 0x2000)
    struct.pack_into("<I", data, optional + 60, 0x200)
    struct.pack_into("<H", data, optional + 68, 2)
    struct.pack_into("<I", data, optional + 108, 16)
    struct.pack_into("<II", data, optional + 112 + 8, 0x1040, 40)
    section = optional + 0xF0
    data[section:section + 8] = b".rdata\0\0"
    struct.pack_into("<IIII", data, section + 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", data, section + 36, 0x40000040)
    # Import descriptor at RVA 0x1040 -> file offset 0x240.
    struct.pack_into("<IIIII", data, 0x240, 0, 0, 0, 0x1080, 0)
    # Null import descriptor follows at 0x254.
    data[0x280:0x28C] = b"kernel32.dll\0"
    return bytes(data)


class InspectPETests(unittest.TestCase):
    def test_reads_pe32_plus_headers_and_imports(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "fixture.exe"
            path.write_bytes(make_test_pe())
            result = inspect_pe(path)
        self.assertEqual(result["format"], "PE32+")
        self.assertEqual(result["architecture"], "x86-64")
        self.assertEqual(result["imports"], ["kernel32.dll"])
        self.assertEqual(result["sections"][0]["name"], ".rdata")
        self.assertEqual(len(result["sha256"]), 64)

    def test_rejects_non_pe_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "not-pe.exe"
            path.write_bytes(b"not a PE file")
            with self.assertRaises(PEFormatError):
                inspect_pe(path)

    def test_rejects_pe32_not_pe32_plus(self):
        data = bytearray(make_test_pe())
        struct.pack_into("<H", data, 0x98, 0x10B)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "pe32.exe"
            path.write_bytes(data)
            with self.assertRaises(PEFormatError):
                inspect_pe(path)


if __name__ == "__main__":
    unittest.main()
