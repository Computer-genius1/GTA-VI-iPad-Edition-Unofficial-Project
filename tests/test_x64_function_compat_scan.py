import struct
import tempfile
import unittest
from pathlib import Path

from tools.x64_function_compat_scan import scan, ScanError


def make_pe(function_bytes: bytes, *, end_rva: int | None = None,
            exception_size: int = 12) -> bytes:
    """Build a minimal AMD64 PE32+ with .text and one .pdata record."""
    image = bytearray(0x600)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, 0x80)
    image[0x80:0x84] = b"PE\0\0"
    coff = 0x84
    struct.pack_into("<HHIIIHH", image, coff, 0x8664, 2, 0, 0, 0, 0xF0, 0x0022)
    opt = coff + 20
    struct.pack_into("<H", image, opt, 0x20B)
    struct.pack_into("<I", image, opt + 108, 16)
    struct.pack_into("<II", image, opt + 112 + 3 * 8, 0x2000, exception_size)
    section = opt + 0xF0
    image[section:section + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", image, section + 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", image, section + 36, 0x60000020)
    section += 40
    image[section:section + 8] = b".pdata\0\0"
    struct.pack_into("<IIII", image, section + 8, 0x200, 0x2000, 0x200, 0x400)
    struct.pack_into("<I", image, section + 36, 0x40000040)
    image[0x200:0x200 + len(function_bytes)] = function_bytes
    struct.pack_into("<III", image, 0x400, 0x1000,
                     end_rva if end_rva is not None else 0x1000 + len(function_bytes),
                     0x2010)
    return bytes(image)


class FunctionCompatibilityScanTests(unittest.TestCase):
    def scan_bytes(self, payload: bytes, **kwargs):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.exe"
            path.write_bytes(payload)
            return scan(path, **kwargs)

    def test_accepts_only_supported_scalar_return_fixture(self):
        report = self.scan_bytes(make_pe(b"\xB8\x2A\x00\x00\x00\xC3"))
        self.assertEqual(report["results"]["accepted"], 1)
        self.assertEqual(report["results"].get("unsupported_or_invalid", 0), 0)

    def test_reports_unsupported_instruction_without_executing_it(self):
        report = self.scan_bytes(make_pe(b"\x56\xC3"))
        self.assertEqual(report["results"]["unsupported_or_invalid"], 1)
        self.assertEqual(report["unsupported_reason_counts"]["opcode_0x56"], 1)

    def test_skips_functions_over_configured_size_limit(self):
        report = self.scan_bytes(
            make_pe(b"\x90" * 8, end_rva=0x1008),
            max_function_size=4,
        )
        self.assertEqual(report["results"]["too_large"], 1)
        self.assertNotIn("accepted", report["results"])

    def test_rejects_unsorted_or_invalid_runtime_function_records(self):
        payload = bytearray(make_pe(b"\xB8\x00\x00\x00\x00\xC3"))
        struct.pack_into("<III", payload, 0x400, 0x1005, 0x1000, 0x2010)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.exe"
            path.write_bytes(payload)
            with self.assertRaises(ScanError):
                scan(path)


if __name__ == "__main__":
    unittest.main()
