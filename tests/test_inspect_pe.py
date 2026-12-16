import struct
import tempfile
import unittest
from pathlib import Path

from tools.inspect_pe import PEFormatError, extract_runtime_function, inspect_pe
from tools.pe_aot_pipeline import translate_pe_function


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


def make_runtime_pe() -> bytes:
    data = bytearray(0x800)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    coff = 0x84
    struct.pack_into("<HHIIIHH", data, coff, 0x8664, 2, 0x12345678, 0, 0, 0xF0, 0x22)
    optional = coff + 20
    struct.pack_into("<H", data, optional, 0x20B)
    struct.pack_into("<I", data, optional + 56, 0x3000)
    struct.pack_into("<I", data, optional + 60, 0x200)
    struct.pack_into("<I", data, optional + 108, 16)
    struct.pack_into("<II", data, optional + 112 + 3 * 8, 0x2000, 12)
    section = optional + 0xF0
    data[section:section + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", data, section + 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", data, section + 36, 0x60000020)
    section += 40
    data[section:section + 8] = b".pdata\0\0"
    struct.pack_into("<IIII", data, section + 8, 0x200, 0x2000, 0x200, 0x400)
    struct.pack_into("<I", data, section + 36, 0x40000040)
    struct.pack_into("<III", data, 0x400, 0x1010, 0x101C, 0x2010)
    data[0x410:0x414] = bytes.fromhex("01 00 00 00")
    data[0x210:0x21C] = bytes.fromhex("B8 78 56 34 12 05 02 00 00 00 90 C3")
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


    def test_extracts_runtime_function_by_pdata_range(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "runtime.exe"
            path.write_bytes(make_runtime_pe())
            result = extract_runtime_function(path, 0x1012)
        self.assertEqual(result["begin_rva"], "0x1010")
        self.assertEqual(result["end_rva"], "0x101c")
        self.assertEqual(result["unwind_info_rva"], "0x2010")
        self.assertEqual(result["size"], 12)
        self.assertEqual(result["code"], bytes.fromhex("B8 78 56 34 12 05 02 00 00 00 90 C3"))

    def test_rejects_rva_outside_runtime_function(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "runtime.exe"
            path.write_bytes(make_runtime_pe())
            with self.assertRaisesRegex(PEFormatError, "No .pdata"):
                extract_runtime_function(path, 0x1030)

    def test_rejects_non_executable_runtime_function_range(self):
        data = bytearray(make_runtime_pe())
        struct.pack_into("<I", data, 0x188 + 36, 0x40000040)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "runtime.exe"
            path.write_bytes(data)
            with self.assertRaisesRegex(PEFormatError, "not in an executable"):
                extract_runtime_function(path, 0x1012)


    def test_enforces_function_extraction_size_limit(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "runtime.exe"
            path.write_bytes(make_runtime_pe())
            with self.assertRaisesRegex(PEFormatError, "exceeds the 8-byte extraction limit"):
                extract_runtime_function(path, 0x1010, max_function_size=8)


    def test_pe_function_pipeline_translates_extracted_code(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "runtime.exe"
            path.write_bytes(make_runtime_pe())
            result = translate_pe_function(path, 0x1012)
        self.assertEqual(result["begin_rva"], "0x1010")
        self.assertEqual(result["translated_words"], [
            "0x528ACF00", "0x72A24680", "0x52800041",
            "0x72A00001", "0x0B010000", "0xD503201F", "0xD65F03C0",
        ])
        self.assertEqual(result["translated_size"], 28)
        self.assertEqual(
            result["source_map"],
            [
                {"x64_offset": 0, "arm64_offset": 0},
                {"x64_offset": 0, "arm64_offset": 4},
                {"x64_offset": 5, "arm64_offset": 8},
                {"x64_offset": 5, "arm64_offset": 12},
                {"x64_offset": 5, "arm64_offset": 16},
                {"x64_offset": 10, "arm64_offset": 20},
                {"x64_offset": 11, "arm64_offset": 24},
            ],
        )
        self.assertEqual(len(result["translated_sha256"]), 64)


if __name__ == "__main__":
    unittest.main()
