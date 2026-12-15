import importlib.util
from pathlib import Path
import unittest
import sys

MODULE_PATH = Path(__file__).resolve().parents[1] / "tools" / "x64_to_arm64_aot.py"
SPEC = importlib.util.spec_from_file_location("x64_to_arm64_aot", MODULE_PATH)
aot = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = aot
assert SPEC.loader is not None
SPEC.loader.exec_module(aot)


class AOTTranslatorTests(unittest.TestCase):
    def test_mov_immediate_then_return(self):
        result = aot.translate(bytes.fromhex("B8 78 56 34 12 C3"))
        self.assertEqual(
            result.words,
            (0x528ACF00, 0x72A24680, 0xD65F03C0),
        )
        self.assertEqual(result.machine_code, b"".join(x.to_bytes(4, "little") for x in result.words))

    def test_add_immediate_uses_scratch_register(self):
        result = aot.translate(bytes.fromhex("B8 01 00 00 00 05 02 00 00 00 C3"))
        self.assertEqual(result.words[-4:], (0x52800021, 0x72A00001, 0x0B010000, 0xD65F03C0))

    def test_xor_zero_return(self):
        result = aot.translate(bytes.fromhex("31 C0 C3"))
        self.assertEqual(result.words, (0x52800000, 0xD65F03C0))

    def test_nop_is_preserved(self):
        result = aot.translate(bytes.fromhex("B8 00 00 00 00 90 C3"))
        self.assertEqual(result.words[-2:], (0xD503201F, 0xD65F03C0))

    def test_rejects_unknown_opcode_with_offset(self):
        with self.assertRaisesRegex(aot.TranslationError, r"0xFF at \+0x0"):
            aot.translate(bytes.fromhex("FF C3"))

    def test_rejects_truncated_immediate(self):
        with self.assertRaisesRegex(aot.TranslationError, "truncated MOV"):
            aot.translate(bytes.fromhex("B8 01 02"))

    def test_rejects_add_before_definition(self):
        with self.assertRaisesRegex(aot.TranslationError, "ADD before"):
            aot.translate(bytes.fromhex("05 01 00 00 00 C3"))

    def test_rejects_missing_return(self):
        with self.assertRaisesRegex(aot.TranslationError, "no terminal RET"):
            aot.translate(bytes.fromhex("B8 01 00 00 00"))

    def test_rejects_bytes_after_return(self):
        with self.assertRaisesRegex(aot.TranslationError, "bytes after RET"):
            aot.translate(bytes.fromhex("B8 01 00 00 00 C3 90"))

    def test_rejects_empty_and_oversized_inputs(self):
        with self.assertRaisesRegex(aot.TranslationError, "empty"):
            aot.translate(b"")
        with self.assertRaisesRegex(aot.TranslationError, "4096"):
            aot.translate(b"\x90" * 4097)


if __name__ == "__main__":
    unittest.main()
