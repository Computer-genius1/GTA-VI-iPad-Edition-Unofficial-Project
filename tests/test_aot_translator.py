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
        self.assertEqual(result.words[-4:], (0x52800041, 0x72A00001, 0x0B010000, 0xD65F03C0))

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

    def test_randomized_scalar_results_match_x86_reference(self):
        import random

        def run_x86_reference(code):
            cursor = 0
            eax = 0
            while cursor < len(code):
                opcode = code[cursor]
                cursor += 1
                if opcode == 0xB8:
                    eax = int.from_bytes(code[cursor:cursor + 4], "little")
                    cursor += 4
                elif opcode in (0x05, 0x2D, 0x25, 0x0D, 0x35):
                    value = int.from_bytes(code[cursor:cursor + 4], "little")
                    cursor += 4
                    if opcode == 0x05:
                        eax = (eax + value) & 0xFFFFFFFF
                    elif opcode == 0x2D:
                        eax = (eax - value) & 0xFFFFFFFF
                    elif opcode == 0x25:
                        eax &= value
                    elif opcode == 0x0D:
                        eax |= value
                    else:
                        eax ^= value
                elif opcode == 0xC3:
                    return eax
                else:
                    raise AssertionError(f"unexpected fixture opcode {opcode:#x}")
            raise AssertionError("fixture did not return")

        def run_arm64_subset(words):
            regs = [0] * 32
            for word in words:
                masked = word & 0x7F800000
                if masked == 0x52800000:  # MOVZ Wd,imm16
                    regs[word & 31] = (word >> 5) & 0xFFFF
                elif masked == 0x72800000:  # MOVK Wd,imm16,LSL #16
                    rd = word & 31
                    regs[rd] = (regs[rd] & 0xFFFF) | (((word >> 5) & 0xFFFF) << 16)
                elif word in (0x0B010000, 0x4B010000, 0x0A010000, 0x2A010000, 0x4A010000):
                    if word == 0x0B010000:
                        regs[0] = (regs[0] + regs[1]) & 0xFFFFFFFF
                    elif word == 0x4B010000:
                        regs[0] = (regs[0] - regs[1]) & 0xFFFFFFFF
                    elif word == 0x0A010000:
                        regs[0] &= regs[1]
                    elif word == 0x2A010000:
                        regs[0] |= regs[1]
                    else:
                        regs[0] ^= regs[1]
                elif word == 0xD503201F:  # NOP
                    continue
                elif word == 0xD65F03C0:  # RET
                    return regs[0]
                else:
                    raise AssertionError(f"unexpected AArch64 word {word:#010x}")
            raise AssertionError("AArch64 fixture did not return")

        rng = random.Random(0xA07)
        for _ in range(200):
            initial = rng.getrandbits(32)
            operations = (0x05, 0x2D, 0x25, 0x0D, 0x35)
            sequence = [rng.choice(operations) for _ in range(rng.randrange(1, 7))]
            x86 = bytearray((0xB8,))
            x86.extend(initial.to_bytes(4, "little"))
            for opcode in sequence:
                x86.append(opcode)
                x86.extend(rng.getrandbits(32).to_bytes(4, "little"))
            x86.append(0xC3)

            translated = aot.translate(bytes(x86))
            self.assertEqual(run_arm64_subset(translated.words), run_x86_reference(bytes(x86)))


if __name__ == "__main__":
    unittest.main()
