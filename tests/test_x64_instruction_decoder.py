import unittest
from tools.x64_instruction_decoder import DecodeError, decode_block, decode_one

class X64DecoderTests(unittest.TestCase):
    def test_common_prologue_and_epilogue(self):
        ins=decode_block(bytes.fromhex("55 48 89 e5 48 83 ec 20 48 83 c4 20 5d c3"))
        self.assertEqual([x.size for x in ins],[1,3,4,4,1,1])
        self.assertEqual(ins[-1].category,"return")
    def test_rip_relative_load_and_call(self):
        ins=decode_block(bytes.fromhex("48 8b 05 10 00 00 00 e8 01 00 00 00"))
        self.assertEqual(ins[0].size,7); self.assertEqual(ins[1].opcode,"call_rel32")
    def test_conditional_branch_and_immediates(self):
        ins=decode_block(bytes.fromhex("75 05 0f 84 01 00 00 00 b8 78 56 34 12"))
        self.assertEqual([x.size for x in ins],[2,6,5])
    def test_sib_and_displacement(self):
        self.assertEqual(decode_one(bytes.fromhex("48 8b 44 8b 20")).size,5)
    def test_reject_unknown_and_truncated(self):
        with self.assertRaises(DecodeError): decode_one(bytes.fromhex("62"))
        with self.assertRaises(DecodeError): decode_one(bytes.fromhex("48 8b 05 01"))
    def test_setcc_and_byte_immediate_move(self):
        ins=decode_block(bytes.fromhex("0f 95 c0 b2 7f"))
        self.assertEqual([x.size for x in ins],[3,2])
    def test_vex_vzeroupper_and_vector_modrm(self):
        ins=decode_block(bytes.fromhex("c5 f8 77 c5 f9 6f c0"))
        self.assertEqual([x.size for x in ins],[3,4])
        self.assertEqual(ins[0].opcode,"vzeroupper")
    def test_atomic_bit_and_three_byte_opcode_maps(self):
        ins=decode_block(bytes.fromhex("0f b1 c1 0f 38 f0 c1 0f 3a 0f c1 01"))
        self.assertEqual([x.size for x in ins],[3,4,5])
    def test_bswap_fence_and_atomic_groups(self):
        ins=decode_block(bytes.fromhex("0f ce 0f ae f0 f0 48 0f c7 0f"))
        self.assertEqual([x.size for x in ins],[2,3,5])
    def test_shift_group_and_extrq_immediates(self):
        ins=decode_block(bytes.fromhex("0f 73 f0 04 f2 44 0f 78 cf 08 00"))
        self.assertEqual([x.size for x in ins],[4,7])
    def test_evex_vector_instruction(self):
        ins=decode_one(bytes.fromhex("62 f1 7c 48 58 c0"))
        self.assertEqual(ins.size,6)
        self.assertEqual(ins.category,"simd")
    def test_interrupt_and_moffs_immediates(self):
        ins=decode_block(bytes.fromhex("cd 03 a2 01 02 03 04 05 06 07 08"))
        self.assertEqual([x.size for x in ins],[2,9])
    def test_packed_conversion_opcode(self):
        self.assertEqual(decode_one(bytes.fromhex("f3 0f e6 c9")).size,4)
    def test_endbr64(self):
        self.assertEqual(decode_one(bytes.fromhex("f3 0f 1e fa")).opcode,"endbr64")

    def test_address_size_override_still_uses_sib(self):
        # In 64-bit mode, 67 selects 32-bit addressing; SIB remains present.
        ins=decode_one(bytes.fromhex("67 48 8b 04 25 78 56 34 12"))
        self.assertEqual(ins.size,9)

    def test_address_size_override_sib_with_displacement(self):
        ins=decode_one(bytes.fromhex("67 8b 44 8b 20"))
        self.assertEqual(ins.size,5)

    def test_legacy_prefix_after_rex_invalidates_rex(self):
        # REX must be adjacent to the opcode; the later 66 prefix wins.
        ins=decode_one(bytes.fromhex("48 66 b8 34 12"))
        self.assertEqual(ins.size,5)

    def test_evex_fp16_maps_5_and_6(self):
        map5=decode_one(bytes.fromhex("62 f5 7c 48 58 c0"))
        map6=decode_one(bytes.fromhex("62 f6 7c 48 2c c0"))
        self.assertEqual((map5.size,map6.size),(6,6))

    def test_legacy_multi_byte_nop(self):
        ins=decode_block(bytes.fromhex("0f 1f 00 0f 1f 44 00 10"))
        self.assertEqual([item.size for item in ins],[3,5])
        self.assertEqual([item.opcode for item in ins],["nop_rm","nop_rm"])

    def test_reject_invalid_legacy_one_byte_1f(self):
        with self.assertRaisesRegex(DecodeError, "unsupported opcode 0x1F"):
            decode_one(bytes.fromhex("1f 00"))

    def test_reject_nonzero_multibyte_nop_extension(self):
        with self.assertRaisesRegex(DecodeError, "invalid 0F 1F opcode extension"):
            decode_one(bytes.fromhex("0f 1f c8"))

if __name__=="__main__": unittest.main()
