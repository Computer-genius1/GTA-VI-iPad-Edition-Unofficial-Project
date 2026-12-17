import unittest
from tools.x64_decode_scan import scan_bytes

class X64DecodeScanTests(unittest.TestCase):
    def test_complete_common_function(self):
        r=scan_bytes(bytes.fromhex("55 48 89 e5 48 83 ec 20 48 83 c4 20 5d c3"))
        self.assertTrue(r["complete"])
        self.assertEqual(r["instruction_count"],6)
    def test_reports_first_unsupported_offset(self):
        r=scan_bytes(bytes.fromhex("90 90 62"))
        self.assertFalse(r["complete"])
        self.assertEqual(r["first_unsupported_offset"],2)
    def test_vex_sequence_is_counted(self):
        r=scan_bytes(bytes.fromhex("c5 f8 77 c5 f9 6f c0"))
        self.assertTrue(r["complete"])
        self.assertEqual(r["instruction_count"],2)

    def test_reachable_scan_skips_embedded_jump_table_bytes(self):
        from tools.x64_decode_scan import scan_reachable_bytes
        # JMP over an embedded byte sequence that is not executable code.
        r=scan_reachable_bytes(bytes.fromhex("eb 01 62 c3"))
        self.assertTrue(r["complete"])
        self.assertEqual(r["instruction_count"],2)
        self.assertEqual(r["unreachable_bytes"],1)

    def test_reachable_scan_follows_conditional_target_and_fallthrough(self):
        from tools.x64_decode_scan import scan_reachable_bytes
        # JZ to RET; fall-through is NOP then RET.
        r=scan_reachable_bytes(bytes.fromhex("74 02 90 c3 c3"))
        self.assertTrue(r["complete"])
        self.assertEqual(r["instruction_count"],4)

    def test_reachable_scan_rejects_branch_into_instruction_immediate(self):
        from tools.x64_decode_scan import scan_reachable_bytes
        # The taken branch lands inside MOV EAX,imm32 rather than at a boundary.
        r=scan_reachable_bytes(bytes.fromhex("74 01 b8 90 90 90 c3"))
        self.assertFalse(r["complete"])
        self.assertIn("overlaps instruction", r["error"])

    def test_reachable_scan_records_external_conditional_branch(self):
        from tools.x64_decode_scan import scan_reachable_bytes
        # JZ target is beyond this function; the fall-through RET is still scanned.
        r=scan_reachable_bytes(bytes.fromhex("74 7f c3"))
        self.assertTrue(r["complete"])
        self.assertEqual(r["external_branch_targets"], ["0x81"])
        self.assertEqual(r["external_branch_target_count"], 1)
        self.assertEqual(r["instruction_count"], 2)

    def test_reachable_scan_records_direct_call_without_following_callee(self):
        from tools.x64_decode_scan import scan_reachable_bytes
        # CALL target is a second in-function block; only the caller fall-through is scanned.
        r=scan_reachable_bytes(bytes.fromhex("e8 01 00 00 00 c3 c3"))
        self.assertTrue(r["complete"])
        self.assertEqual(r["direct_call_targets"], ["0x6"])
        self.assertEqual(r["direct_call_target_count"], 1)
        self.assertEqual(r["instruction_count"], 2)

    def test_reachable_scan_records_external_direct_call(self):
        from tools.x64_decode_scan import scan_reachable_bytes
        r=scan_reachable_bytes(bytes.fromhex("e8 01 00 00 00 c3"))
        self.assertTrue(r["complete"])
        self.assertEqual(r["external_call_targets"], ["0x6"])
        self.assertEqual(r["external_call_target_count"], 1)

    def test_reachable_scan_counts_each_instruction_byte_once(self):
        from tools.x64_decode_scan import scan_reachable_bytes
        r=scan_reachable_bytes(bytes.fromhex("74 02 90 c3 c3"))
        self.assertTrue(r["complete"])
        self.assertEqual(r["decoded_bytes"], 5)
        self.assertEqual(r["unreachable_bytes"], 0)

if __name__=="__main__": unittest.main()
