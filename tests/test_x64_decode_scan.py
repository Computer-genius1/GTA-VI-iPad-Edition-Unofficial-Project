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

if __name__=="__main__": unittest.main()
