import unittest
import os
import tempfile
import shutil
import hashlib
from unittest.mock import patch, MagicMock

# Import backend modules
from core.utils import get_file_category, detect_magic_type, format_size
from core.log_parser import parse_log_text, infer_log_type, calculate_risk_score
from modules.cryptography.crypto import hash_string, perform_dictionary_attack
from modules.data_recovery.scanner import scan_filesystem
from modules.data_wiping.wiper import wipe_file

class TestCoreUtils(unittest.TestCase):
    def test_get_file_category(self):
        self.assertEqual(get_file_category("test.jpg"), "Images")
        self.assertEqual(get_file_category("doc.pdf"), "Documents")
        self.assertEqual(get_file_category("file.unknown"), "Other")

    def test_format_size(self):
        self.assertEqual(format_size(1024), "1.00 KB")
        self.assertEqual(format_size(1048576), "1.00 MB")

class TestLogParser(unittest.TestCase):
    def setUp(self):
        self.sample_firewall = "2025-11-01 10:00:00 SRC=192.168.1.1 DST=10.0.0.1 DPT=22 PROTO=TCP DROP"
        self.sample_web = '192.168.1.100 - - [01/Nov/2025:10:00:00 +0000] "GET /admin HTTP/1.1" 404'
        
    def test_infer_log_type(self):
        self.assertEqual(infer_log_type(self.sample_firewall), "firewall")
        self.assertEqual(infer_log_type(self.sample_web), "web")

    def test_parse_log_text(self):
        records = parse_log_text(self.sample_firewall, "firewall")
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["src_ip"], "192.168.1.1")
        self.assertEqual(records[0]["action"], "DROP")

    def test_calculate_risk_score(self):
        records = parse_log_text(self.sample_firewall, "firewall")
        risk = calculate_risk_score(records)
        self.assertEqual(risk["counts"]["HIGH"], 1) # DROP is high severity

class TestCryptography(unittest.TestCase):
    def test_hash_string(self):
        md5_hash = hash_string("admin", "MD5")
        self.assertEqual(md5_hash, hashlib.md5(b"admin").hexdigest())

    def test_dictionary_attack(self):
        target = hash_string("password", "SHA-256")
        def noop(*args, **kwargs): pass
        result = perform_dictionary_attack(target, "SHA-256", noop, noop, lambda: False)
        self.assertEqual(result, "password")

class TestDataRecovery(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.test_file = os.path.join(self.test_dir, "test.txt")
        with open(self.test_file, "w") as f:
            f.write("Hello World")

    def tearDown(self):
        shutil.rmtree(self.test_dir)

    def test_scan_filesystem(self):
        results = scan_filesystem(self.test_dir, mode="Quick Scan", progress_cb=lambda x: None, msg_cb=lambda x: None, abort_check=lambda: False)
        self.assertTrue(any(r["path"] == self.test_file for r in results))

class TestDataWiping(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.test_file = os.path.join(self.test_dir, "secret.txt")
        with open(self.test_file, "w") as f:
            f.write("CONFIDENTIAL DATA")

    def tearDown(self):
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir)

    def test_wipe_file(self):
        def noop(*args, **kwargs): pass
        success = wipe_file(self.test_file, "Single Pass (Zeros)", noop, lambda: False)
        self.assertTrue(success)
        self.assertFalse(os.path.exists(self.test_file))

if __name__ == '__main__':
    unittest.main()
