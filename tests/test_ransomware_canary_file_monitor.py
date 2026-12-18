import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import ransomware_canary_file_monitor as m


class EntropyTests(unittest.TestCase):
    def test_empty_is_zero(self):
        self.assertEqual(m.shannon_entropy(b""), 0.0)

    def test_single_symbol_is_zero(self):
        self.assertEqual(m.shannon_entropy(b"aaaa"), 0.0)

    def test_random_like_is_high(self):
        data = bytes(range(256)) * 4
        self.assertGreater(m.shannon_entropy(data), 7.9)

    def test_text_is_low(self):
        self.assertLess(m.shannon_entropy(m.canary_content(0, ".txt")), 5.0)


class InitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_init_creates_files_and_manifest(self):
        manifest = m.init_canaries(self.dir, count=5)
        self.assertTrue(manifest.exists())
        entries = m.load_manifest(self.dir)
        self.assertEqual(len(entries), 5)
        for entry in entries:
            self.assertTrue((self.dir / entry.name).exists())

    def test_init_refuses_overwrite(self):
        m.init_canaries(self.dir, count=3)
        with self.assertRaises(FileExistsError):
            m.init_canaries(self.dir, count=3)

    def test_init_force_recreates(self):
        m.init_canaries(self.dir, count=3)
        m.init_canaries(self.dir, count=4, force=True)
        self.assertEqual(len(m.load_manifest(self.dir)), 4)

    def test_init_rejects_zero_count(self):
        with self.assertRaises(ValueError):
            m.init_canaries(self.dir, count=0)


class CheckTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        m.init_canaries(self.dir, count=10)

    def tearDown(self):
        self.tmp.cleanup()

    def test_clean_directory_scores_100(self):
        report = m.check_directory(self.dir)
        self.assertEqual(report.score, 100)
        self.assertEqual(report.verdict, "CLEAN")
        self.assertEqual(report.canaries_changed, 0)

    def test_missing_canary_detected(self):
        entries = m.load_manifest(self.dir)
        (self.dir / entries[0].name).unlink()
        report = m.check_directory(self.dir)
        self.assertEqual(report.canaries_changed, 1)
        self.assertTrue(any(f.kind == "missing" for f in report.findings))
        self.assertLess(report.score, 100)

    def test_modified_canary_detected(self):
        entries = m.load_manifest(self.dir)
        (self.dir / entries[1].name).write_bytes(b"tampered content")
        report = m.check_directory(self.dir)
        self.assertTrue(any(f.kind == "modified" for f in report.findings))

    def test_entropy_jump_detected_on_encrypted_like_content(self):
        entries = m.load_manifest(self.dir)
        (self.dir / entries[2].name).write_bytes(os.urandom(4096))
        report = m.check_directory(self.dir)
        self.assertTrue(any(f.kind == "entropy_jump" for f in report.findings))

    def test_ransom_note_detected(self):
        (self.dir / "HOW_TO_DECRYPT.txt").write_text("pay us", encoding="utf-8")
        report = m.check_directory(self.dir)
        self.assertTrue(any(f.kind == "ransom_note" for f in report.findings))

    def test_suspicious_extension_detected(self):
        (self.dir / "invoice.pdf.locked").write_bytes(b"x")
        report = m.check_directory(self.dir)
        self.assertTrue(
            any(f.kind == "suspicious_extension" for f in report.findings))

    def test_mass_encryption_verdict(self):
        entries = m.load_manifest(self.dir)
        for entry in entries[:6]:
            (self.dir / entry.name).write_bytes(os.urandom(2048))
        (self.dir / "README_RESTORE_FILES.txt").write_text("pay", encoding="utf-8")
        report = m.check_directory(self.dir)
        self.assertEqual(report.verdict, "LIKELY_ENCRYPTION_IN_PROGRESS")
        self.assertGreaterEqual(report.changed_ratio, 0.6)

    def test_check_without_manifest_raises(self):
        with tempfile.TemporaryDirectory() as other:
            with self.assertRaises(FileNotFoundError):
                m.check_directory(Path(other))

    def test_renderers(self):
        report = m.check_directory(self.dir)
        self.assertIn("CLEAN", m.render_text(report))
        parsed = json.loads(m.render_json(report))
        self.assertEqual(parsed["verdict"], "CLEAN")
        self.assertTrue(m.render_csv(report).startswith("kind,target"))


class CliTests(unittest.TestCase):
    def test_cli_init_check_and_min_score(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(m.main(["init", tmp, "--count", "4"]), 0)
            self.assertEqual(m.main(["check", tmp]), 0)
            entries = m.load_manifest(Path(tmp))
            (Path(tmp) / entries[0].name).write_bytes(os.urandom(1024))
            self.assertEqual(
                m.main(["check", tmp, "--format", "json", "--min-score", "90"]), 1)

    def test_cli_missing_manifest_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(m.main(["check", tmp]), 2)


if __name__ == "__main__":
    unittest.main()
