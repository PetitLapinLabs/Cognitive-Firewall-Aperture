"""Run directly with the same isolated interpreter as replay.py."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.append(str(Path(__file__).resolve().parent))
import replay


class Pilot(unittest.TestCase):
    def test_checker_pin(self):
        with patch.object(replay, "CHECKER", "0" * 64):
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                replay.replay()

    def tamper(self, target):
        read = Path.read_bytes

        def changed(path):
            return read(path) + (b" " if path == target else b"")

        with patch.object(Path, "read_bytes", changed):
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                replay.inventory()

    def test_manifest_bytes(self):
        self.tamper(replay.CORPUS / "manifest.json")

    def test_member_bytes(self):
        self.tamper(replay.CORPUS / "01-allow/expected.json")

    def test_extra(self):
        extra = replay.CORPUS / "unexpected"
        with patch.object(Path, "iterdir", return_value=[extra]), patch.object(
                Path, "lstat", return_value=replay.SOURCE.lstat()):
            with self.assertRaisesRegex(ValueError, "unexpected member"):
                replay.inventory()

    def test_guard(self):
        for event in ("socket.connect", "subprocess.Popen", "os.system"):
            with self.assertRaises(PermissionError):
                sys.audit(event)

    def test_replay(self):
        self.assertTrue(replay.replay())


if __name__ == "__main__":
    replay.prepare()
    unittest.main(argv=[sys.argv[0]], verbosity=2)
