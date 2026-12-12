"""The manifest helper lists files only; intake still validates every page."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(*args):
    return subprocess.run(
        [sys.executable, str(ROOT / "tools" / "make_manifest.py"), *map(str, args)],
        capture_output=True,
        text=True,
        check=False,
    )


class MakeManifestTests(unittest.TestCase):
    def test_layout_to_manifest_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in (
                "access/page-000500.json",
                "access/page-000000.json",
                "inventory/hosts/page-000000.json",
                "inventory/services-tcp/page-000000.json",
                "inventory/services-tcp/page-000500.json",
            ):
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text("{}", encoding="utf-8")
            (root / "inventory" / "empty-query").mkdir()
            (root / "access" / "notes.txt").write_text("ignored", encoding="utf-8")
            result = run("--export-dir", root)
            self.assertEqual(0, result.returncode, result.stderr)
            manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(
                ["access/page-000000.json", "access/page-000500.json"],
                manifest["rule_pages"],
            )
            self.assertEqual(
                [
                    ["inventory/hosts/page-000000.json"],
                    [
                        "inventory/services-tcp/page-000000.json",
                        "inventory/services-tcp/page-000500.json",
                    ],
                ],
                manifest["object_sets"],
            )
            again = run("--export-dir", root)
            self.assertEqual(2, again.returncode)
            self.assertIn("already exists", again.stderr)

    def test_missing_access_pages(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run("--export-dir", tmp)
            self.assertEqual(2, result.returncode)
            self.assertFalse((Path(tmp) / "manifest.json").exists())


if __name__ == "__main__":
    unittest.main()
