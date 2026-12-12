"""Request-level checks. Synthetic inputs only; no network or real credentials."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
import xml.etree.ElementTree as ET

from cp2pan.requests import create, ordered_objects

ROOT = Path(__file__).resolve().parents[1]


class CandidateOperations(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.w = Path(temp.name)
        self.plan = self.w / "build" / "plan.json"
        self.dest = self.w / "requests.json"
        self.snapshot = self.w / "candidate.xml"
        self.snapshot.write_bytes((ROOT / "examples/empty-panorama.xml").read_bytes())
        subprocess.run(
            [
                sys.executable,
                "-m",
                "cp2pan",
                "build",
                "--layer",
                "examples/layer.json",
                "--objects",
                "examples/objects.json",
                "--config",
                "examples/config.json",
                "--out",
                str(self.plan.parent),
            ],
            cwd=ROOT,
            check=True,
            capture_output=True,
        )

    def test_empty_manifest(self):
        result = create(self.plan, self.snapshot, self.dest, empty_rulebase=True)
        ops = [o["params"] for o in result["operations"]]
        dg = "/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='dg-demo']/"
        self.assertTrue(ops)
        for op in ops:
            self.assertEqual(set(op), {"type", "action", "xpath", "element"})
            self.assertEqual("config", op["type"])
            self.assertEqual("set", op["action"])
            self.assertTrue(op["xpath"].startswith(dg))
            self.assertIsNotNone(ET.fromstring(op["element"]).get("name"))
        self.assertEqual(
            result["input_sha256"]["candidate_snapshot"],
            sha256(self.snapshot.read_bytes()).hexdigest(),
        )
        self.assertEqual(result, json.loads(self.dest.read_text()))
        self.assertEqual(
            len(ops),
            sum(
                len(v)
                for k, v in json.loads(self.plan.read_text()).items()
                if k in ("rules", "objects")
            ),
        )
        with self.assertRaises(ValueError):
            create(self.plan, self.snapshot, self.dest, empty_rulebase=True)

    def test_anchored_moves_stable(self):
        self.snapshot.write_bytes(
            self.snapshot.read_bytes().replace(
                b"<rules/>",
                b'<rules><entry name="first"/><entry name="old-cleanup"/></rules>',
            )
        )
        result = create(self.plan, self.snapshot, self.dest, before_rule="old-cleanup")
        ops = [o["params"] for o in result["operations"]]
        state = ["first", "old-cleanup"]
        expected = [v["name"] for v in json.loads(self.plan.read_text())["rules"]]
        for op in ops:
            if op["action"] == "set" and op["xpath"].endswith("/rules"):
                state.append(ET.fromstring(op["element"]).get("name"))
            if op["action"] == "move":
                self.assertEqual({"type", "action", "where", "dst", "xpath"}, set(op))
                self.assertEqual(("before", "old-cleanup"), (op["where"], op["dst"]))
                rule = next(
                    r for r in expected if op["xpath"].endswith(f"/entry[@name='{r}']")
                )
                state.remove(rule)
                state.insert(state.index(op["dst"]), rule)
        self.assertEqual(["first"] + expected + ["old-cleanup"], state)

    def test_snapshot_or_receipt_stop(self):
        with self.assertRaises(ValueError):
            create(self.plan, self.snapshot, self.dest, before_rule="unsafe']/../")
        with self.assertRaises(ValueError):
            create(self.plan, self.snapshot, self.dest, before_rule="missing")
        self.plan.write_text(self.plan.read_text() + " ")
        with self.assertRaisesRegex(ValueError, "manifest"):
            create(self.plan, self.snapshot, self.dest, empty_rulebase=True)
        self.assertFalse(self.dest.exists())

    def test_dependency_order(self):
        leaf = {"name": "web", "kind": "tcp", "value": "443"}
        inner = {"name": "web-inner", "kind": "service-group", "value": ["web"]}
        outer = {"name": "web-outer", "kind": "service-group", "value": ["web-inner"]}
        self.assertEqual([leaf, inner, outer], ordered_objects([outer, inner, leaf]))
        with self.assertRaises(ValueError):
            ordered_objects([outer, inner])
        with self.assertRaises(ValueError):
            ordered_objects(
                [
                    outer,
                    {
                        "name": "web-inner",
                        "kind": "service-group",
                        "value": ["web-outer"],
                    },
                ]
            )
