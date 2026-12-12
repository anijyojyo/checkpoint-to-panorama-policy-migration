"""Regression tests against an invented policy. No device or account is contacted."""

import copy
import csv
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

from cp2pan.convert import build
from cp2pan.output import preflight, render, verify

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def read(name):
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


def source_rules(layer):
    return [rule for section in layer["rulebase"] for rule in section["rulebase"]]


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.layer = read("layer.json")
        self.objects = read("objects.json")
        self.config = read("config.json")

    def plan(self):
        return build(self.layer, self.objects, self.config)

    def test_policy_keeps_uid_order_explicit_deny_and_disabled_rule(self):
        plan = self.plan()
        self.assertEqual(plan["device_group"], "dg-demo")
        rules = plan["rules"]
        self.assertEqual(
            [r["uid"] for r in rules], [r["uid"] for r in source_rules(self.layer)]
        )
        self.assertEqual([r["disabled"] for r in rules], [False, False, True, False])
        self.assertEqual(
            [r["action"] for r in rules], ["allow", "allow", "allow", "drop"]
        )
        self.assertEqual(rules[0]["from"], ["zone-demo"])
        self.assertEqual(rules[0]["to"], ["zone-demo"])
        self.assertTrue(all(r["log_end"] for r in rules))

    def test_first_rule_matches_resolved_nested_clients_and_port_group(self):
        plan = self.plan()
        names = {o["name"]: o for o in plan["objects"]}

        def values(name):
            obj = names[name]
            if obj["kind"].endswith("-group"):
                return set().union(*(values(member) for member in obj["value"]))
            return {(obj["kind"], obj["value"])}

        first = plan["rules"][0]
        source = set().union(*(values(n) for n in first["source"]))
        self.assertEqual(set(k for k, _ in source), {"ip-range", "ip-netmask"})
        self.assertEqual(len(source), 3)
        self.assertIn(("ip-netmask", "192.0.2.0/25"), source)
        self.assertIn(("ip-range", "203.0.113.20-203.0.113.25"), source)
        self.assertEqual(
            set().union(*(values(n) for n in first["service"])),
            {("tcp", "443"), ("tcp", "8443")},
        )

    def test_reject_partial_and_unsupported_matching(self):
        variants = []
        truncated = copy.deepcopy(self.layer)
        truncated["total"] += 1
        variants.append(truncated)
        unidentified = copy.deepcopy(self.layer)
        source_rules(unidentified)[0].pop("source-negate")
        variants.append(unidentified)
        for key, val in (
            ("source-negate", True),
            ("service", ["unknown-service"]),
            ("inline-layer", "unknown-layer"),
        ):
            layer = copy.deepcopy(self.layer)
            source_rules(layer)[0][key] = val
            variants.append(layer)
        for layer in variants:
            with self.subTest(rule=source_rules(layer)[0], total=layer["total"]):
                with self.assertRaises(ValueError):
                    build(layer, self.objects, self.config)

    def test_rejects_cycle_and_unsupported_source_port(self):
        cyclic = copy.deepcopy(self.objects)
        group = next(o for o in cyclic if o["name"] == "permitted-clients")
        group["members"].append(group["uid"])
        with self.assertRaises(ValueError):
            build(self.layer, cyclic, self.config)
        constrained = copy.deepcopy(self.objects)
        tcp = next(o for o in constrained if o["type"] == "service-tcp")
        tcp["source-port"] = "1234"
        with self.assertRaises(ValueError):
            build(self.layer, constrained, self.config)

    @staticmethod
    def simulated_snapshot(plan):
        document = ET.parse(EXAMPLES / "empty-panorama.xml")
        group_path = "./devices/entry/device-group"
        target = document.getroot().find(group_path)
        target.remove(target.find("entry"))
        group = ET.fromstring(render(plan))
        target.append(group)
        return document, group.find("./pre-rulebase/security/rules")

    def test_verify_identifies_changes_and_missing_rules(self):
        plan = self.plan()
        with tempfile.TemporaryDirectory() as tmp:
            xml = Path(tmp) / "after.xml"
            self.assertTrue(verify(plan, EXAMPLES / "empty-panorama.xml"))
            fresh, _ = self.simulated_snapshot(plan)
            fresh.write(xml, encoding="utf-8")
            self.assertEqual(verify(plan, xml), [])
            for mutation in (
                "order",
                "action",
                "source",
                "missing",
                "unexpected-matcher",
                "interleaved",
            ):
                doc, rules = self.simulated_snapshot(plan)
                entries = rules.findall("entry")
                if mutation == "order":
                    rules.remove(entries[-1])
                    rules.insert(0, entries[-1])
                elif mutation == "action":
                    entries[-1].find("action").text = "allow"
                elif mutation == "source":
                    entries[0].find("source/member").text = "any"
                elif mutation == "unexpected-matcher":
                    ET.SubElement(entries[0], "schedule").text = "only-at-night"
                elif mutation == "interleaved":
                    rules.insert(1, ET.Element("entry", {"name": "some-other-policy"}))
                else:
                    rules.remove(entries[1])
                doc.write(xml, encoding="utf-8")
                with self.subTest(mutation=mutation):
                    self.assertTrue(
                        verify(plan, xml), "Verifier failed to flag altered policy"
                    )

    def test_preflight_blocks_a_shared_collision_and_refuses_an_existing_block(self):
        plan = self.plan()
        self.assertEqual(preflight(plan, EXAMPLES / "empty-panorama.xml"), [])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "after.xml"
            doc, _ = self.simulated_snapshot(plan)
            doc.write(path, encoding="utf-8")
            self.assertTrue(
                preflight(plan, path), "Never assume existing generated names are free"
            )
            group = next(o for o in plan["objects"] if o["kind"] == "address-group")
            shared = doc.getroot().find("shared")
            addr = ET.SubElement(
                ET.SubElement(shared, "address"), "entry", {"name": group["name"]}
            )
            ET.SubElement(addr, "ip-netmask").text = "203.0.113.99/32"
            doc.write(path, encoding="utf-8")
            self.assertTrue(any(group["name"] in msg for msg in verify(plan, path)))

    def test_t1_preserves_identity_and_records_changes(self):
        before = self.plan()["rules"]
        after = build(read("layer-t1.json"), self.objects, self.config)["rules"]
        self.assertEqual(len(after), 5)
        self.assertEqual(
            [r["uid"] for r in before[:2]], [r["uid"] for r in after[1::-1]]
        )
        self.assertEqual(before[2]["uid"], after[2]["uid"])
        self.assertTrue(before[2]["disabled"])
        self.assertFalse(after[2]["disabled"])
        self.assertEqual(before[-1]["uid"], after[-1]["uid"])

    def test_offline_cli_build_verify_and_negative_verify(self):
        def cmd(*args):
            return subprocess.run(
                [sys.executable, "-m", "cp2pan", *map(str, args)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "baseline"
            result = cmd(
                "build",
                "--layer",
                EXAMPLES / "layer.json",
                "--objects",
                EXAMPLES / "objects.json",
                "--config",
                EXAMPLES / "config.json",
                "--out",
                folder,
            )
            self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
            plan = json.loads((folder / "plan.json").read_text(encoding="utf-8"))
            ET.parse(folder / "device-group.xml")
            audit_rows = list(
                csv.DictReader(
                    io.StringIO(
                        (folder / "rule-map.csv").read_text(encoding="utf-8-sig")
                    )
                )
            )
            self.assertEqual(len(audit_rows), len(plan["rules"]))
            doc, _ = self.simulated_snapshot(plan)
            exported = Path(tmp) / "after.xml"
            doc.write(exported, encoding="utf-8")
            check = cmd("verify", "--plan", folder / "plan.json", "--xml", exported)
            self.assertEqual(check.returncode, 0, check.stderr or check.stdout)
            fail = cmd(
                "verify",
                "--plan",
                folder / "plan.json",
                "--xml",
                EXAMPLES / "empty-panorama.xml",
            )
            self.assertNotEqual(fail.returncode, 0)
            later = Path(tmp) / "later"
            updated = cmd(
                "build",
                "--layer",
                EXAMPLES / "layer-t1.json",
                "--objects",
                EXAMPLES / "objects.json",
                "--config",
                EXAMPLES / "config.json",
                "--out",
                later,
            )
            self.assertEqual(updated.returncode, 0, updated.stderr or updated.stdout)
            delta = cmd(
                "diff", "--before", folder / "plan.json", "--after", later / "plan.json"
            )
            self.assertEqual(delta.returncode, 0, delta.stderr or delta.stdout)
            self.assertTrue(json.loads(delta.stdout))
            gate = cmd(
                "diff",
                "--before",
                folder / "plan.json",
                "--after",
                later / "plan.json",
                "--fail-on-change",
            )
            self.assertEqual(gate.returncode, 2, gate.stderr or gate.stdout)
            same = cmd(
                "diff",
                "--before",
                folder / "plan.json",
                "--after",
                folder / "plan.json",
                "--fail-on-change",
            )
            self.assertEqual(same.returncode, 0, same.stderr or same.stdout)


if __name__ == "__main__":
    unittest.main()
