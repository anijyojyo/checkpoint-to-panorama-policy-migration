import json
import tempfile
import unittest
from pathlib import Path
from cp2pan.intake import assemble


class IntakeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.p = Path(self.tmp.name)

    def write(self, name, obj):
        target = self.p / name
        target.write_text(json.dumps(obj), encoding="utf-8")
        return target

    def page(self, num=1, total=1):
        return {
            "uid": "lab-layer",
            "name": "Synthetic access",
            "from": num,
            "to": num,
            "total": total,
            "rulebase": [
                {
                    "type": "access-section",
                    "uid": "s",
                    "rulebase": [
                        {"type": "access-rule", "uid": f"r{num}", "rule-number": num}
                    ],
                }
            ],
        }

    def manifest(self, rules, *sets):
        return self.write(
            "manifest.json", {"rule_pages": rules, "object_sets": list(sets)}
        )

    def test_numeric_order_and_dictionary_enrichment(self):
        basic = {"uid": "o", "type": "host", "name": "mail"}
        p = self.page(1, 2)
        p["objects-dictionary"] = [basic]
        self.write("a.json", p)
        self.write("b.json", self.page(2, 2))
        self.write(
            "details.json",
            {
                "objects": [{**basic, "ipv4-address": "192.0.2.20"}],
                "from": 1,
                "to": 1,
                "total": 1,
            },
        )
        layer, objects, receipt = assemble(
            self.manifest(["b.json", "a.json"], ["details.json"])
        )
        self.assertEqual(
            ["r1", "r2"], [s["rulebase"][0]["uid"] for s in layer["rulebase"]]
        )
        self.assertEqual("192.0.2.20", objects[0]["ipv4-address"])
        self.assertEqual(3, len(receipt["page_sha256"]))
        self.assertEqual(2, receipt["source_rule_count"])

    def test_preserves_extra_layer_attributes_for_builder_review(self):
        self.write(
            "a.json", dict(self.page(), **{"unrecognised-match-condition": "review"})
        )
        layer, _, _ = assemble(self.manifest(["a.json"]))
        self.assertEqual("review", layer["unrecognised-match-condition"])

    def test_incomplete_access_pages(self):
        self.write("a.json", self.page(1, 2))
        with self.assertRaisesRegex(ValueError, "incomplete rulebase"):
            assemble(self.manifest(["a.json"]))

    def test_overlapping_pages_and_duplicate_rule_uid(self):
        self.write("a.json", self.page(1, 2))
        self.write("b.json", self.page(1, 2))
        manifest = self.manifest(["a.json", "b.json"])
        with self.assertRaisesRegex(ValueError, "overlapping"):
            assemble(manifest)
        p = self.page(2, 2)
        p["rulebase"][0]["rulebase"][0]["uid"] = "r1"
        self.write("b.json", p)
        with self.assertRaisesRegex(ValueError, "duplicate rule UID"):
            assemble(manifest)

    def test_incomplete_object_pages_and_conflicting_uid(self):
        p = self.page()
        host = {
            "uid": "h",
            "name": "client",
            "type": "host",
            "ipv4-address": "192.0.2.12",
        }
        p["objects-dictionary"] = [host]
        self.write("a.json", p)
        obj = {
            "objects": [{**host, "ipv4-address": "192.0.2.13"}],
            "from": 1,
            "to": 1,
            "total": 2,
        }
        self.write("objects.json", obj)
        m = self.manifest(["a.json"], ["objects.json"])
        with self.assertRaisesRegex(ValueError, "incomplete objects"):
            assemble(m)
        obj["total"] = 1
        self.write("objects.json", obj)
        with self.assertRaisesRegex(ValueError, "conflicting definitions"):
            assemble(m)

    def test_mixed_layers(self):
        self.write("a.json", self.page(1, 2))
        self.write("b.json", dict(self.page(2, 2), uid="other"))
        with self.assertRaisesRegex(ValueError, "mixes access layers"):
            assemble(self.manifest(["a.json", "b.json"]))

    def test_reject_unsafe_paths_and_error_responses(self):
        with self.assertRaisesRegex(ValueError, "relative JSON paths"):
            assemble(self.manifest(["../sibling.json"]))
        self.write("a.json", {"code": "failure"})
        with self.assertRaisesRegex(ValueError, "not a successful"):
            assemble(self.manifest(["a.json"]))

    def test_repeated_json_keys_rejected(self):
        (self.p / "a.json").write_text(
            '{"rulebase":[],"rulebase":[]}', encoding="utf-8"
        )
        with self.assertRaisesRegex(ValueError, "repeated JSON field"):
            assemble(self.manifest(["a.json"]))
