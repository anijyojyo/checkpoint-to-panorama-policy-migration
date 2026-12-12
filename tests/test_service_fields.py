"""Full-detail service exports: newer fields, protocol handlers and group order.

Real management exports carry more service fields than the hand-written
example. Each test starts from the bundled synthetic policy and adds only the
field under test.
"""

import copy
import json
import tempfile
import unittest
from pathlib import Path

from cp2pan.convert import build
from cp2pan.intake import assemble

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def read(name):
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


class ServiceFieldTests(unittest.TestCase):
    def setUp(self):
        self.layer = read("layer.json")
        self.objects = read("objects.json")
        self.config = read("config.json")
        self.tcp = next(o for o in self.objects if o["type"] == "service-tcp")

    def compile(self):
        return build(copy.deepcopy(self.layer), self.objects, self.config)

    def service_entry(self, plan):
        return next(o for o in plan["objects"] if o["uid"] == self.tcp["uid"])

    def test_default_valued_r81_fields_are_accepted(self):
        for obj in self.objects:
            if obj["type"] in ("service-tcp", "service-udp"):
                obj.update(
                    {
                        "enable-tcp-resource": False,
                        "use-delayed-sync": False,
                        "delayed-sync-value": 30,
                    }
                )
        plan = self.compile()
        self.assertEqual(
            ("tcp", self.tcp["port"]),
            tuple(self.service_entry(plan)[k] for k in ("kind", "value")),
        )

    def test_ui_permission_metadata_is_ignored(self):
        # Newer releases add the administrator's UI permissions to every object.
        actions = {"edit": "true", "delete": "true", "clone": "true"}
        for obj in self.objects:
            obj["available-actions"] = dict(actions)
        self.compile()

    def test_non_default_r81_fields_stop(self):
        for field in ("enable-tcp-resource", "use-delayed-sync"):
            with self.subTest(field=field):
                objects = copy.deepcopy(self.objects)
                next(o for o in objects if o["uid"] == self.tcp["uid"])[field] = True
                with self.assertRaisesRegex(ValueError, field):
                    build(copy.deepcopy(self.layer), objects, self.config)

    def test_override_requires_effective_details(self):
        self.tcp["override-default-settings"] = True
        with self.assertRaisesRegex(ValueError, "effective full-detail"):
            self.compile()
        self.tcp.update({
            "match-by-protocol-signature": False,
            "keep-connections-open-after-policy-installation": False,
            "match-for-any": True, "use-default-session-timeout": True,
            "sync-connections-on-cluster": True,
            "aggressive-aging": {"use-default-timeout": True, "enable": True},
        })
        self.assertEqual("tcp", self.service_entry(self.compile())["kind"])
        self.tcp["use-default-session-timeout"] = False
        with self.assertRaisesRegex(ValueError, "source service behaviour"):
            self.compile()
        self.tcp["use-default-session-timeout"] = True
        self.tcp["override-default-settings"] = "yes"
        with self.assertRaisesRegex(ValueError, "override-default-settings"):
            self.compile()

    def test_protocol_handler_requires_an_explicit_review_decision(self):
        self.tcp["protocol"] = "ENC-HTTP"
        with self.assertRaisesRegex(ValueError, "accepted_service_protocols"):
            self.compile()
        self.config["accepted_service_protocols"] = ["HTTP"]
        with self.assertRaisesRegex(ValueError, "ENC-HTTP"):
            self.compile()
        self.config["accepted_service_protocols"] = ["HTTP", "ENC-HTTP"]
        entry = self.service_entry(self.compile())
        # Still an explicit port: the handler is never turned into an App-ID.
        self.assertEqual(("tcp", self.tcp["port"]), (entry["kind"], entry["value"]))

    def test_empty_protocol_is_no_handler(self):
        self.tcp["protocol"] = ""
        self.compile()

    def test_signature_matching_still_stops_when_handler_is_accepted(self):
        self.tcp["protocol"] = "HTTP"
        self.tcp["match-by-protocol-signature"] = True
        self.config["accepted_service_protocols"] = ["HTTP"]
        with self.assertRaisesRegex(ValueError, "match-by-protocol-signature"):
            self.compile()

    def test_accepted_protocol_list_is_validated(self):
        for bad in ("HTTP", ["HTTP", "HTTP"], [""], [" HTTP"], [7]):
            with self.subTest(value=bad):
                self.config["accepted_service_protocols"] = bad
                with self.assertRaisesRegex(ValueError, "accepted_service_protocols"):
                    self.compile()


class GroupMemberOrderTests(unittest.TestCase):
    """Membership is a set; listing order must not look like a conflict."""

    def setUp(self):
        self.layer = read("layer.json")
        self.objects = read("objects.json")
        self.config = read("config.json")
        self.group = next(
            o for o in self.objects if o["type"] == "group" and len(o["members"]) > 1
        )

    def test_build_accepts_reordered_members_but_not_different_members(self):
        reordered = dict(self.group, members=list(reversed(self.group["members"])))
        layer = dict(self.layer, **{"objects-dictionary": [reordered]})
        build(layer, self.objects, self.config)
        changed = dict(self.group, members=self.group["members"][:1])
        layer = dict(self.layer, **{"objects-dictionary": [changed]})
        with self.assertRaisesRegex(ValueError, "Conflicting definitions"):
            build(layer, self.objects, self.config)

    def test_intake_accepts_reordered_members_but_not_different_members(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            page = dict(self.layer, **{"objects-dictionary": [self.group]})
            (root / "rules.json").write_text(json.dumps(page), encoding="utf-8")
            reordered = dict(self.group, members=list(reversed(self.group["members"])))
            catalog = {"from": 1, "to": 1, "total": 1, "objects": [reordered]}
            (root / "groups.json").write_text(json.dumps(catalog), encoding="utf-8")
            manifest = root / "manifest.json"
            manifest.write_text(
                json.dumps(
                    {"rule_pages": ["rules.json"], "object_sets": [["groups.json"]]}
                ),
                encoding="utf-8",
            )
            _, objects, _ = assemble(manifest)
            merged = next(o for o in objects if o["uid"] == self.group["uid"])
            self.assertEqual(sorted(self.group["members"]), sorted(merged["members"]))
            catalog["objects"] = [dict(self.group, members=self.group["members"][:1])]
            (root / "groups.json").write_text(json.dumps(catalog), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "conflicting definitions"):
                assemble(manifest)


if __name__ == "__main__":
    unittest.main()
