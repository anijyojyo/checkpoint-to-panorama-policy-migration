import copy
import json
import unittest
from pathlib import Path

from cp2pan.convert import build
from cp2pan.delta import compare
from cp2pan.intake import _join_catalog


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def read(name):
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


class GroupRevisions(unittest.TestCase):
    def setUp(self):
        self.layer = read("layer.json")
        self.objects = read("objects.json")
        self.cfg = read("config.json")

    def test_member_order_alone_is_not_drift(self):
        t0 = build(self.layer, self.objects, self.cfg)
        for obj in self.objects:
            if "members" in obj:
                obj["members"].reverse()
        t1 = build(self.layer, self.objects, self.cfg)
        self.assertEqual(t0, t1)
        group = next(obj for obj in t1["objects"] if obj["kind"] == "service-group")
        group["value"].reverse()
        self.assertFalse(compare(t0, t1)["changed"])
        group["value"].pop()
        self.assertTrue(compare(t0, t1)["changed"])

    def test_summary_and_rich_ref_merge_without_losing_fields_in_either_order(self):
        base = next(obj for obj in self.objects if obj["type"] == "group")
        net, host = base["members"]
        rich = dict(base, members=[host, {"uid": net, "mask-length4": 23}])
        for row1, row2 in ((base, rich), (rich, base)):
            idx = {}
            _join_catalog(idx, row1)
            _join_catalog(idx, row2)
            self.assertIn({"uid": net, "mask-length4": 23}, idx[base["uid"]]["members"])
        for inline, catalog in ((rich, self.objects), (base, self.objects + [rich])):
            layer = dict(self.layer, **{"objects-dictionary": [inline]})
            with self.assertRaisesRegex(ValueError, "conflicts with catalog"):
                build(layer, catalog, self.cfg)

    def test_contradictory_nested_records_stop_assembly(self):
        left = {"uid": "g", "name": "g", "type": "group",
                "members": [{"uid":"sub", "members":[{"uid":"host", "ipv4-address":"192.0.2.1"}]}]}
        right = copy.deepcopy(left)
        right["members"][0]["members"][0]["ipv4-address"] = "192.0.2.2"
        idx = {}
        _join_catalog(idx, left)
        with self.assertRaisesRegex(ValueError, "conflicting definitions"):
            _join_catalog(idx, right)

    def test_duplicate_uid_display_and_audit_only_are_not_semantic(self):
        a = {"uid": "node", "name": "node", "type": "simple-gateway",
             "domain": {"uid": "d1"}, "icon": "first", "meta-info": {"revision": 5},
             "ipv4-address": "192.0.2.1"}
        b = dict(a, icon="second", **{"meta-info": {"revision": 7}})
        index = {}
        _join_catalog(index, a)
        _join_catalog(index, b)
        self.assertEqual(index["node"], a)
        for key, value in (("name", "renamed"), ("type", "host"),
                           ("domain", {"uid": "d2"}), ("ipv4-address", "192.0.2.2")):
            with self.subTest(field=key), self.assertRaisesRegex(ValueError, "conflicting definitions"):
                _join_catalog(index, dict(b, **{key: value}))
