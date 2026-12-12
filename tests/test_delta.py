import copy
import unittest
from cp2pan.delta import compare


class DeltaTests(unittest.TestCase):
    def setUp(self):
        self.p = {
            "source_layer_uid": "layer-1",
            "device_group": "demo",
            "rules": [{"uid": "r1", "name": "one"}, {"uid": "r2", "name": "two"}],
            "objects": [{"uid": "o1", "name": "group", "value": ["host-a"]}],
        }

    def test_wrong_source_rejected(self):
        for new_uid in ("layer-2", None):
            p = {**self.p, "source_layer_uid": new_uid}
            with self.assertRaises(ValueError):
                compare(self.p, p)

    def test_object_only_drift(self):
        q = copy.deepcopy(self.p)
        q["objects"][0]["value"].append("host-b")
        d = compare(self.p, q)
        self.assertTrue(d["changed"])
        self.assertFalse(d["rules"]["modified"])
        self.assertEqual(
            d["objects"]["modified"][0]["fields"]["value"]["before"], ["host-a"]
        )

    def test_insertion_is_not_reorder_and_deletion_explicit(self):
        q = copy.deepcopy(self.p)
        q["rules"].insert(0, {"uid": "r3", "name": "three"})
        d = compare(self.p, q)
        self.assertFalse(d["rules"]["retained_order_changed"])
        self.assertEqual(d["rules"]["added"][0]["position"], 1)
        self.assertEqual(compare(q, self.p)["rules"]["removed"][0]["uid"], "r3")
