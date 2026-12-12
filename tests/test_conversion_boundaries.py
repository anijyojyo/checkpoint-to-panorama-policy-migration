"""Input scopes and identity must survive extraction, translation, and review."""

import json
from pathlib import Path
import unittest

from cp2pan.convert import build

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class ConversionBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.layer, self.objects, self.config = (
            json.loads((EXAMPLES / n).read_text(encoding="utf-8"))
            for n in ("layer.json", "objects.json", "config.json")
        )
        self.rule = self.layer["rulebase"][0]["rulebase"][0]

    def compile(self):
        return build(self.layer, self.objects, self.config)

    def test_source_layer_uid_is_required_and_retained(self):
        self.assertEqual(self.compile()["source_layer_uid"], self.layer["uid"])
        del self.layer["uid"]
        with self.assertRaises(ValueError):
            self.compile()

    def test_rich_inline_destination_cannot_contradict_catalog(self):
        uid = self.rule["destination"][0]
        record = next(e for e in self.objects if e["uid"] == uid)
        self.rule["destination"] = [dict(record)]
        self.compile()
        self.rule["destination"][0]["ipv4-address"] = "192.0.2.254"
        with self.assertRaisesRegex(ValueError, "Inline reference conflicts"):
            self.compile()

    def test_log_per_connection_false_requires_review(self):
        self.rule["track"]["per-connection"] = False
        with self.assertRaisesRegex(ValueError, "per-connection"):
            self.compile()

    def test_approved_targets_must_be_gateways_or_clusters(self):
        # Being in an allowlist does not make a host a firewall policy target.
        host = self.rule["destination"][0]
        self.config["policy_targets"] = [host]
        self.rule["install-on"] = [host]
        with self.assertRaisesRegex(ValueError, "Explicit install-on"):
            self.compile()

    def test_qualifier_on_layer_is_rejected(self):
        self.layer["unrecognised-match-condition"] = True
        with self.assertRaisesRegex(ValueError, "access layer: unsupported"):
            self.compile()
