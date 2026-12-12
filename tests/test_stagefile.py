"""First-import preview is additive, scope-bound and cannot overwrite existing work."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import xml.etree.ElementTree as ET

from cp2pan.stagefile import stage
from cp2pan.output import verify


def plan():
    return {
        "device_group": "dg-demo",
        "objects": [
            {"kind": "ip-netmask", "name": "demo-server", "value": "192.0.2.15/32"}
        ],
        "rules": [
            {
                "uid": "demo-policy-one",
                "name": "demo-policy",
                "from": ["outside"],
                "to": ["inside"],
                "source": ["any"],
                "destination": ["demo-server"],
                "application": ["any"],
                "service": ["any"],
                "action": "deny",
                "disabled": True,
                "log_end": True,
                "log_profile": "",
            }
        ],
    }


PEER = (
    b'<entry name="dg-neighbor"><address-group><!--preserve--></address-group></entry>'
)
PREFIX = b'<?xml version="1.0" encoding="UTF-8"?>\n<?meta keep?>\n<config><devices><entry name="lab"><device-group>'
SUFFIX = PEER + b"</device-group></entry></devices><shared/></config>\n"
ANCHORS = b'<pre-rulebase><security><rules><entry name="first"/><entry name="final"/></rules></security></pre-rulebase>'


class StageFile(unittest.TestCase):
    def setUp(self):
        self.w = TemporaryDirectory()
        self.addCleanup(self.w.cleanup)
        self.src = Path(self.w.name) / "input.xml"
        self.out = Path(self.w.name) / "out.xml"

    def source(self, children):
        data = PREFIX + b'<entry name="dg-demo">' + children + b"</entry>" + SUFFIX
        self.src.write_bytes(data)
        return data

    def test_anchor_and_private_scope(self):
        original = self.source(b"<address /><!--keep literal-->" + ANCHORS)
        stage(plan(), self.src, self.out, before_rule="final")
        self.assertEqual(self.src.read_bytes(), original)
        out = self.out.read_bytes()
        self.assertIn(b"<!--keep literal-->", out)
        self.assertTrue(out.startswith(PREFIX))
        self.assertTrue(out.endswith(SUFFIX))
        self.assertEqual([], verify(plan(), self.out))
        dg = ET.fromstring(out).find(".//device-group/entry")
        self.assertEqual(
            ["first", "demo-policy", "final"],
            [r.get("name") for r in dg.findall("pre-rulebase/security/rules/entry")],
        )
        self.assertEqual(
            "yes",
            dg.findtext(
                "pre-rulebase/security/rules/entry[@name='demo-policy']/disabled"
            ),
        )

    def test_missing_and_empty_containers(self):
        for skeleton in [
            b"",
            b"<pre-rulebase/>",
            b"<pre-rulebase><security/></pre-rulebase>",
            b"<pre-rulebase><security><rules /></security></pre-rulebase>",
        ]:
            with self.subTest(skeleton=skeleton):
                self.source(skeleton)
                stage(plan(), self.src, self.out, empty_rulebase=True)
                self.assertEqual([], verify(plan(), self.out))
                self.out.unlink()

    def test_nonempty_missing_anchor_and_overwrite(self):
        original = self.source(ANCHORS)
        for kw in [{"empty_rulebase": True}, {"before_rule": "missing"}, {}]:
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                stage(plan(), self.src, self.out, **kw)
            self.assertFalse(self.out.exists())
        with self.assertRaises(ValueError):
            stage(plan(), self.src, self.src, before_rule="final")
        self.assertEqual(self.src.read_bytes(), original)
        self.out.write_bytes(b"original destination")
        with self.assertRaises(ValueError):
            stage(plan(), self.src, self.out, before_rule="final")
        self.assertEqual(self.out.read_bytes(), b"original destination")

    def test_collision_in_shared(self):
        original = self.source(b"")
        self.src.write_bytes(
            original.replace(
                b"<shared/>",
                b'<shared><address-group><entry name="demo-server"/></address-group></shared>',
            )
        )
        with self.assertRaisesRegex(ValueError, "preflight"):
            stage(plan(), self.src, self.out, empty_rulebase=True)
        self.assertFalse(self.out.exists())

    def test_reject_dtd(self):
        original = self.source(b"")
        self.src.write_bytes(
            original.replace(
                b"<config>", b'<!DOCTYPE config [<!ENTITY demo "a">]><config>'
            )
        )
        with self.assertRaises(ValueError):
            stage(plan(), self.src, self.out, empty_rulebase=True)
        self.assertFalse(self.out.exists())
