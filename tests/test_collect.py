import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from cp2pan.collect import capture
from tools.make_manifest import build_manifest

class CollectTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.sid = self.root/"session.txt"
        self.sid.write_text("synthetic-session-file-do-not-copy")
        self.out = self.root/"fresh"

    def replies(self,args,**kwargs):
        self.assertEqual(args[:4], ["mgmt_cli", "-s", str(self.sid.resolve()), "show"])
        self.assertFalse("login" in args or "logout" in args)
        q, off = args[4], int(args[args.index("offset")+1])
        if q == "access-rulebase":
            p={"from":off+1,"to":off+1,"total":2,"name":"Demo Policy","uid":"layer-demo",
               "rulebase":[{"uid":f"rule-{off}","type":"access-rule","rule-number":off+1}]}
        else:
            p={"from":0,"to":0,"total":0,"objects":[]}
        return subprocess.CompletedProcess(args,0,stdout=json.dumps(p).encode(),stderr=b"")

    def test_collect_two_pages_and_empty_object_sets(self):
        with patch("cp2pan.collect.subprocess.run",side_effect=self.replies) as m:
            manifest=capture(self.out,self.sid,"Demo Policy",1)
            self.assertEqual(m.call_count,10)
        self.assertEqual(json.loads(manifest.read_text())["rule_pages"],["access/page-000000.json","access/page-000001.json"])
        self.assertFalse((self.out/".incomplete").exists())
        self.assertFalse(any("synthetic-session-file" in f.read_text() for f in self.out.rglob("*") if f.is_file()))
        self.assertTrue(self.sid.is_file())
        with self.assertRaises(FileExistsError):capture(self.out,self.sid,"Demo Policy")

    def test_stalled_page_stops_without_complete_manifest(self):
        def stalled(args,**kwargs):
            reply=self.replies(args,**kwargs)
            data=json.loads(reply.stdout)
            if args[args.index("offset")+1]=="1":data["to"]=1
            reply.stdout=json.dumps(data).encode()
            return reply
        with patch("cp2pan.collect.subprocess.run",side_effect=stalled) as m, self.assertRaisesRegex(ValueError,"forward progress"):
            capture(self.out,self.sid,"Demo Policy",1)
        self.assertEqual(m.call_count,2)
        self.assertTrue((self.out/".incomplete").exists())
        self.assertFalse((self.out/"manifest.json").exists())
        with self.assertRaisesRegex(ValueError,"incomplete"):build_manifest(self.out)

    def test_error_and_timeout_do_not_publish_manifest_or_session(self):
        for label,effect in (("api", lambda *a,**k: subprocess.CompletedProcess(a,1,stdout=b"",stderr=b"")),
                             ("timeout",subprocess.TimeoutExpired("mgmt_cli",1))):
            with self.subTest(case=label):
                folder=self.root/label
                with patch("cp2pan.collect.subprocess.run",side_effect=effect),self.assertRaises(ValueError):
                    capture(folder,self.sid,"Demo Policy")
                self.assertTrue(self.sid.is_file())
                self.assertFalse((folder/"manifest.json").exists())
