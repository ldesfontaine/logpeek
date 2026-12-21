import os
import stat
import subprocess
import sys
import tempfile
import unittest

import helpers
from logpeek.sources import (LoadOptions, SourceError, cat_command, list_command, load_all, load_source,
                             parse_source, rotation_key, ssh_argv)

FAKE_SSH = r'''#!/usr/bin/env python3
# Faux ssh : journalise l'argv puis exécute la commande distante via sh -c, comme le ferait sshd.
import json, os, subprocess, sys
with open(os.environ["FAKE_SSH_LOG"], "a") as fh:
    fh.write(json.dumps(sys.argv[1:]) + "\n")
args = sys.argv[1:]
cmd = args[args.index("--") + 2]
sys.exit(subprocess.call(["sh", "-c", cmd]))
'''


class SourceParsingTests(unittest.TestCase):
    def test_remote_specs(self):
        s = parse_source("deploy@web1.example.com:/var/log/nginx/")
        self.assertEqual((s.kind, s.user, s.host, s.path, s.node), ("ssh", "deploy", "web1.example.com",
                                                                    "/var/log/nginx/", "web1.example.com"))
        s = parse_source("ssh://ops@[2001:db8::5]:2222/var/log/nginx")
        self.assertEqual((s.host, s.port), ("2001:db8::5", 2222))
        self.assertEqual(ssh_argv(s, "true")[-4:], ["2222", "--", "ops@2001:db8::5", "true"])

    def test_injection_rejected(self):
        for bad in ["web1:/var/log; rm -rf /", "web1;rm -rf /:/var/log", "-oProxyCommand=touch /tmp/x:/var/log",
                    "web1:/var/log/$(id)", "web1:/var/log/`id`", "web1:/var/../../etc/shadow", "a b@web1:/x",
                    "u$(id)@web1:/var/log", "web1:/var/log/a|b", "web1:/var/log/'x'", "ssh://web1:99999/var/log"]:
            with self.subTest(bad=bad), self.assertRaises(SourceError):
                parse_source(bad)

    def test_remote_commands_are_quoted_and_read_only(self):
        cmd = list_command("/var/log/nginx/", "*access*.log*")
        self.assertIn("'*access*.log*'", cmd)
        self.assertTrue(cmd.startswith("if [ -d /var/log/nginx ]"))
        for word in ("rm ", ">", "tee", "sudo", "mv "):
            self.assertNotIn(word, cmd)
        cat = cat_command("/var/log/nginx/access.log")
        self.assertIn("exec nice -n 19 ionice -c 3 cat -- /var/log/nginx/access.log", cat)
        self.assertIn("else exec nice -n 19 cat -- /var/log/nginx/access.log; fi", cat)
        self.assertIn("-exec wc -c {} +", cmd)
        with self.assertRaises(SourceError):
            cat_command("/var/log/x; rm -rf /")
        with self.assertRaises(SourceError):
            list_command("/var/log", "*; rm -rf /")
        argv = ssh_argv(parse_source("web1:/var/log/"), cmd)
        self.assertEqual(argv[0], "ssh")
        self.assertIn("BatchMode=yes", argv)
        self.assertEqual(argv[-3], "--")

    def test_rotation_order(self):
        names = ["access.log.10.gz", "access.log.2.gz", "access.log", "access.log.1", "access.log-20261218.gz",
                 "access.log-20261219.gz"]
        self.assertEqual(sorted(names, key=rotation_key)[:4], ["access.log", "access.log.1", "access.log.2.gz",
                                                                "access.log.10.gz"])
        self.assertEqual(sorted(names, key=rotation_key)[4:], ["access.log-20261219.gz", "access.log-20261218.gz"])


class LoadingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_directory_with_gz_and_window(self):
        node = os.path.join(self.dir, "web1")
        os.makedirs(node)
        helpers.write(os.path.join(node, "access.log"), [helpers.clf("192.0.2.1", m) for m in range(10)])
        helpers.write(os.path.join(node, "access.log.1"), [helpers.clf("192.0.2.2", m, hour=13) for m in range(60)])
        helpers.write(os.path.join(node, "access.log.2.gz"), [helpers.clf("192.0.2.3", m, day=18) for m in range(5)],
                      gz=True)
        helpers.write(os.path.join(node, "error.log"), ["nope"])
        records, report = load_source(parse_source(node), LoadOptions(last=3600))
        self.assertIsNone(report.error)
        self.assertEqual(report.node, "web1")
        self.assertEqual([f["name"] for f in report.files], ["access.log", "access.log.1", "access.log.2.gz"])
        self.assertTrue(report.files[2].get("unread"))  # hors fenêtre : jamais ouvert
        self.assertTrue(all(r[3] in ("192.0.2.1", "192.0.2.2") for r in records))
        records, report = load_source(parse_source(node), LoadOptions(last=None))
        self.assertEqual(len(records), 75)
        self.assertEqual(report.files[2]["format"], "combined")

    def test_gz_detected_by_magic_and_vhost_from_name(self):
        path = helpers.write(os.path.join(self.dir, "shop.example.com.access.log"),
                             [helpers.clf("192.0.2.1", 1)], gz=True)
        records, report = load_source(parse_source(path), LoadOptions(last=None))
        self.assertEqual(records[0][2], "shop.example.com")

    def test_stdin(self):
        data = "\n".join(helpers.clf("192.0.2.1", m) for m in range(3)) + "\n"
        code = ("import sys; sys.path.insert(0, %r); from logpeek.sources import *; "
                "r, rep = load_source(parse_source('-'), LoadOptions(last=None)); print(len(r), rep.files[0]['format'])"
                % helpers.ROOT)
        out = subprocess.run([sys.executable, "-c", code], input=data.encode(), capture_output=True, check=True)
        self.assertEqual(out.stdout.decode().split(), ["3", "combined"])

    def test_multi_node_merge(self):
        dirs = []
        for k in range(3):
            d = os.path.join(self.dir, f"node{k}")
            os.makedirs(d)
            helpers.write(os.path.join(d, "access.log"), [helpers.clf(f"192.0.2.{k}", m) for m in range(4)])
            dirs.append(parse_source(d))
        records, reports = load_all(dirs, LoadOptions(last=None))
        self.assertEqual(len(records), 12)
        self.assertEqual(sorted({r[1] for r in records}), ["node0", "node1", "node2"])
        self.assertEqual(len(reports), 3)

    def test_ssh_end_to_end_with_fake_binary(self):
        logs = os.path.join(self.dir, "var", "log", "nginx")
        os.makedirs(logs)
        helpers.write(os.path.join(logs, "access.log"), [helpers.clf("192.0.2.1", m) for m in range(5)])
        helpers.write(os.path.join(logs, "access.log.1.gz"), [helpers.clf("192.0.2.2", m, hour=13) for m in range(5)],
                      gz=True)
        fake = os.path.join(self.dir, "ssh")
        with open(fake, "w") as fh:
            fh.write(FAKE_SSH)
        os.chmod(fake, os.stat(fake).st_mode | stat.S_IEXEC)
        log = os.path.join(self.dir, "argv.log")
        os.environ["FAKE_SSH_LOG"] = log
        try:
            records, report = load_source(parse_source(f"ops@web1.example.com:{logs}/"),
                                          LoadOptions(last=None, ssh_binary=fake))
        finally:
            del os.environ["FAKE_SSH_LOG"]
        self.assertIsNone(report.error, report.error)
        self.assertEqual(len(records), 10)
        self.assertEqual({r[1] for r in records}, {"web1.example.com"})
        with open(log) as fh:
            calls = fh.read().splitlines()
        self.assertEqual(len(calls), 3)  # 1 listing + 2 lectures
        for call in calls:
            self.assertIn('"--", "ops@web1.example.com"', call)
        self.assertIn("nice -n 19", calls[1])
        self.assertIn("cat -- ", calls[1])
        self.assertEqual(report.files[0]["name"], "access.log")

    def test_missing_remote_path_is_reported(self):
        fake = os.path.join(self.dir, "ssh")
        with open(fake, "w") as fh:
            fh.write(FAKE_SSH)
        os.chmod(fake, 0o755)
        os.environ["FAKE_SSH_LOG"] = os.path.join(self.dir, "argv.log")
        try:
            _, report = load_source(parse_source("web1:/nonexistent/logpeek"), LoadOptions(ssh_binary=fake))
        finally:
            del os.environ["FAKE_SSH_LOG"]
        self.assertEqual(report.error, "chemin distant introuvable")


if __name__ == "__main__":
    unittest.main()
