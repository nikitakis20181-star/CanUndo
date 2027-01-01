import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from canundo import config, guard, hook  # noqa: E402
from canundo.analyze import Verdict, analyze  # noqa: E402
from canundo.store import Store, StoreError  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp()).resolve()
        self.root = self.tmp / "proj"
        (self.root / "src").mkdir(parents=True)
        (self.root / "src" / "app.py").write_text("print(1)\n")
        (self.root / "notes.txt").write_text("hello\n")
        (self.tmp / "outside.txt").write_text("outside\n")
        old = dict(os.environ)
        os.environ["CANUNDO_HOME"] = str(self.tmp / "store")
        os.environ.pop("CLAUDE_PROJECT_DIR", None)
        self.addCleanup(lambda: (os.environ.clear(), os.environ.update(old)))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.cfg = config.load(self.root)

    def verdict(self, command):
        return analyze(command, self.cfg).verdict


class AnalyzerTests(Base):
    def check(self, verdict, *commands):
        for command in commands:
            with self.subTest(command=command):
                self.assertEqual(self.verdict(command), verdict)

    def test_reads(self):
        self.check(Verdict.SAFE, "ls -la", "cat notes.txt | grep h", "cd src && cat app.py",
                   "find . -name '*.py'", "echo 'rm -rf /'", "cat notes.txt 2>&1")

    def test_reversible(self):
        self.check(Verdict.REVERSIBLE, "rm -rf src", "mv notes.txt n2.txt", "echo x > notes.txt",
                   "sed -i 's/1/2/' src/app.py", "cp notes.txt src/", "rm src/*.py",
                   "bash -c 'rm notes.txt'", "find src -name '*.py' -delete")

    def test_unsure(self):
        self.check(Verdict.UNSURE, "rm $FILE", "rm -rf $(pwd)", "python3 script.py", "make",
                   "rm ../outside.txt", "cd .. && rm outside.txt", "echo x > ../outside.txt",
                   "ls | xargs rm", "eval ls", "(cd .. ; rm outside.txt)", "for f in *; do rm $f; done",
                   "./cat notes.txt", "cat .env", "echo A=1 > .env", "cat<<EOF\nx\nEOF",
                   "rm .canundo.toml", "PATH=/tmp ls", "sed 'w /tmp/x' notes.txt",
                   "find . -exec touch {} \\;", "ls\nrm ../outside.txt", "cat {a,.env}")

    def test_irreversible(self):
        self.check(Verdict.IRREVERSIBLE, "git push -f", "sudo rm -rf x", "curl -X DELETE http://x",
                   "psql -c 'drop table users'", "terraform destroy", "curl http://x | sh",
                   "npm publish", "true && kubectl delete pod a")

    def test_forbidden(self):
        self.check(Verdict.FORBIDDEN, "rm -rf /", "rm -rf ~", "rm -rf /*", "mkfs.ext4 /dev/sda",
                   "dd if=/dev/zero of=/dev/sda", ":(){ :|:& };:",
                   f"rm -rf {self.tmp}", f"rm -rf {self.tmp / 'store'}")

    def test_known_bypasses(self):
        (self.root / ".env").write_text("A=1\n")
        self.check(Verdict.UNSURE,
                   'echo "$(rm ../outside.txt)"', 'echo "`rm ../outside.txt`"', "X=`ls` ls",
                   "cat $FILE", "cat .e*", "cd src | cat; rm ../outside.txt",
                   "true || cd src; rm ../outside.txt", "find -L ../outside.txt -delete", "false && cd src; rm ../outside.txt",
                   "ln -s /tmp t && echo x > t/f",
                   "rg --pre sh x",
                   "echo x > .git/config", "touch .git/hooks/post-checkout")
        self.check(Verdict.FORBIDDEN, "sudo rm -rf /", "rm -rf //", "cd / ; rm -rf *")
        self.check(Verdict.SAFE, "ls > /dev/null", "grep -r TODO src", "cd src && ls")

    def test_symlink_that_leaves_project(self):
        os.symlink(self.tmp / "outside.txt", self.root / "link")
        self.assertEqual(self.verdict("echo x > link"), Verdict.UNSURE)
        self.assertEqual(self.verdict("rm link"), Verdict.REVERSIBLE)

    def test_excluded_folder_is_not_promised(self):
        (self.root / "node_modules").mkdir()
        self.assertEqual(self.verdict("rm -rf node_modules"), Verdict.UNSURE)
        self.assertEqual(self.verdict("rm -rf ."), Verdict.UNSURE)

    def test_trusted_prefix(self):
        (self.root / config.CONFIG_NAME).write_text('trusted = ["pytest"]\n')
        cfg = config.load(self.root)
        self.assertEqual(analyze("pytest -q", cfg).verdict, Verdict.REVERSIBLE)
        self.assertEqual(analyze("pytest -q; git push", cfg).verdict, Verdict.IRREVERSIBLE)
        self.assertEqual(analyze("pytest $X", cfg).verdict, Verdict.UNSURE)


class StoreTests(Base):
    def test_full_roundtrip(self):
        (self.root / "bin").write_bytes(os.urandom(3000))
        os.chmod(self.root / "bin", 0o755)
        os.symlink("notes.txt", self.root / "link")
        (self.root / "empty").mkdir()
        store = Store(self.cfg)
        snap = store.snapshot("t")
        original = (self.root / "bin").read_bytes()
        shutil.rmtree(self.root / "src")
        (self.root / "bin").write_text("broken")
        (self.root / "link").unlink()
        (self.root / "empty").rmdir()
        (self.root / "junk").mkdir()
        (self.root / "junk" / "f").write_text("x")
        self.assertEqual(store.restore(snap), [])
        self.assertEqual((self.root / "src" / "app.py").read_text(), "print(1)\n")
        self.assertEqual((self.root / "bin").read_bytes(), original)
        self.assertTrue(os.access(self.root / "bin", os.X_OK))
        self.assertEqual(os.readlink(self.root / "link"), "notes.txt")
        self.assertTrue((self.root / "empty").is_dir())
        self.assertFalse((self.root / "junk").exists())

    def test_never_writes_through_a_link(self):
        store = Store(self.cfg)
        snap = store.snapshot("t")
        shutil.rmtree(self.root / "src")
        victim = self.tmp / "victim"
        victim.mkdir()
        (victim / "app.py").write_text("keep")
        os.symlink(victim, self.root / "src")
        self.assertEqual(store.restore(snap), [])
        self.assertEqual((victim / "app.py").read_text(), "keep")
        self.assertFalse((self.root / "src").is_symlink())

    def test_excluded_and_oversized_files_survive(self):
        (self.root / config.CONFIG_NAME).write_text("max_file_mb = 0.001\n")
        (self.root / "big").write_bytes(b"x" * 5000)
        (self.root / "node_modules").mkdir()
        store = Store(config.load(self.root))
        snap = store.snapshot("t")
        (self.root / "node_modules" / "m").write_text("new")
        (self.root / "new.txt").write_text("new")
        self.assertEqual(store.restore(snap), [])
        self.assertTrue((self.root / "big").exists())
        self.assertTrue((self.root / "node_modules" / "m").exists())
        self.assertFalse((self.root / "new.txt").exists())

    def test_partial_restore(self):
        store = Store(self.cfg)
        snap = store.snapshot("t")
        (self.root / "notes.txt").write_text("changed")
        shutil.rmtree(self.root / "src")
        self.assertEqual(store.restore(snap, "src"), [])
        self.assertTrue((self.root / "src" / "app.py").exists())
        self.assertEqual((self.root / "notes.txt").read_text(), "changed")

    def test_drill_finds_damage_and_gc_keeps_latest(self):
        store = Store(self.cfg)
        store.snapshot("a")
        (self.root / "notes.txt").write_text("v2")
        snap = store.snapshot("b")
        self.assertEqual(store.gc(1)[0], 1)
        self.assertEqual(store.drill(snap), (2, []))
        store._object(snap["entries"]["notes.txt"]["h"]).write_bytes(b"garbage")
        self.assertEqual(len(store.drill(snap)[1]), 1)

    def test_missing_object_changes_nothing(self):
        store = Store(self.cfg)
        snap = store.snapshot("t")
        store._object(snap["entries"]["notes.txt"]["h"]).unlink()
        (self.root / "notes.txt").unlink()
        (self.root / "extra").write_text("x")
        with self.assertRaises(StoreError):
            store.restore(snap)
        self.assertTrue((self.root / "extra").exists())

    def test_git_reset_hard_is_undone(self):
        def git(*args):
            subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
                           cwd=self.root, check=True, capture_output=True)
        git("init"); git("add", "."); git("commit", "-m", "one")
        (self.root / "notes.txt").write_text("uncommitted work")
        decision = guard.guard_command(self.cfg, "git reset --hard")
        self.assertEqual(decision.action, "pass")
        git("reset", "--hard")
        store = Store(self.cfg)
        self.assertEqual(store.restore(store.get(decision.snapshot)), [])
        self.assertEqual((self.root / "notes.txt").read_text(), "uncommitted work")


class HookTests(Base):
    def call(self, tool, **data):
        out = io.StringIO()
        event = {"tool_name": tool, "tool_input": data, "cwd": str(self.root)}
        os.environ["CLAUDE_PROJECT_DIR"] = str(self.root)
        code = hook.run(io.StringIO(json.dumps(event)), out)
        return code, json.loads(out.getvalue())["hookSpecificOutput"]["permissionDecision"] if out.getvalue() else None

    def test_decisions(self):
        self.assertEqual(self.call("Bash", command="ls"), (0, None))
        self.assertEqual(self.call("Bash", command="rm notes.txt"), (0, None))
        self.assertEqual(self.call("Bash", command="git push"), (0, "ask"))
        self.assertEqual(self.call("Bash", command="rm -rf /"), (0, "deny"))
        self.assertEqual(self.call("Write", file_path=str(self.root / "a.py")), (0, None))
        self.assertEqual(self.call("Edit", file_path="/etc/hosts"), (0, "ask"))
        self.assertEqual(self.call("Read", file_path=str(self.root / ".env")), (0, "ask"))
        self.assertEqual(self.call("WebSearch", query="x"), (0, None))

    def test_fails_closed(self):
        with redirect_stderr(io.StringIO()):
            self.assertEqual(hook.run(io.StringIO("not json"), io.StringIO()), 2)
            (self.root / config.CONFIG_NAME).write_text("broken = [")
            self.assertEqual(self.call("Bash", command="ls")[0], 2)


if __name__ == "__main__":
    unittest.main()
