"""Answer one question about a shell command: could we undo it?"""
from __future__ import annotations

import fnmatch
import glob as globlib
import os
import shlex
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path

from .config import CONFIG_NAME, Config, canundo_home
from .shell import Command, Word, parse


class Verdict(IntEnum):
    SAFE = 0           # reads only
    REVERSIBLE = 1     # changes only files that a snapshot covers
    UNSURE = 2         # may do things we cannot see or cannot fully restore
    IRREVERSIBLE = 3   # effects leave the project: network, database, system
    FORBIDDEN = 4      # catastrophic; never run


@dataclass
class Result:
    verdict: Verdict = Verdict.SAFE
    reasons: list[str] = field(default_factory=list)
    files: int = 0      # files inside the project that may be changed or removed
    bytes: int = 0

    def raise_to(self, verdict: Verdict, reason: str = "") -> None:
        self.verdict = max(self.verdict, verdict)
        if reason and reason not in self.reasons:
            self.reasons.append(reason)


READ_ONLY = {
    "ls", "cat", "head", "tail", "wc", "grep", "egrep", "fgrep", "echo", "printf",
    "pwd", "which", "type", "file", "stat", "du", "df", "diff", "cmp", "comm",
    "cut", "tr", "true", "false", "test", "[", "printenv", "ps", "whoami", "id",
    "uname", "basename", "dirname", "realpath", "readlink", "sleep", "jq", "nl",
    "column", "md5sum", "sha1sum", "sha256sum", "more", "tree", "rg",
}
CONTENT_READERS = {"cat", "head", "tail", "grep", "egrep", "fgrep", "cut", "less",
                   "more", "nl", "jq", "diff", "awk", "sed", "sort", "uniq", "cp"}
WRAPPERS = {"nohup", "time", "command", "builtin", "stdbuf", "setsid"}
SHELLS = {"sh", "bash", "zsh", "dash"}
SYSTEM = {
    "sudo": "runs with root rights", "su": "switches user", "doas": "runs with root rights",
    "apt": "changes system packages", "apt-get": "changes system packages",
    "dnf": "changes system packages", "brew": "changes system packages",
    "systemctl": "changes system services", "service": "changes system services",
    "kill": "stops a process", "pkill": "stops processes", "killall": "stops processes",
    "shutdown": "powers off the machine", "reboot": "reboots the machine",
    "mount": "changes mounts", "umount": "changes mounts", "crontab": "changes scheduled jobs",
}
REMOTE = {
    "ssh": "runs on another machine", "scp": "writes to another machine",
    "sftp": "writes to another machine", "rsync": "may delete or overwrite remote data",
    "curl": "network request (may change remote data)", "wget": "network request",
    "nc": "raw network connection", "gh": "changes data on GitHub",
    "terraform": "changes cloud infrastructure", "pulumi": "changes cloud infrastructure",
    "kubectl": "changes a cluster", "helm": "changes a cluster",
    "aws": "changes cloud resources", "gcloud": "changes cloud resources",
    "az": "changes cloud resources", "docker": "changes containers or volumes",
    "podman": "changes containers or volumes",
}
DATABASES = {"psql", "mysql", "mariadb", "mongosh", "mongo", "redis-cli", "dropdb", "createdb"}
GIT_READ = {"status", "log", "diff", "show", "blame", "rev-parse", "ls-files",
            "describe", "shortlog", "grep", "cat-file"}
GIT_LOCAL = {"add", "commit", "reset", "checkout", "switch", "restore", "stash", "merge",
             "rebase", "revert", "cherry-pick", "branch", "tag", "rm", "mv", "init",
             "apply", "am", "clean"}


class Analyzer:
    def __init__(self, cfg: Config, cwd: str | os.PathLike | None = None):
        self.cfg = cfg
        self.cwd: Path | None = Path(cwd or cfg.root).resolve()

    # ---- paths ---------------------------------------------------------
    def rel(self, path: Path) -> str | None:
        try:
            return path.relative_to(self.cfg.root).as_posix()
        except ValueError:
            return None

    def excluded(self, rel: str) -> bool:
        parts = rel.split("/")
        return any(
            any(fnmatch.fnmatch(p, pat) for p in parts) or fnmatch.fnmatch(rel, pat)
            for pat in self.cfg.exclude
        )

    def is_sensitive(self, path: Path) -> bool:
        return any(fnmatch.fnmatch(path.name, pat) for pat in self.cfg.sensitive)

    def resolve(self, text: str, follow: bool) -> Path:
        """Absolute path. With follow=False a final symlink stays a symlink."""
        raw = os.path.expanduser(text)
        if not os.path.isabs(raw):
            raw = os.path.join(str(self.cwd), raw)
        if follow or raw.endswith("/"):
            return Path(os.path.realpath(raw))
        head, tail = os.path.split(os.path.normpath(raw))
        return Path(os.path.realpath(head)) / tail

    def expand(self, word: Word, res: Result, follow: bool) -> list[Path]:
        if word.dynamic:
            res.raise_to(Verdict.UNSURE, f"target is only known at runtime: {word.text}")
            return []
        if self.cwd is None:
            res.raise_to(Verdict.UNSURE, "working directory is unknown after 'cd'")
            return []
        if word.glob:
            pattern = os.path.expanduser(word.text)
            if not os.path.isabs(pattern):
                pattern = os.path.join(globlib.escape(str(self.cwd)), pattern)
            matches = globlib.glob(pattern)
            return [self.resolve(m, follow) for m in matches] or [self.resolve(word.text, follow)]
        return [self.resolve(word.text, follow)]

    def target(self, word: Word, res: Result, *, follow: bool, destroys: bool = True) -> None:
        """Record that `word` will be modified, and check the snapshot covers it."""
        for path in self.expand(word, res, follow):
            self.check_path(path, res, destroys=destroys)

    def check_path(self, path: Path, res: Result, *, destroys: bool = True) -> None:
        if str(path) == "/dev/null":
            return
        if str(path) == "//":
            path = Path("/")
        home = Path.home().resolve()
        for guarded, label in ((home, "your home folder or the whole disk"), (canundo_home(), "canundo snapshots")):
            if destroys and (path == guarded or path in guarded.parents):
                res.raise_to(Verdict.FORBIDDEN, f"would destroy {label}: {path}")
                return
        if path == canundo_home() or canundo_home() in path.parents:
            res.raise_to(Verdict.FORBIDDEN, "touches canundo snapshot storage")
            return
        rel = self.rel(path)
        if rel is None:
            res.raise_to(Verdict.UNSURE, f"outside the project, no snapshot: {path}")
            return
        res.raise_to(Verdict.REVERSIBLE)
        if rel == CONFIG_NAME or rel.split("/")[0] == ".claude":
            res.raise_to(Verdict.UNSURE, f"changes the safety settings: {rel}")
        parts = rel.split("/")
        if ".git" in parts and parts[parts.index(".git") + 1:][:1] in (["config"], ["hooks"]):
            res.raise_to(Verdict.UNSURE, f"git config and hooks can run any code later: {rel}")
        if self.is_sensitive(path):
            res.raise_to(Verdict.UNSURE, f"sensitive file: {rel}")
        if rel != "." and self.excluded(rel):
            res.raise_to(Verdict.UNSURE, f"not snapshotted (excluded): {rel}")
            return
        self.measure(path, res)

    def measure(self, path: Path, res: Result) -> None:
        def add(file: str) -> None:
            try:
                size = os.lstat(file).st_size
            except OSError:
                return
            res.files += 1
            res.bytes += size
            if size > self.cfg.max_bytes:
                res.raise_to(Verdict.UNSURE, f"too large to snapshot: {self.rel(Path(file))}")

        if path.is_dir() and not path.is_symlink():
            for base, dirs, files in os.walk(path):
                for name in list(dirs):
                    rel = self.rel(Path(base) / name)
                    if rel and self.excluded(rel):
                        res.raise_to(Verdict.UNSURE, f"contains a folder that is not snapshotted: {rel}")
                        dirs.remove(name)
                for name in files:
                    add(os.path.join(base, name))
        elif os.path.lexists(path):
            add(str(path))

    # ---- commands ------------------------------------------------------
    def analyze(self, text: str, depth: int = 0) -> Result:
        res = Result()
        compact = "".join(text.split())
        if ":(){:|:&};:" in compact:
            res.raise_to(Verdict.FORBIDDEN, "fork bomb")
            return res
        parsed = parse(text)
        for reason in parsed.opaque:
            res.raise_to(Verdict.UNSURE, reason)
        previous_sep = ""
        for command in parsed.commands:
            self.command(command, res, depth, piped=previous_sep in ("|", "|&"))
            names = [w.text for w in command.words]
            if names[:1] == ["cd"] and not (previous_sep in ("", ";") and command.sep in ("", ";", "&&")):
                self.cwd = None
            # a link made earlier in the same line can redirect later writes
            makes_link = names[:1] == ["ln"] or (names[:1] in (["mv"], ["cp"]) and self.cwd and any(
                os.path.islink(self.cwd / n) for n in names[1:]))
            if makes_link and len(parsed.commands) > 1:
                res.raise_to(Verdict.UNSURE, "creates or moves a link, then runs more commands")
            previous_sep = command.sep
        return res

    def command(self, cmd: Command, res: Result, depth: int, piped: bool) -> None:
        for op, word in cmd.redirects:
            if op == "<":
                for path in self.expand(word, res, follow=True):
                    if self.is_sensitive(path):
                        res.raise_to(Verdict.UNSURE, f"reads a sensitive file: {path.name}")
            else:
                self.target(word, res, follow=True, destroys=op == ">")

        words = list(cmd.words)
        while words and "=" in words[0].text and words[0].text.split("=")[0].isidentifier():
            name = words.pop(0).text.split("=")[0]
            if name in {"PATH", "IFS", "BASH_ENV", "ENV", "HOME"} or name.startswith(("LD_", "GIT_", "DYLD_")):
                res.raise_to(Verdict.UNSURE, f"changes how commands behave: {name}=")
        while words and words[0].text in WRAPPERS:
            words.pop(0)
        if not words:
            return
        head = words[0]
        if head.dynamic or head.glob:
            res.raise_to(Verdict.UNSURE, "command name is only known at runtime")
            return
        name = os.path.basename(head.text)
        args = words[1:]
        texts = [w.text for w in args]
        operands = self.operands(args)

        if "/" in head.text and head.text != f"/bin/{name}" and head.text != f"/usr/bin/{name}":
            self.opaque_program(words, res, f"runs a program by path: {head.text}")
            return
        if name in CONTENT_READERS:
            # the first operand of these is a pattern or script, not a file
            files = operands[1:] if name in {"grep", "egrep", "fgrep", "sed", "awk", "jq"} else operands
            for word in files:
                for path in self.expand(word, res, follow=True):
                    if self.is_sensitive(path) or self.is_sensitive(Path(word.text)):
                        res.raise_to(Verdict.UNSURE, f"reads a sensitive file: {word.text}")

        if name == "cd":
            if len(args) == 1 and not args[0].dynamic and not args[0].glob and args[0].text != "-" and self.cwd:
                nxt = self.resolve(args[0].text, follow=True)
                self.cwd = nxt if nxt.is_dir() else None
            else:
                self.cwd = None
        elif name in READ_ONLY:
            if name == "rg" and any(t.startswith("--pre") for t in texts):
                self.opaque_program(words, res, "rg --pre runs a program")
            elif name == "tree" and "-o" in texts:
                self.opaque_program(words, res, "tree -o writes a file")
        elif name in SYSTEM:
            if name in ("sudo", "doas") and depth < 3 and args and not any(w.dynamic for w in args):
                inner = self.analyze(shlex.join(texts), depth + 1)
                if inner.verdict == Verdict.FORBIDDEN:
                    for reason in inner.reasons:
                        res.raise_to(Verdict.FORBIDDEN, reason)
            res.raise_to(Verdict.IRREVERSIBLE, f"{name}: {SYSTEM[name]}")
        elif name in REMOTE:
            res.raise_to(Verdict.IRREVERSIBLE, f"{name}: {REMOTE[name]}")
        elif name in DATABASES:
            res.raise_to(Verdict.IRREVERSIBLE, f"{name}: database changes are not snapshotted")
        elif name.startswith("mkfs") or name in {"fdisk", "parted"}:
            res.raise_to(Verdict.FORBIDDEN, f"{name}: destroys disks")
        elif name == "dd":
            for word in args:
                if word.text.startswith("of="):
                    out = word.text[3:]
                    if out.startswith("/dev/") and out != "/dev/null":
                        res.raise_to(Verdict.FORBIDDEN, f"dd writes to a device: {out}")
                    else:
                        self.target(Word(out, word.dynamic, word.glob), res, follow=True)
        elif name in {"rm", "rmdir", "unlink"}:
            for word in operands:
                self.target(word, res, follow=False)
        elif name == "mv":
            for word in operands:
                self.target(word, res, follow=False)
            self.target_dir_option(args, res)
        elif name in {"cp", "ln"}:
            if operands:
                if len(operands) > 1:
                    self.target(operands[-1], res, follow=True, destroys=False)
                else:
                    self.target(Word("."), res, follow=True, destroys=False)
            self.target_dir_option(args, res)
        elif name in {"touch", "mkdir", "tee", "truncate", "shred"}:
            for word in operands:
                self.target(word, res, follow=True, destroys=name in {"truncate", "shred"})
        elif name in {"chmod", "chown", "chgrp"}:
            if name != "chmod":
                res.raise_to(Verdict.UNSURE, f"{name}: ownership is not restored")
            for word in operands[1:]:
                self.target(word, res, follow=True, destroys=False)
        elif name == "sed":
            self.sed(args, res)
        elif name == "sort":
            if any(t.startswith(("-o", "--output", "--compress-program")) for t in texts):
                self.opaque_program(words, res, "sort with output or helper program")
        elif name == "uniq":
            if len(operands) > 1:
                self.target(operands[1], res, follow=True)
        elif name == "find":
            self.find(args, res)
        elif name == "git":
            self.git(args, res, words)
        elif name in SHELLS and len(args) >= 2 and args[0].text in ("-c", "-lc") and depth < 3:
            if args[1].dynamic:
                res.raise_to(Verdict.UNSURE, "script text is only known at runtime")
            else:
                saved = self.cwd
                inner = self.analyze(args[1].text, depth + 1)
                self.cwd = saved
                res.raise_to(inner.verdict)
                for reason in inner.reasons:
                    res.raise_to(inner.verdict, reason)
                res.files += inner.files
                res.bytes += inner.bytes
        elif name in SHELLS and piped:
            res.raise_to(Verdict.IRREVERSIBLE, "pipes unknown text into a shell")
        elif name in {"npm", "yarn", "pnpm", "cargo", "twine", "poetry"} and "publish" in texts + ([] if name != "twine" else ["publish" if "upload" in texts else ""]):
            res.raise_to(Verdict.IRREVERSIBLE, f"{name}: publishes a package")
        else:
            self.opaque_program(words, res, f"cannot see what '{name}' does")

    def opaque_program(self, words: list[Word], res: Result, reason: str) -> None:
        line = " ".join(w.text for w in words)
        plain = not any(w.dynamic for w in words)
        if plain and any(line == t or line.startswith(t + " ") for t in self.cfg.trusted):
            res.raise_to(Verdict.REVERSIBLE, f"trusted by you: {line}")
        else:
            res.raise_to(Verdict.UNSURE, reason)

    @staticmethod
    def operands(args: list[Word]) -> list[Word]:
        out, options_done = [], False
        for word in args:
            if not options_done and word.text == "--":
                options_done = True
            elif options_done or not word.text.startswith("-") or word.text == "-":
                out.append(word)
        return out

    def target_dir_option(self, args: list[Word], res: Result) -> None:
        for i, word in enumerate(args):
            if word.text.startswith("--target-directory="):
                self.target(Word(word.text.split("=", 1)[1], word.dynamic), res, follow=True)
            elif word.text == "--target-directory" or (
                    word.text.startswith("-") and not word.text.startswith("--") and "t" in word.text):
                res.raise_to(Verdict.UNSURE, "destination given with -t")

    def sed(self, args: list[Word], res: Result) -> None:
        texts = [w.text for w in args]
        in_place = any(t.startswith("--in-place") or (t.startswith("-") and not t.startswith("--") and "i" in t)
                       for t in texts)
        simple = [t for t in texts if not t.startswith("-")]
        # sed scripts can run commands (e) and write files (w). Allow only plain forms.
        script = simple[0] if simple else ""
        plain = (script.startswith("s") and len(script) > 1 and script.count(script[1]) == 3
                 and set(script.rsplit(script[1], 1)[1]) <= set("gIip0123456789")) \
            or (script[-1:] in ("p", "d") and set(script[:-1]) <= set("0123456789,$"))
        if not plain or any(t in ("-f", "-e") or t.startswith("--file") for t in texts):
            res.raise_to(Verdict.UNSURE, "sed script may run commands or write files")
        if in_place:
            for word in self.operands(args)[1:]:
                self.target(word, res, follow=True)

    def find(self, args: list[Word], res: Result) -> None:
        texts = [w.text for w in args]
        if any(t.startswith(("-exec", "-ok", "-fprint", "-fls")) for t in texts):
            res.raise_to(Verdict.UNSURE, "find runs commands or writes files")
        if "-delete" in texts or any(t.startswith(("-exec", "-ok")) for t in texts):
            roots = []
            rest = list(args)
            while rest and rest[0].text in ("-H", "-L", "-P"):
                rest.pop(0)
            for word in rest:
                if word.text.startswith(("-", "(", "!")):
                    break
                roots.append(word)
            for word in roots or [Word(".")]:
                self.target(word, res, follow=False)

    def git(self, args: list[Word], res: Result, words: list[Word]) -> None:
        if not args or args[0].text.startswith("-") or args[0].dynamic:
            self.opaque_program(words, res, "git with global options")
            return
        sub, rest = args[0].text, [w.text for w in args[1:]]
        if sub in GIT_READ:
            if any(t.startswith(("--output", "--ext-diff", "-O")) for t in rest):
                self.opaque_program(words, res, f"git {sub} with an output or helper option")
            return
        if sub in ("branch", "tag", "remote") and all(t in ("-a", "-r", "-v", "-vv", "--list", "-l") for t in rest):
            return
        if sub == "push":
            res.raise_to(Verdict.IRREVERSIBLE, "git push: changes a remote repository")
            return
        if sub in ("pull", "fetch", "clone"):
            res.raise_to(Verdict.UNSURE, f"git {sub}: downloads code and may run hooks")
            return
        if sub not in GIT_LOCAL:
            self.opaque_program(words, res, f"cannot vouch for 'git {sub}'")
            return
        repo = self.cwd
        while repo and repo != repo.parent and not (repo / ".git").exists():
            repo = repo.parent
        if not repo or not (repo / ".git").is_dir() or self.rel(repo) is None or self.excluded(".git"):
            res.raise_to(Verdict.UNSURE, "the git repository is not inside the snapshot")
            return
        res.raise_to(Verdict.REVERSIBLE)
        hooks = repo / ".git" / "hooks"
        if hooks.is_dir() and any(not h.name.endswith(".sample") and os.access(h, os.X_OK) for h in hooks.iterdir()):
            res.raise_to(Verdict.UNSURE, "repository has git hooks that can run any code")
        if sub == "clean" and any(t.startswith("-") and ("x" in t or "X" in t) for t in rest):
            res.raise_to(Verdict.UNSURE, "git clean -x also removes folders that are not snapshotted")
        if sub == "rebase" and any(t in ("-x", "-i") or t.startswith("--exec") for t in rest):
            res.raise_to(Verdict.UNSURE, "git rebase can run commands")
        if sub in ("reset", "checkout", "restore", "clean", "stash", "switch"):
            self.measure(repo, res)


def analyze(text: str, cfg: Config, cwd: str | os.PathLike | None = None) -> Result:
    return Analyzer(cfg, cwd).analyze(text)
