"""Command line interface."""
from __future__ import annotations

import argparse
import json
import shlex
import shutil
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

from . import __version__, config, guard, hook, report
from .analyze import Analyzer, Verdict
from .store import Store, StoreError

MATCHER = "Bash|Write|Edit|MultiEdit|NotebookEdit|Read"


def human(size: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024


def confirm(question: str, assume_yes: bool) -> bool:
    if assume_yes:
        return True
    if not sys.stdin.isatty():
        print("Not an interactive terminal; re-run with --yes to confirm.", file=sys.stderr)
        return False
    return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")


def printable(text: str) -> str:
    """Commands and file names must not be able to repaint the terminal."""
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)


def show_changes(changes, limit: int = 30) -> None:
    rows = ([("+", p) for p in changes.added] + [("-", p) for p in changes.removed]
            + [("~", p) for p in changes.modified])
    for mark, path in rows[:limit]:
        print(f"  {mark} {printable(path)}")
    if len(rows) > limit:
        print(f"  ... and {len(rows) - limit} more")


def cmd_init(cfg, args) -> int:
    path = cfg.root / config.CONFIG_NAME
    if not path.exists():
        path.write_text(config.TEMPLATE, encoding="utf-8")
        print(f"created {path.name}")
    if args.claude_code:
        settings_path = cfg.root / ".claude" / "settings.local.json"
        settings = json.loads(settings_path.read_text()) if settings_path.exists() else {}
        groups = settings.setdefault("hooks", {}).setdefault("PreToolUse", [])
        if not any("canundo" in json.dumps(g) for g in groups):
            exe = shutil.which("canundo")
            command = f"{shlex.quote(exe)} hook" if exe else f"{shlex.quote(sys.executable)} -m canundo hook"
            groups.append({"matcher": MATCHER, "hooks": [{"type": "command", "command": command, "onFailure": "block"}]})
            settings_path.parent.mkdir(exist_ok=True)
            settings_path.write_text(json.dumps(settings, indent=2) + "\n")
            print(f"hook added to {settings_path.relative_to(cfg.root)}")
        else:
            print("hook already installed")
    snap = Store(cfg).snapshot("init")
    print(f"first snapshot {snap['id']}: {len(snap['entries'])} entries")
    if snap["skipped"]:
        print(f"NOT protected (too large or unreadable): {', '.join(snap['skipped'][:5])}")
    return 0


def cmd_check(cfg, args) -> int:
    result = Analyzer(cfg, Path.cwd()).analyze(args.command)
    print(guard.LABEL[result.verdict])
    for reason in result.reasons:
        print(f"  - {printable(reason)}")
    if result.files:
        print(f"  affects up to {result.files} files ({human(result.bytes)}) in the project")
    return 0 if result.verdict <= Verdict.REVERSIBLE else 1


def cmd_run(cfg, args) -> int:
    parts = args.argv[1:] if args.argv[:1] == ["--"] else args.argv
    if not parts:
        print("usage: canundo run -- <command>", file=sys.stderr)
        return 2
    command = parts[0] if len(parts) == 1 else shlex.join(parts)
    decision = guard.guard_command(cfg, command, Path.cwd())
    print(printable(decision.message), file=sys.stderr)
    if decision.action == "deny":
        return 126
    if decision.action == "ask" and not confirm("Run it anyway?", args.yes):
        return 126
    code = subprocess.run(["bash", "-c", command]).returncode
    if decision.snapshot:
        store = Store(cfg)
        changes = store.changes(store.get(decision.snapshot))
        if changes:
            print(f"changed (undo with: canundo restore {decision.snapshot}):", file=sys.stderr)
            show_changes(changes)
    return code


def cmd_snap(cfg, args) -> int:
    snap = Store(cfg).snapshot(args.message)
    print(f"{snap['id']}  {len(snap['entries'])} entries")
    return 0


def cmd_list(cfg, args) -> int:
    snaps = Store(cfg).all()[: args.n]
    for m in snaps:
        when = time.strftime("%m-%d %H:%M:%S", time.localtime(m["time"]))
        print(f"{m['id']}  {when}  {m['kind']:<6} {printable(m['label'])[:70]}")
    if not snaps:
        print("no snapshots yet")
    return 0


def cmd_diff(cfg, args) -> int:
    store = Store(cfg)
    snap = store.get(args.id) if args.id else next(iter(store.all()), None)
    if not snap:
        raise StoreError("no snapshots yet")
    changes = store.changes(snap)
    print(f"since {snap['id']} ({printable(snap['label'])[:60]}):")
    show_changes(changes, limit=200)
    if not changes:
        print("  nothing changed")
    return 0


def do_restore(store: Store, snap: dict, only: str | None, args) -> int:
    changes = store.changes(snap, only)
    if not changes:
        print("nothing to restore: files already match")
        return 0
    print(f"restore to {snap['id']} (before: {printable(snap['label'])[:60]})")
    print("  + will be deleted, - will be brought back, ~ will be reverted")
    show_changes(changes)
    if args.dry_run or not confirm("Apply?", args.yes):
        return 0 if args.dry_run else 1
    safety = store.snapshot(f"before restoring {snap['id']}", kind="safety")
    problems = store.restore(snap, only)
    store.log(event="restore", what=snap["id"], snapshot=safety["id"])
    for problem in problems:
        print(f"  ! {printable(problem)}", file=sys.stderr)
    print("restore INCOMPLETE" if problems else "restored and verified")
    print(f"changed your mind? canundo redo  (saved as {safety['id']})")
    return 1 if problems else 0


def cmd_restore(cfg, args) -> int:
    store = Store(cfg)
    only = None
    if args.path:
        full = Path(args.path).absolute()
        try:
            only = full.resolve().relative_to(cfg.root).as_posix()
        except ValueError:
            raise StoreError(f"{args.path} is outside the project") from None
        only = None if only == "." else only
    return do_restore(store, store.get(args.id), only, args)


def cmd_undo(cfg, args) -> int:
    store = Store(cfg)
    snaps = [m for m in store.all() if m["kind"] == "auto"]
    if not 1 <= args.steps <= len(snaps):
        raise StoreError(f"there are only {len(snaps)} recorded actions")
    return do_restore(store, snaps[args.steps - 1], None, args)


def cmd_redo(cfg, args) -> int:
    store = Store(cfg)
    snap = next((m for m in store.all() if m["kind"] == "safety"), None)
    if not snap:
        raise StoreError("nothing to redo")
    return do_restore(store, snap, None, args)


def cmd_log(cfg, args) -> int:
    for r in Store(cfg).journal()[-args.n:]:
        when = time.strftime("%m-%d %H:%M:%S", time.localtime(r["time"]))
        print(f"{when}  {r.get('verdict') or r.get('event', ''):<12} {printable(r.get('what', ''))[:80]}")
    return 0


def cmd_report(cfg, args) -> int:
    out = Path(args.output)
    out.write_text(report.render(cfg.root.name, Store(cfg).journal()), encoding="utf-8")
    print(f"written {out}")
    return 0


def cmd_stats(cfg, args) -> int:
    store = Store(cfg)
    counts = Counter(r.get("verdict") for r in store.journal() if r.get("verdict"))
    for verdict in Verdict:
        if counts[verdict.name]:
            print(f"{verdict.name:<13}{counts[verdict.name]}")
    print(f"snapshots    {len(store.all())}")
    print(f"disk used    {human(store.size())}")
    return 0


def cmd_drill(cfg, args) -> int:
    store = Store(cfg)
    snap = store.get(args.id) if args.id else next(iter(store.all()), None)
    if not snap:
        raise StoreError("no snapshots yet")
    count, problems = store.drill(snap)
    for problem in problems:
        print(f"  ! {printable(problem)}")
    for rel in snap["skipped"]:
        print(f"  not in snapshot: {printable(rel)}")
    print(f"{snap['id']}: {count} files verified, {len(problems)} damaged")
    return 1 if problems else 0


def cmd_doctor(cfg, args) -> int:
    ok = True

    def line(good: bool, text: str) -> None:
        nonlocal ok
        ok = ok and good
        print(f"[{'ok' if good else '!!'}] {text}")

    store = Store(cfg)
    settings = [cfg.root / ".claude" / n for n in ("settings.json", "settings.local.json")]
    line(True, f"project: {cfg.root}")
    line(cfg.root not in store.dir.parents, f"snapshots stored outside the project: {store.dir}")
    line(any(p.exists() and "canundo" in p.read_text() for p in settings), "Claude Code hook installed")
    line(bool(shutil.which("bash")), "bash available")
    line(bool(store.all()), "at least one snapshot exists")
    return 0 if ok else 1


def cmd_gc(cfg, args) -> int:
    removed, freed = Store(cfg).gc(args.keep)
    print(f"removed {removed} snapshots, freed {human(freed)}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="canundo", description="Know whether you can undo it, before your agent runs it.")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--root", help="project folder (default: detected)")
    sub = parser.add_subparsers(dest="name", required=True)

    def add(name, func, help_text):
        p = sub.add_parser(name, help=help_text)
        p.set_defaults(func=func)
        return p

    add("init", cmd_init, "set up this project").add_argument("--claude-code", action="store_true")
    add("check", cmd_check, "preview a command without running it").add_argument("command")
    p = add("run", cmd_run, "check, snapshot, then run a command")
    p.add_argument("--yes", action="store_true")
    p.add_argument("argv", nargs=argparse.REMAINDER)
    add("snap", cmd_snap, "take a snapshot now").add_argument("-m", "--message", default="manual")
    add("list", cmd_list, "list snapshots").add_argument("-n", type=int, default=20)
    add("diff", cmd_diff, "what changed since a snapshot").add_argument("id", nargs="?")
    for name, func, text in (("restore", cmd_restore, "return to a snapshot"),
                             ("undo", cmd_undo, "return to before the last agent action"),
                             ("redo", cmd_redo, "cancel the last restore")):
        p = add(name, func, text)
        if name == "restore":
            p.add_argument("id")
            p.add_argument("--path", help="restore only this file or folder")
        if name == "undo":
            p.add_argument("steps", nargs="?", type=int, default=1)
        p.add_argument("--dry-run", action="store_true")
        p.add_argument("--yes", action="store_true")
    add("log", cmd_log, "journal of checked actions").add_argument("-n", type=int, default=30)
    add("report", cmd_report, "HTML timeline").add_argument("-o", "--output", default="canundo-report.html")
    add("stats", cmd_stats, "counts and disk usage")
    add("drill", cmd_drill, "prove that a snapshot can be restored").add_argument("id", nargs="?")
    add("doctor", cmd_doctor, "check the installation")
    add("gc", cmd_gc, "delete old snapshots").add_argument("--keep", type=int, default=50)
    add("hook", None, "used by Claude Code")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.name == "hook":
        return hook.run()
    try:
        cfg = config.load(args.root or config.find_root())
        return args.func(cfg, args)
    except (config.ConfigError, StoreError, OSError, ValueError) as exc:
        print(f"canundo: {exc}", file=sys.stderr)
        return 2
