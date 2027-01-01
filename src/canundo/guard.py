"""The decision point shared by the CLI and the agent hook."""
from __future__ import annotations

import os
from dataclasses import dataclass

from .analyze import Analyzer, Result, Verdict
from .config import Config
from .shell import Word
from .store import Store

LABEL = {
    Verdict.SAFE: "SAFE (reads only)",
    Verdict.REVERSIBLE: "REVERSIBLE (snapshot covers it)",
    Verdict.UNSURE: "NOT GUARANTEED (may not be fully undone)",
    Verdict.IRREVERSIBLE: "IRREVERSIBLE (cannot be undone)",
    Verdict.FORBIDDEN: "BLOCKED (catastrophic)",
}


@dataclass
class Decision:
    action: str            # "pass" | "ask" | "deny"
    result: Result
    snapshot: str | None = None

    @property
    def message(self) -> str:
        why = "; ".join(self.result.reasons) or "changes stay inside the project"
        extra = f" Snapshot {self.snapshot} taken first." if self.snapshot else ""
        return f"canundo: {LABEL[self.result.verdict]}: {why}.{extra}"


def action_for(result: Result, cfg: Config) -> str:
    if result.verdict == Verdict.FORBIDDEN:
        return "deny"
    if result.verdict <= Verdict.REVERSIBLE:
        return "pass"
    if result.verdict == Verdict.UNSURE and cfg.unknown == "deny":
        return "deny"
    return "ask"


def _finish(cfg: Config, result: Result, label: str, source: str, snapshot: bool = True) -> Decision:
    decision = Decision(action_for(result, cfg), result)
    if result.verdict == Verdict.SAFE:
        return decision
    store = Store(cfg)
    if snapshot and decision.action != "deny":
        decision.snapshot = store.snapshot(label, kind="auto")["id"]
    store.log(source=source, what=label, verdict=result.verdict.name, action=decision.action,
              reasons=result.reasons, files=result.files, snapshot=decision.snapshot)
    return decision


def guard_command(cfg: Config, command: str, cwd=None, source="cli") -> Decision:
    result = Analyzer(cfg, cwd).analyze(command)
    return _finish(cfg, result, command, source)


def guard_write(cfg: Config, path: str, cwd=None, source="hook") -> Decision:
    analyzer = Analyzer(cfg, cwd)
    result = Result()
    analyzer.target(Word(os.fspath(path)), result, follow=True)
    return _finish(cfg, result, f"write {path}", source)


def guard_read(cfg: Config, path: str, cwd=None, source="hook") -> Decision:
    analyzer = Analyzer(cfg, cwd)
    result = Result()
    if analyzer.is_sensitive(analyzer.resolve(path, follow=True)) or analyzer.is_sensitive(analyzer.resolve(path, follow=False)):
        result.raise_to(Verdict.UNSURE, f"reads a sensitive file: {os.path.basename(path)} (secrets cannot be un-read)")
    return _finish(cfg, result, f"read {path}", source, snapshot=False)
