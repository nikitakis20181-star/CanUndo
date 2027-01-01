"""Content-addressed snapshots kept outside the project, with verified restore."""
from __future__ import annotations

import contextlib
import fnmatch
import hashlib
import json
import os
import secrets
import shutil
import stat
import tempfile
import time
import zlib
from dataclasses import dataclass, field
from pathlib import Path

from .config import Config, canundo_home

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None

CHUNK = 1 << 20


class StoreError(Exception):
    pass


@dataclass
class Changes:
    added: list[str] = field(default_factory=list)     # exist now, not in snapshot
    removed: list[str] = field(default_factory=list)   # in snapshot, gone now
    modified: list[str] = field(default_factory=list)

    def __bool__(self) -> bool:
        return bool(self.added or self.removed or self.modified)


def _under(path: str, parents) -> bool:
    return any(path == p or path.startswith(p + "/") for p in parents)


class Store:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.root = cfg.root
        self.dir = cfg.store_dir
        self.objects = self.dir / "objects"
        self.snapshots = self.dir / "snapshots"
        self.journal_path = self.dir / "journal.jsonl"
        for path in (canundo_home(), self.dir, self.objects, self.snapshots):
            path.mkdir(mode=0o700, parents=True, exist_ok=True)

    @contextlib.contextmanager
    def lock(self):
        with open(self.dir / "lock", "a") as handle:
            if fcntl:
                fcntl.flock(handle, fcntl.LOCK_EX)
            yield

    # ---- objects ---------------------------------------------------------
    def _object(self, digest: str) -> Path:
        return self.objects / digest[:2] / digest[2:]

    def _put(self, path: str) -> str:
        fd, tmp = tempfile.mkstemp(dir=self.objects)
        sha, packer = hashlib.sha256(), zlib.compressobj(1)
        try:
            with os.fdopen(fd, "wb") as out, open(path, "rb") as src:
                while chunk := src.read(CHUNK):
                    sha.update(chunk)
                    out.write(packer.compress(chunk))
                out.write(packer.flush())
            digest = sha.hexdigest()
            target = self._object(digest)
            target.parent.mkdir(mode=0o700, exist_ok=True)
            os.replace(tmp, target)
            return digest
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def _get(self, digest: str, out) -> None:
        sha, unpacker = hashlib.sha256(), zlib.decompressobj()
        try:
            with open(self._object(digest), "rb") as src:
                while chunk := src.read(CHUNK):
                    data = unpacker.decompress(chunk)
                    sha.update(data)
                    out.write(data)
            data = unpacker.flush()
        except (OSError, zlib.error) as exc:
            raise StoreError(f"stored copy is missing or damaged: {digest[:12]} ({exc})") from exc
        sha.update(data)
        out.write(data)
        if sha.hexdigest() != digest:
            raise StoreError(f"stored copy is damaged: {digest[:12]}")

    # ---- scanning --------------------------------------------------------
    def _excluded(self, rel: str, name: str, is_dir: bool, patterns) -> bool:
        return any((is_dir and fnmatch.fnmatch(name, p)) or fnmatch.fnmatch(rel, p) for p in patterns)

    def scan(self, patterns, *, save: bool) -> tuple[dict, list[str]]:
        """Return (entries, skipped). With save=True file contents are stored."""
        entries: dict[str, dict] = {}
        skipped: list[str] = []
        index_path = self.dir / "index.json"
        index = {}
        if save:
            with contextlib.suppress(OSError, ValueError):
                index = json.loads(index_path.read_text())
        fresh: dict[str, list] = {}
        home = str(canundo_home())
        stack = [""]
        while stack:
            base = stack.pop()
            try:
                children = list(os.scandir(self.root / base))
            except OSError:
                skipped.append(base or ".")
                continue
            for child in children:
                rel = f"{base}/{child.name}" if base else child.name
                try:
                    info = child.stat(follow_symlinks=False)
                    mode = stat.S_IMODE(info.st_mode)
                    if stat.S_ISLNK(info.st_mode):
                        if not self._excluded(rel, child.name, False, patterns):
                            entries[rel] = {"t": "l", "to": os.readlink(child.path)}
                    elif stat.S_ISDIR(info.st_mode):
                        if child.path == home or self._excluded(rel, child.name, True, patterns):
                            continue
                        entries[rel] = {"t": "d", "m": mode}
                        stack.append(rel)
                    elif self._excluded(rel, child.name, False, patterns):
                        continue
                    elif not stat.S_ISREG(info.st_mode) or info.st_size > self.cfg.max_bytes:
                        skipped.append(rel)
                    else:
                        key = [info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_ino]
                        cached = index.get(rel)
                        # Very recent files are always re-read: timestamps are too coarse to trust.
                        settled = time.time_ns() - info.st_mtime_ns > 2_000_000_000
                        if cached and cached[:4] == key and settled and self._object(cached[4]).exists():
                            digest = cached[4]
                        elif save:
                            digest = self._put(child.path)
                        else:
                            sha = hashlib.sha256()
                            with open(child.path, "rb") as src:
                                while chunk := src.read(CHUNK):
                                    sha.update(chunk)
                            digest = sha.hexdigest()
                        fresh[rel] = key + [digest]
                        entries[rel] = {"t": "f", "h": digest, "m": mode, "s": info.st_size}
                except OSError:
                    skipped.append(rel)
        if save:
            index_path.write_text(json.dumps(fresh))
        return entries, skipped

    # ---- snapshots -------------------------------------------------------
    def snapshot(self, label: str, kind: str = "manual") -> dict:
        with self.lock():
            entries, skipped = self.scan(self.cfg.exclude, save=True)
            now = time.time()
            snap_id = f"{time.strftime('%Y%m%d-%H%M%S', time.localtime(now))}-{secrets.token_hex(3)}"
            manifest = {"id": snap_id, "time": now, "label": label, "kind": kind,
                        "exclude": list(self.cfg.exclude), "skipped": skipped, "entries": entries}
            tmp = self.snapshots / f".{snap_id}"
            tmp.write_text(json.dumps(manifest))
            os.replace(tmp, self.snapshots / f"{snap_id}.json")
            return manifest

    def all(self) -> list[dict]:
        out = []
        for path in self.snapshots.glob("*.json"):
            with contextlib.suppress(OSError, ValueError):
                out.append(json.loads(path.read_text()))
        return sorted(out, key=lambda m: m["time"], reverse=True)

    def get(self, prefix: str) -> dict:
        found = [m for m in self.all() if m["id"].startswith(prefix) or m["id"].endswith(prefix)]
        if len(found) != 1:
            raise StoreError(f"{'no' if not found else 'more than one'} snapshot matches '{prefix}'")
        return found[0]

    def changes(self, manifest: dict, only: str | None = None) -> Changes:
        """Differences between the snapshot and the project as it is now."""
        patterns = set(manifest["exclude"]) | set(self.cfg.exclude)
        now, skipped = self.scan(patterns, save=False)
        was = manifest["entries"]
        # Never treat anything as "new" if we did not manage to record it back then.
        protected = set(manifest["skipped"]) | set(skipped)
        if "." in protected:
            raise StoreError("the project folder could not be read completely")

        def wanted(p: str) -> bool:
            if only and not _under(p, [only]):
                return False
            if _under(p, protected):
                return False
            parts = p.split("/")
            # Paths excluded today are left alone even if an older snapshot has them.
            return not any(self._excluded("/".join(parts[:i + 1]), parts[i],
                                          i < len(parts) - 1, patterns)
                           for i in range(len(parts)))

        def same(a: dict, b: dict) -> bool:
            return all(a.get(k) == b.get(k) for k in ("t", "h", "m", "to"))

        return Changes(
            added=sorted(p for p in now if p not in was and wanted(p)),
            removed=sorted(p for p in was if p not in now and wanted(p)),
            modified=sorted(p for p in was if p in now and not same(was[p], now[p]) and wanted(p)),
        )

    # ---- restore ---------------------------------------------------------
    def _safe_parent(self, rel: str) -> Path:
        """Parent folder of rel, refusing to write through a symlink."""
        path = self.root / rel
        parent = path.parent
        current = self.root
        for part in Path(rel).parts[:-1]:
            current = current / part
            if current.is_symlink():
                raise StoreError(f"will not write through a link: {current}")
            current.mkdir(exist_ok=True)
        return parent

    def restore(self, manifest: dict, only: str | None = None) -> list[str]:
        """Bring the project back to the snapshot. Returns a list of problems."""
        was = manifest["entries"]
        with self.lock():
            # Check every needed object before touching the project.
            plan = self.changes(manifest, only)
            for rel in plan.removed + plan.modified:
                if was[rel]["t"] == "f" and not self._object(was[rel]["h"]).exists():
                    raise StoreError(f"stored copy is missing for {rel}; nothing was changed")
            problems: list[str] = []

            def remove(rel: str) -> None:
                path = self.root / rel
                try:
                    self._safe_parent(rel)
                    if path.is_dir() and not path.is_symlink():
                        path.rmdir()
                    else:
                        path.unlink(missing_ok=True)
                except (OSError, StoreError) as exc:
                    problems.append(f"{rel}: {exc}")

            for rel in sorted(plan.added, key=lambda p: -p.count("/")):
                remove(rel)
            for rel in sorted(plan.removed + plan.modified, key=lambda p: (p.count("/"), p)):
                entry, path = was[rel], self.root / rel
                try:
                    parent = self._safe_parent(rel)
                    exists = os.path.lexists(path)
                    is_dir = exists and path.is_dir() and not path.is_symlink()
                    if exists and is_dir != (entry["t"] == "d"):
                        path.rmdir() if is_dir else path.unlink()
                    if entry["t"] == "d":
                        path.mkdir(exist_ok=True)
                        os.chmod(path, entry["m"] | 0o700)
                    elif entry["t"] == "l":
                        path.unlink(missing_ok=True)
                        os.symlink(entry["to"], path)
                    else:
                        fd, tmp = tempfile.mkstemp(dir=parent, prefix=".canundo-")
                        try:
                            with os.fdopen(fd, "wb") as out:
                                self._get(entry["h"], out)
                            os.chmod(tmp, entry["m"])
                            os.replace(tmp, path)
                        finally:
                            if os.path.exists(tmp):
                                os.unlink(tmp)
                except (OSError, StoreError) as exc:
                    problems.append(f"{rel}: {exc}")
            for rel in sorted(plan.removed + plan.modified, key=lambda p: -p.count("/")):
                if was[rel]["t"] == "d":
                    with contextlib.suppress(OSError):
                        os.chmod(self.root / rel, was[rel]["m"])

            # Trust nothing: compare again.
            left = self.changes(manifest, only)
            for rel in left.added + left.removed + left.modified:
                if not any(p.startswith(f"{rel}:") for p in problems):
                    problems.append(f"{rel}: still differs after restore")
            return problems

    def drill(self, manifest: dict) -> tuple[int, list[str]]:
        """Unpack every stored file into the void and check its checksum."""
        problems, count = [], 0
        with tempfile.TemporaryFile() as sink:
            for rel, entry in manifest["entries"].items():
                if entry["t"] != "f":
                    continue
                sink.seek(0)
                sink.truncate()
                try:
                    self._get(entry["h"], sink)
                    count += 1
                except StoreError as exc:
                    problems.append(f"{rel}: {exc}")
        return count, problems

    # ---- journal and cleanup --------------------------------------------
    def log(self, **record) -> None:
        record.setdefault("time", time.time())
        with self.lock(), open(self.journal_path, "a", encoding="utf-8") as out:
            out.write(json.dumps(record, ensure_ascii=False) + "\n")

    def journal(self) -> list[dict]:
        records = []
        with contextlib.suppress(OSError):
            for line in self.journal_path.read_text(encoding="utf-8").splitlines():
                with contextlib.suppress(ValueError):
                    records.append(json.loads(line))
        return records

    def size(self) -> int:
        return sum(f.stat().st_size for f in self.dir.rglob("*") if f.is_file())

    def gc(self, keep: int) -> tuple[int, int]:
        if keep < 1:
            raise StoreError("keep at least one snapshot")
        with self.lock():
            snaps = self.all()
            used = {e["h"] for m in snaps[:keep] for e in m["entries"].values() if e["t"] == "f"}
            for manifest in snaps[keep:]:
                (self.snapshots / f"{manifest['id']}.json").unlink(missing_ok=True)
            freed = 0
            for path in self.objects.glob("*/*"):
                if path.parent.name + path.name not in used:
                    freed += path.stat().st_size
                    path.unlink()
            return len(snaps[keep:]), freed

    def purge(self) -> None:
        shutil.rmtree(self.dir)
