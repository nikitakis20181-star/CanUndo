"""Project configuration (.canundo.toml) and well-known paths."""
from __future__ import annotations

import hashlib
import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

CONFIG_NAME = ".canundo.toml"

# Directories that are NOT snapshotted. Deleting them is reported as not fully reversible.
DEFAULT_EXCLUDE = (
    "node_modules", ".venv", "venv", "__pycache__",
    ".mypy_cache", ".pytest_cache", ".ruff_cache",
)

SENSITIVE = (
    ".env", ".env.*", "*.pem", "*.key", "id_rsa*", "id_ed25519*",
    "credentials", "credentials.json", ".netrc", ".npmrc", ".pypirc",
)

TEMPLATE = '''# canundo settings. Changes to this file by an agent require your approval.

# Directory names or path globs that are not snapshotted.
exclude = [%s]

# Files larger than this are not snapshotted (and reported as not reversible).
max_file_mb = 100

# Command prefixes you trust even though canundo cannot see what they do.
# Example: ["pytest", "npm test"]. They still get a snapshot first.
trusted = []

# What to do with commands canundo does not understand: "ask" or "deny".
unknown = "ask"

# Extra file patterns that should not be read or written without approval.
sensitive = []
''' % ", ".join(f'"{x}"' for x in DEFAULT_EXCLUDE)


class ConfigError(Exception):
    pass


@dataclass
class Config:
    root: Path
    exclude: tuple[str, ...] = DEFAULT_EXCLUDE
    max_file_mb: float = 100
    trusted: tuple[str, ...] = ()
    unknown: str = "ask"
    sensitive: tuple[str, ...] = field(default=SENSITIVE)

    @property
    def max_bytes(self) -> int:
        return int(self.max_file_mb * 1024 * 1024)

    @property
    def store_dir(self) -> Path:
        digest = hashlib.sha256(os.fsencode(self.root)).hexdigest()[:16]
        return canundo_home() / f"{self.root.name or 'root'}-{digest}"


def canundo_home() -> Path:
    return Path(os.environ.get("CANUNDO_HOME") or Path.home() / ".canundo").resolve()


def find_root(start: str | os.PathLike | None = None) -> Path:
    """Nearest parent with .canundo.toml, else nearest with .git, else `start`."""
    here = Path(start or os.getcwd()).resolve()
    home = Path.home().resolve()
    for marker in (CONFIG_NAME, ".git"):
        for candidate in (here, *here.parents):
            if candidate == home or candidate.parent == candidate:
                break
            if (candidate / marker).exists():
                return candidate
    return here


def load(root: str | os.PathLike) -> Config:
    root = Path(root).resolve()
    if root == Path.home().resolve() or root.parent == root:
        raise ConfigError(f"refusing to protect {root}: run canundo inside a project folder")
    path = root / CONFIG_NAME
    cfg = Config(root=root)
    if not path.is_file():
        return cfg
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise ConfigError(f"{path}: {exc}") from exc

    def strings(key: str) -> tuple[str, ...]:
        value = data.get(key, [])
        if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
            raise ConfigError(f"{path}: '{key}' must be a list of strings")
        return tuple(value)

    if "exclude" in data:
        cfg.exclude = strings("exclude")
    cfg.trusted = strings("trusted")
    cfg.sensitive = SENSITIVE + strings("sensitive")
    cfg.max_file_mb = data.get("max_file_mb", 100)
    cfg.unknown = data.get("unknown", "ask")
    if not isinstance(cfg.max_file_mb, (int, float)) or cfg.max_file_mb <= 0:
        raise ConfigError(f"{path}: 'max_file_mb' must be a positive number")
    if cfg.unknown not in ("ask", "deny"):
        raise ConfigError(f"{path}: 'unknown' must be \"ask\" or \"deny\"")
    return cfg
