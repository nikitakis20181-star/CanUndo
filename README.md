# canundo

**Know whether you can undo it, before your AI agent runs it.**

[Документация на русском](README.ru.md)

Most "undo for agents" tools promise to bring your files back. But `git push`, `DROP TABLE` or
`curl -X DELETE` cannot be brought back. canundo says so **before** the command runs:

| Verdict | Meaning | What happens |
|---|---|---|
| SAFE | only reads | passes |
| REVERSIBLE | changes only files a snapshot covers | snapshot, then passes |
| NOT GUARANTEED | scripts, variables, paths outside the project | snapshot, asks you |
| IRREVERSIBLE | network, database, system, cloud | asks you |
| BLOCKED | wipes disk, home or the snapshots | denied |

When in doubt it does **not** say "reversible".

## Install

Needs Python 3.11+ and bash (Linux or macOS). No other dependencies.

```bash
pip install .          # or: pipx install .
cd your-project
canundo init --claude-code
canundo doctor
```

## Use

```bash
canundo check "rm -rf src"      # preview, runs nothing
canundo run -- rm -rf build     # check, snapshot, run, show changes
canundo undo                    # back to before the last agent action
canundo redo                    # changed your mind
canundo diff                    # what changed since the last snapshot
canundo restore <id> --path src # restore one folder
canundo drill                   # prove the snapshot can really be restored
canundo report                  # HTML timeline of what the agent tried
```

Also: `snap`, `list`, `log`, `stats`, `gc`, `doctor`. Demo: `./examples/demo.sh`.

`undo` returns the **whole project** to that moment, including your own later edits.
It lists every affected file and asks first; use `--dry-run` or `--path` to be careful.

## How it works

1. A Claude Code `PreToolUse` hook receives each Bash, Write, Edit and Read call.
2. A conservative parser and rule set classify it.
3. Before anything that may change state, files are stored content-addressed (SHA-256, zlib)
   in `~/.canundo`, outside the project.
4. Restore checks stored copies, takes a safety snapshot, writes atomically and compares again.

canundo never auto-approves anything: it only adds "ask" or "deny" on top of the agent's
own permission system. If it cannot check an action, it blocks it.

## Limits

canundo is a safety net, **not a sandbox**. Read [SECURITY.md](SECURITY.md) before relying on it.

## License

MIT
