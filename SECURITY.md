# Threat model

**Designed for:** an agent that makes an honest mistake.
**Not designed for:** an agent or person actively trying to escape. Use a container or VM for that.

## What canundo cannot do
- Undo network, database, cloud or system effects. It only warns.
- Restore excluded folders (`node_modules`, virtualenvs, caches) or files above the size limit.
- Restore files outside the project, file ownership, extended attributes or hard-link relations.
- Guarantee a consistent copy of a database file that is being written while the snapshot is taken.
- See what a program does internally (`python x.py`, `make`): these are never called reversible
  unless you list them in `trusted`. Trusting a command means trusting its code.
- Catch every read of a secret: a recursive search can still read `.env`.
- Check tools it is not hooked into (for example MCP tools).
- Fully parse bash. Unknown constructs are reported as not guaranteed.
- Protect against changes made between the check and the execution (parallel processes).

## Where your data goes
Snapshots contain your files **including secrets**, stored unencrypted in `~/.canundo`
(folder permissions 0700). Nothing is sent over the network.

## Reporting a bypass
Open an issue with the command, the verdict you got and the verdict you expected.
Every confirmed bypass should become a test in `tests/`.
