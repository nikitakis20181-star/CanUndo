"""A self-contained HTML timeline of what the agent tried to do."""
from __future__ import annotations

import html
import time
from collections import Counter

COLORS = {"REVERSIBLE": "#2e7d32", "UNSURE": "#b26a00", "IRREVERSIBLE": "#c62828",
          "FORBIDDEN": "#6a1b9a"}


def render(project: str, records: list[dict]) -> str:
    counts = Counter(r.get("verdict") for r in records if r.get("verdict"))
    cards = "".join(
        f'<div class="card" style="border-color:{COLORS[v]}"><b>{counts.get(v, 0)}</b>{v.lower()}</div>'
        for v in COLORS)
    rows = []
    for r in reversed(records):
        verdict = r.get("verdict") or r.get("event", "")
        rows.append(
            "<tr><td>{}</td><td style='color:{}'>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>".format(
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r.get("time", 0))),
                COLORS.get(verdict, "#555"), html.escape(str(verdict)),
                html.escape(str(r.get("what", ""))),
                html.escape("; ".join(r.get("reasons", []))),
                html.escape(str(r.get("snapshot") or ""))))
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title>canundo report: {html.escape(project)}</title>
<style>body{{font:15px system-ui,sans-serif;margin:2rem;color:#222}}
.card{{display:inline-block;border-left:6px solid;padding:.5rem 1.2rem;margin:0 1rem 1rem 0;background:#f6f6f6}}
.card b{{display:block;font-size:2rem}}table{{border-collapse:collapse;width:100%}}
td,th{{border-bottom:1px solid #ddd;padding:.4rem;text-align:left;vertical-align:top}}
code{{word-break:break-all}}</style>
<h1>{html.escape(project)}</h1>{cards}
<table><tr><th>Time</th><th>Verdict</th><th>Action</th><th>Why</th><th>Snapshot</th></tr>
{''.join(rows)}</table></html>"""
