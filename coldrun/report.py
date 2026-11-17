"""Report renderers. Every untrusted field is escaped for its context.

The HTML report is fully offline: no CDN, no inline script, no data: URLs,
no user-supplied attributes. Filesystem paths, argv and agent output are
untrusted input and are rendered as text nodes only.
"""

from __future__ import annotations

from typing import Any

from .util import canonical_json, html_text, sanitize_display

STYLE = """
:root{color-scheme:light dark}
body{font:15px/1.55 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;background:#f7f7f5;color:#18181b}
main{max-width:960px;margin:0 auto;padding:40px 24px 80px}
h1{font-size:28px;margin:0 0 4px}h2{font-size:19px;margin:34px 0 10px;border-bottom:1px solid #d4d4d8;padding-bottom:6px}
p{margin:8px 0}.meta{color:#52525b;font-size:13px}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:600;background:#e4e4e7;color:#27272a}
.ok{background:#dcfce7;color:#166534}.bad{background:#fee2e2;color:#991b1b}.warn{background:#fef9c3;color:#854d0e}.gray{background:#e4e4e7;color:#3f3f46}
table{border-collapse:collapse;width:100%;margin:10px 0;font-size:13px}
th,td{text-align:left;border:1px solid #d4d4d8;padding:7px 9px;vertical-align:top;word-break:break-word}
th{background:#e4e4e7}code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;background:#ececeb;padding:1px 4px;border-radius:3px}
ul{margin:8px 0;padding-left:20px}li{margin:4px 0}
.notice{border:1px solid #f59e0b;background:#fffbeb;padding:12px 14px;border-radius:8px;margin:14px 0}
footer{margin-top:40px;color:#71717a;font-size:12px}
"""


def _badge(state: str) -> str:
    css = {
        "PASS": "ok",
        "FAIL": "bad",
        "INCOMPLETE": "warn",
        "UNVERIFIABLE": "gray",
        "CONVERGED": "ok",
        "DIVERGED": "bad",
    }.get(state, "gray")
    return f'<span class="badge {css}">{html_text(state)}</span>'


def _md_cell(value: Any) -> str:
    """Escape for Markdown tables AND for HTML renderers of that Markdown.

    A Markdown viewer can turn a raw `<script>` in a table cell into a live
    tag, so angle brackets and ampersands become entities before escaping pipes.
    """
    text = sanitize_display(str(value))
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = text.replace("|", "\\|").replace("\n", " ").replace("`", "&#96;")
    return text[:600]


def render_json(result: dict) -> str:
    return canonical_json(result) + "\n"


def render_markdown(result: dict) -> str:
    lines: list[str] = []
    run = result.get("run", {})
    cmp = result.get("comparison", {})
    claims = result.get("claims", [])
    lines.append("# coldrun receipt")
    lines.append("")
    lines.append(f"Schema: `{result.get('schema')}`  ")
    lines.append(f"Version: `{run.get('version')}`  ")
    lines.append(f"Started: `{run.get('started')}`  ")
    lines.append(f"Command: `{_md_cell(run.get('argv'))}`  ")
    lines.append(f"Config SHA-256: `{run.get('config_sha256')}`")
    lines.append("")
    lines.append(f"Verdict: **{'CONVERGED' if cmp.get('converged') else 'DIVERGED'}**  ")
    lines.append(f"Observation status: **{_md_cell(cmp.get('status', 'UNKNOWN'))}**  ")
    lines.append(f"Exit code: `{result.get('exit_code')}`")
    lines.append("")
    lines.append("## Normalizations applied")
    lines.append("")
    norms = cmp.get("normalizations", [])
    if norms:
        for item in norms:
            lines.append(f"- {_md_cell(item)}")
    else:
        lines.append("None recorded.")
    lines.append("")
    lines.append("## What this proves")
    lines.append("")
    lines.append(
        "The receipt records one observed run and one cold run from the same starting tree. "
        "A divergence names inputs the observed run may have used without declaring them. "
        "A match says only that no divergence appeared inside the observation boundary."
    )
    lines.append("")
    lines.append("## Divergences")
    lines.append("")
    divergences = cmp.get("divergences", [])
    if not divergences:
        lines.append("None observed.")
    else:
        lines.append("| Kind | Observed | Cold | Detail |")
        lines.append("| --- | --- | --- | --- |")
        for item in divergences:
            lines.append(
                f"| {_md_cell(item.get('kind'))} | {_md_cell(item.get('observed'))} | "
                f"{_md_cell(item.get('cold'))} | {_md_cell(item.get('detail'))} |"
            )
    lines.append("")
    lines.append("## Ambient dependency candidates")
    lines.append("")
    candidates = cmp.get("ambient_candidates", [])
    if not candidates:
        lines.append("None surfaced.")
    else:
        lines.append("| Kind | Name | Evidence |")
        lines.append("| --- | --- | --- |")
        for item in candidates[:100]:
            lines.append(
                f"| {_md_cell(item.get('kind'))} | {_md_cell(item.get('name'))} | {_md_cell(item.get('evidence'))} |"
            )
    lines.append("")
    lines.append("## Claims")
    lines.append("")
    if not claims:
        lines.append("No claims file supplied. Nothing was gated.")
    else:
        lines.append("| Claim | State | Reason | Coverage |")
        lines.append("| --- | --- | --- | --- |")
        for item in claims:
            lines.append(
                f"| {_md_cell(item.get('name'))} | {_md_cell(item.get('state'))} | "
                f"{_md_cell(item.get('reason'))} | {_md_cell(item.get('coverage'))} |"
            )
    lines.append("")
    lines.append("## Coverage gaps and limits")
    lines.append("")
    for gap in result.get("coverage_gaps", []):
        lines.append(f"- {_md_cell(gap)}")
    lines.append("")
    ledger = result.get("ledger", {})
    lines.append("## Ledger")
    lines.append("")
    lines.append(f"Head SHA-256: `{ledger.get('head')}`  ")
    lines.append(f"Integrity: {_md_cell(ledger.get('integrity'))}  ")
    lines.append(f"Authenticity: {_md_cell(ledger.get('authenticity'))}  ")
    lines.append("Store the head hash somewhere else if truncation matters to you.")
    lines.append("")
    lines.append("## What coldrun cannot prove")
    lines.append("")
    for line in result.get("cannot_prove", []):
        lines.append(f"- {_md_cell(line)}")
    lines.append("")
    return "\n".join(lines)


def render_html(result: dict) -> str:
    parts: list[str] = []
    parts.append("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">")
    parts.append('<meta name="viewport" content="width=device-width,initial-scale=1">')
    parts.append("<title>coldrun receipt</title>")
    parts.append(f"<style>{STYLE}</style></head><body><main>")
    parts.append("<h1>coldrun receipt</h1>")
    run = result.get("run", {})
    parts.append(
        f'<p class="meta">Schema {html_text(result.get("schema"))} · '
        f'version {html_text(run.get("version"))} · started {html_text(run.get("started"))} · '
        f'exit {html_text(result.get("exit_code"))}</p>'
    )
    cmp = result.get("comparison", {})
    verdict = "CONVERGED" if cmp.get("converged") else "DIVERGED"
    parts.append(f"<p>Verdict: {_badge(verdict)} · observation status: "
                 f"{_badge(str(cmp.get('status', 'UNKNOWN')))}</p>")
    parts.append("<h2>Normalizations applied</h2><ul>")
    norms = cmp.get("normalizations", [])
    if norms:
        for item in norms:
            parts.append("<li>" + html_text(item) + "</li>")
    else:
        parts.append("<li>None recorded.</li>")
    parts.append("</ul>")
    parts.append(f"<p>Command: <code>{html_text(run.get('argv'))}</code></p>")
    parts.append(f"<p>Config SHA-256: <code>{html_text(run.get('config_sha256'))}</code></p>")

    parts.append('<div class="notice"><strong>Read this first.</strong> '
                 "A matching cold run does not prove reproducibility or safety. "
                 "A divergence does not name a bug. Both describe observations inside a limited boundary.</div>")

    parts.append("<h2>Divergences</h2>")
    divergences = cmp.get("divergences", [])
    if not divergences:
        parts.append("<p>None observed.</p>")
    else:
        parts.append("<table><tr><th>Kind</th><th>Observed</th><th>Cold</th><th>Detail</th></tr>")
        for item in divergences:
            parts.append(
                "<tr><td>" + html_text(item.get("kind")) + "</td><td><code>" + html_text(item.get("observed"))
                + "</code></td><td><code>" + html_text(item.get("cold")) + "</code></td><td>"
                + html_text(item.get("detail")) + "</td></tr>"
            )
        parts.append("</table>")

    parts.append("<h2>Ambient dependency candidates</h2>")
    candidates = cmp.get("ambient_candidates", [])
    if not candidates:
        parts.append("<p>None surfaced.</p>")
    else:
        parts.append("<table><tr><th>Kind</th><th>Name</th><th>Evidence</th></tr>")
        for item in candidates[:100]:
            parts.append(
                "<tr><td>" + html_text(item.get("kind")) + "</td><td><code>" + html_text(item.get("name"))
                + "</code></td><td>" + html_text(item.get("evidence")) + "</td></tr>"
            )
        parts.append("</table>")

    parts.append("<h2>Claims</h2>")
    claims = result.get("claims", [])
    if not claims:
        parts.append("<p>No claims file supplied. Nothing was gated.</p>")
    else:
        parts.append("<table><tr><th>Claim</th><th>State</th><th>Reason</th><th>Coverage</th></tr>")
        for item in claims:
            parts.append(
                "<tr><td>" + html_text(item.get("name")) + "</td><td>" + _badge(str(item.get("state")))
                + "</td><td>" + html_text(item.get("reason")) + "</td><td>"
                + html_text(item.get("coverage")) + "</td></tr>"
            )
        parts.append("</table>")

    parts.append("<h2>Coverage gaps</h2><ul>")
    for gap in result.get("coverage_gaps", []):
        parts.append("<li>" + html_text(gap) + "</li>")
    parts.append("</ul>")

    parts.append("<h2>What coldrun cannot prove</h2><ul>")
    for line in result.get("cannot_prove", []):
        parts.append("<li>" + html_text(line) + "</li>")
    parts.append("</ul>")

    ledger = result.get("ledger", {})
    parts.append("<h2>Ledger</h2>")
    parts.append(f"<p>Head SHA-256: <code>{html_text(ledger.get('head'))}</code></p>")
    parts.append(f"<p>Integrity: {html_text(ledger.get('integrity'))} · Authenticity: {html_text(ledger.get('authenticity'))}</p>")
    parts.append("<p>Store the head hash outside this machine to detect truncation or replacement.</p>")
    parts.append("<footer>coldrun · offline report · no scripts, no external resources</footer>")
    parts.append("</main></body></html>")
    return "\n".join(parts)
