"""A single-file HTML report that opens anywhere and loads nothing from the network."""

from __future__ import annotations

from collections.abc import Iterable
from html import escape
from typing import TextIO

from .. import art
from ..correlate import clusters
from ..models import ERROR, HIT, MISS, Finding
from ..render import FLAGS, KIND, URL_LIMIT, basis, clean, defang, size, via
from .rules import today
from .tables import queried

STYLE = """
:root{color-scheme:light dark;--ground:#f4f5f8;--raised:#fff;--line:#d5d9e2;--text:#1a1e28;--soft:#5a6478;
--malicious:#b81f30;--suspicious:#8f5f00;--benign:#1d7a4f;--neutral:#2d6696}
@media(prefers-color-scheme:dark){:root{--ground:#12151c;--raised:#1a1e28;--line:#2c3240;--text:#e6e9f0;--soft:#98a2b8;
--malicious:#ff6b78;--suspicious:#f5b83d;--benign:#52b788;--neutral:#8fb8de}}
*{box-sizing:border-box}body{margin:0 auto;max-width:1040px;padding:28px 20px 60px;background:var(--ground);color:var(--text);
font:15px/1.55 system-ui,"Segoe UI",sans-serif}header{margin-bottom:28px}
.art{margin:0 0 14px;font:12px/1.2 ui-monospace,Consolas,monospace;overflow-x:auto}h1{margin:0;font:700 24px/1.2 ui-monospace,Consolas,monospace}h2{font-size:17px;margin:32px 0 10px}
p{margin:0}.soft{color:var(--soft);font-size:13px}code,.q{font-family:ui-monospace,Consolas,monospace;font-size:13px;overflow-wrap:anywhere}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%}th{text-align:left;font-size:13px;color:var(--soft);font-weight:400}
td,th{padding:6px 12px 6px 0;border-bottom:1px solid var(--line);vertical-align:top}td.n{text-align:right;font-variant-numeric:tabular-nums}
.card{background:var(--raised);border:1px solid var(--line);border-radius:4px;margin:0 0 14px;overflow:hidden;break-inside:avoid}
.band{display:flex;flex-wrap:wrap;gap:4px 14px;padding:7px 16px;color:#12151c}.band b{font-family:ui-monospace,Consolas,monospace}
.band span:last-child{margin-left:auto;font-size:13px}.malicious>.band{background:#c22f3d;color:#fff}.suspicious>.band{background:#f5b83d}
.clean>.band{background:#52b788}.inconclusive>.band{background:#8fb8de}.unknown>.band{background:#4a5266;color:#fff}
.body{padding:12px 16px 16px}.q{font-weight:600}.body>p+p{margin-top:6px}dl{display:grid;grid-template-columns:max-content 1fr;gap:3px 16px;
margin:12px 0 0}dt{color:var(--soft)}dd{margin:0;min-width:0;overflow-wrap:anywhere}ul{margin:0;padding:0;list-style:none}
.pts{display:inline-block;min-width:34px;font:600 13px ui-monospace,Consolas,monospace}.s-malicious{color:var(--malicious)}
.s-suspicious{color:var(--suspicious)}.s-benign{color:var(--benign)}.s-neutral{color:var(--neutral)}
th.src{vertical-align:bottom;padding-right:4px}th.src span{writing-mode:vertical-rl;transform:rotate(180deg)}td.src{text-align:center;padding-right:4px}
"""


def _t(value: object, limit: int = 400) -> str:
    return escape(clean(value, limit))


def _soft(text: str) -> str:
    return f"<span class=soft>{_t(text, 900)}</span>" if text else ""


def _list(items: Iterable[str]) -> str:
    return "<ul>" + "".join(f"<li>{i}</li>" for i in items) + "</ul>"


def _card(f: Finding) -> str:
    name = f.query if f.kind == "file" else defang(f.query)
    links = {e.source: e.link for e in f.echoes if e.state == HIT and e.link.startswith("https://")}

    def source(key: str) -> str:
        return f'<a href="{escape(links[key])}" rel="noreferrer">{_t(key)}</a>' if key in links else _t(key)

    def said(field: str, values: list[str], shown: list[str] | None = None) -> str:
        return f"{_t(', '.join(shown or values), 1500)} {_soft(basis(f, field, values))}" if values else ""

    rows: list[tuple[str, str]] = []

    def row(label: str, html: str) -> None:
        if html:
            rows.append((label, html))

    row("Why", _list(
        f'<span class="pts s-{r.stance}">{f"{r.points:+d}" if r.points else "·"}</span> {source(r.source)} '
        f'<span class="soft">{_t(r.text)}</span>' for r in f.reasons) if f.reasons else "")  # fmt: skip
    row("Next steps", _list(_t(lead) for lead in f.leads) if f.leads else "")
    row("Changed", _t(f.change))
    row("Context", _list(_t(remark) for remark in f.context) if f.context else "")
    row("Family", _list(
        f"{_t(x.name)} {_soft('conflicting, ' * x.conflicting + 'named by ' + ', '.join(x.sources))}"
        + (f"<br>{_soft('also ' + ', '.join(x.aliases[:5]) + ' [malpedia]')}" if x.aliases else "")
        for x in f.families) if f.families else "")  # fmt: skip
    row("Threat actors", _list(
        f"{_t(claim['actor'])} {_soft('not observed, ' + claim['basis'])}" for claim in f.attribution)
        if f.attribution else "")  # fmt: skip
    row("Detections", _list(f"{_t(v)}: {_t(n)}" for v, n in f.engines.items()) if f.engines else "")
    for kind in ("sha256", "sha1", "md5"):
        row(kind.upper(), f"<code>{f.hashes[kind]}</code>" if kind in f.hashes else "")
    labels = {"file_type": "File type", "product": "Product", "signer": "Signer", "compiled": "Compiled", "imphash": "Imphash",
              "country": "Country", "as_name": "Network", "registrar": "Registrar", "created": "Registered", "ports": "Open ports",
              "software": "Software", "abuse_contact": "Abuse contact"}  # fmt: skip
    for key, label in labels.items():
        row(label, f"{_t(f.facts[key])} {_soft(basis(f, 'facts', [key]))}" if f.facts.get(key) else "")
    row("Size", _t(size(f.facts["size"])) if f.facts.get("size") else "")
    row("Names", said("names", f.names[:8]))
    row(
        "URLs",
        _list(f"<code>{_t(defang(u), URL_LIMIT)}</code> {_soft(basis(f, 'urls', [u]))}" for u in f.urls)
        if f.urls
        else "",
    )
    reported = " to ".join(filter(None, [f.first_seen, f.last_seen]))
    row("Reported", f"{_t(reported)} {_soft(via(*f.origins.get('seen', {}).values()))}" if reported else "")
    row("Tags", said("tags", f.tags[:20]))
    row("ATT&amp;CK", said("techniques", list(f.techniques), [f"{t} {n}".strip() for t, n in f.techniques.items()]))
    row("CVEs", _list(
        f"{_t(c['id'])} {_soft(('exploited [CISA KEV], ' if c['exploited'] else '') + 'from ' + c['origin'])}"
        for c in f.cves) if f.cves else "")  # fmt: skip
    row("YARA", said("yara", f.yara[:15]))
    row("Related", _list(
        f"{_soft(KIND[n['kind']])} <code>{_t(n['value'] if n['kind'] == 'sample' else defang(n['value']), URL_LIMIT)}</code> "
        f"{_soft(basis(f, 'network', [n['value']]))}" for n in f.network[:15]) if f.network else "")  # fmt: skip
    row("Reports", _list(
        f'{_soft(r["date"])} <a href="{escape(r["link"])}" rel="noreferrer">{_t(r["title"])}</a> {_soft(via([r["source"]]))}'
        for r in f.reports if r["link"].startswith("https://")) if f.reports else "")  # fmt: skip
    missed = [e.source for e in f.echoes if e.state == MISS]
    row("Never seen by", _t(", ".join(missed)))
    row("No answer from", _t(", ".join(f"{e.source} ({e.headline})" for e in f.echoes if e.state == ERROR), 900))
    details = "".join(f"<dt>{label}</dt><dd>{html}</dd>" for label, html in rows)
    score = "" if f.rating == "unknown" else f" {f.score}"
    family = f"<span>{_t(f.families[0].name)}</span>" if f.families else ""
    return (
        f'<article class="card {f.rating}" id="{escape(f.query)}"><div class="band"><b>{f.rating}{score}</b>{family}'
        f"<span>{', '.join(_t(FLAGS.get(x, x)) for x in f.flags)}</span></div><div class=body>"
        f'<p class="q">{_t(name)}</p>' + (f'<p class="soft">{_t(f.comment)}</p>' if f.comment else "")
        + f"<p>{_t(f.summary)}</p><dl>{details}</dl></div></article>"
    )  # fmt: skip


def _answers(f: Finding, sources: list[str]) -> str:
    """One cell per queried source for the overview table."""
    cells = {}
    for e in f.echoes:
        mark, style, text = {
            HIT: ("●", f"s-{e.stance}", e.headline),
            MISS: ("○", "soft", "not seen"),
            ERROR: ("×", "s-malicious", f"no answer: {e.headline}"),
        }.get(e.state, ("", "", ""))
        cells[e.source] = f'<td class="src {style}" title="{_t(text)}">{mark}</td>'
    return "".join(cells.get(name, '<td class="src"></td>') for name in sources)


def write_html(findings: list[Finding], out: TextIO) -> None:
    order = ("malicious", "suspicious", "inconclusive", "unknown", "clean")
    tally = ", ".join(f"{n} {r}" for r in order if (n := sum(f.rating == r for f in findings)))
    out.write(
        '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>hashbat report</title>'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        f"<style>{STYLE}</style></head><body><header>{art.ascii_html()}<div><h1>hashbat report</h1>"
        f"<p>{len(findings)} indicators checked on {today()}: {tally}</p></div></header>"
    )
    ranked = sorted(findings, key=lambda f: (order.index(f.rating), -f.score))
    if len(findings) > 1:
        sources = queried(findings)
        out.write(
            '<div class="scroll"><table><tr><th>Indicator</th><th>Rating</th><th>Score</th><th>Family</th><th>Comment</th>'
            + "".join(f'<th class="src"><span>{_t(name)}</span></th>' for name in sources)
            + "</tr>"
        )
        for f in ranked:
            name = f.query if f.kind == "file" else defang(f.query)
            family = _t(f.families[0].name) if f.families else ""
            out.write(
                f'<tr><td><a href="#{escape(f.query)}"><code>{_t(name)}</code></a></td><td>{f.rating}</td>'
                f'<td class="n">{f.score}</td><td>{family}</td><td>{_t(f.comment, 120)}</td>{_answers(f, sources)}</tr>'
            )
        out.write("</table></div>")
        out.write("<p class=soft>● knows it, ○ has never seen it, × gave no answer</p>" if sources else "")
    if shared := clusters(findings):
        out.write(
            '<h2>Shared between indicators</h2><div class="scroll"><table><tr><th>Trait</th><th>Value</th><th>Indicators</th></tr>'
        )
        for c in shared[:30]:
            value = defang(c.value) if c.kind in KIND else c.value
            members = ", ".join(_t(defang(m)[:24]) for m in c.members)
            out.write(
                f"<tr><td>{_t(KIND.get(c.kind, c.kind))}</td><td>{_t(value)}</td><td><code>{members}</code></td></tr>"
            )
        out.write("</table></div>")
    out.write("<h2>Findings</h2>" + "".join(map(_card, ranked)) + "</body></html>\n")
