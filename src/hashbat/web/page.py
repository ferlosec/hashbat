"""The web page, drawn on the server as plain HTML. No script runs in the browser.

Every value from a source goes through escape(), so nothing a source says can become markup.
Links are only made for http(s) addresses, and indicators are defanged so they stay unclickable.
"""

from __future__ import annotations

from collections.abc import Iterable
from html import escape
from typing import Any

from .. import __author__, __version__
from ..art import SLOGAN, WHAT, ascii_html
from ..render import defang

FLAGS = {
    "signed": "signed", "revoked-cert": "revoked certificate", "bad-signature": "bad signature",
    "byovd": "BYOVD driver", "abusable": "legitimate but abusable", "bad-bootloader": "bad bootloader",
    "contested": "contested", "live-delivery": "live delivery URL", "known-software": "known software",
    "hollow": "identifies nothing", "expired-cert": "expired certificate", "vendor-trusted": "trusted vendor file",
    "c2-server": "C2 server", "tor-exit": "Tor exit", "new-domain": "new domain", "scanner": "internet scanner",
    "known-service": "known service", "popular": "popular site", "drop-listed": "on the DROP list",
}  # fmt: skip
LINKS = {
    "c2": "C2", "delivery": "delivery", "contacted": "contacted", "resolves": "address", "hosts": "host name",
    "sample": "sample", "served": "served on",
}  # fmt: skip
HEAD = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>hashbat</title>
<link rel="icon" href="/logo.svg" type="image/svg+xml">
<link rel="stylesheet" href="/app.css">
</head>
<body>
"""


def t(value: Any) -> str:
    """Text, made safe for HTML."""
    return escape(str(value), quote=True)


def link(href: str | None, text: str) -> str:
    if href and href.lower().startswith(("https://", "http://")):
        return f'<a href="{t(href)}" target="_blank" rel="noreferrer noopener">{t(text)}</a>'
    return t(text)


def _list(items: Iterable[str], cls: str = "") -> str:
    attr = f' class="{cls}"' if cls else ""
    return f"<ul{attr}>" + "".join(i if i.startswith("<li") else f"<li>{i}</li>" for i in items) + "</ul>"


def _block(title: str, content: str) -> str:
    return f"<div><h3>{t(title)}</h3>{content}</div>"


def _via(f: dict[str, Any], field: str, values: Iterable[str]) -> str:
    """The sources behind some values of a field, such as "[otx, filescan]"."""
    held = f["origins"].get(field, {})
    names = list(dict.fromkeys(n for v in values for n in held.get(v, [])))
    return f"[{', '.join(names)}]" if names else ""


def _said(f: dict[str, Any], field: str, values: list[str], shown: list[str] | None = None) -> str:
    return f"{', '.join(shown if shown is not None else values)} {_via(f, field, values)}".strip() if values else ""


def _level(confidence: float) -> int:
    """A bar height in tenths, for the CSS. Inline styles are refused by the page's security policy."""
    return max(1, min(10, round(confidence * 10)))


def trace(echoes: list[dict[str, Any]], titles: dict[str, str]) -> str:
    bars = []
    for e in echoes:
        mark = e["stance"] if e["state"] == "hit" else e["state"]
        what = "never seen it" if e["state"] == "miss" else e["headline"]
        label = t(f"{titles.get(e['source'], e['source'])}: {what}")
        level = f' data-level="{_level(e["confidence"])}"' if e["state"] == "hit" else ""
        bars.append(f'<li data-mark="{t(mark)}"{level} title="{label}" aria-label="{label}"><i></i></li>')
    return '<ul class="trace">' + "".join(bars) + "</ul>"


def facts(f: dict[str, Any]) -> str:
    x = f["facts"]
    techniques = list(f["techniques"].items())[:10]
    rows = [
        ("File type", x.get("file_type")),
        ("Size", x.get("size") and f"{int(x['size']):,} bytes"),
        ("Names", _said(f, "names", f["names"][:6])),
        ("URLs", _said(f, "urls", f["urls"], [defang(u) for u in f["urls"]])),
        ("Product", x.get("product")),
        ("Signer", x.get("signer")),
        ("Compiled", x.get("compiled")),
        ("Network", ", ".join(filter(None, [x.get("asn") and f"AS{x['asn']}", x.get("as_name"), x.get("prefix"),
                                            x.get("country")]))),
        ("Registered", ", ".join(filter(None, [x.get("created"), x.get("registrar")]))),
        ("Expires", x.get("expires")),
        ("Reverse DNS", x.get("reverse_dns")),
        ("Open ports", x.get("ports")),
        ("Software", x.get("software")),
        ("Page title", x.get("page_title")),
        ("Abuse contact", x.get("abuse_contact")),
        ("Detections", ", ".join(f"{v}: {n}" for v, n in list(f["engines"].items())[:8])),
        ("Reported", _said(f, "seen", list(f["origins"].get("seen", {})),
                           [" to ".join(filter(None, [f["first_seen"], f["last_seen"]]))])),
        ("Tags", _said(f, "tags", f["tags"][:14])),
        ("ATT&CK", _said(f, "techniques", [i for i, _ in techniques], [f"{i} {n}".strip() for i, n in techniques])),
        ("CVEs", "; ".join(f"{c['id']}{', exploited [CISA KEV]' if c.get('exploited') else ''}, from {c['origin']}"
                           for c in f["cves"])),
        ("YARA", _said(f, "yara", f["yara"][:10])),
        ("Imphash", x.get("imphash")),
        ("SHA-256", f["hashes"].get("sha256")),
        ("SHA-1", f["hashes"].get("sha1")),
        ("MD5", f["hashes"].get("md5")),
    ]  # fmt: skip
    return "<dl>" + "".join(f"<dt>{t(k)}</dt><dd>{t(v)}</dd>" for k, v in rows if v) + "</dl>"


def card(f: dict[str, Any], titles: dict[str, str], *, open_: bool = False) -> str:
    """One checked hash: the rating band, what was said, one bar per source, then the details."""
    name = lambda source: titles.get(source, source)  # noqa: E731
    links = {e["source"]: e["link"] for e in f["echoes"] if e["state"] == "hit"}
    why = [
        f'<li data-mark="{t(r["stance"])}"><b>{t(_points(r["points"]))}</b>'
        f"<span>{link(links.get(r['source']), name(r['source']))} <small>{t(r['text'])}</small></span></li>"
        for r in f["reasons"]
    ]
    families = []
    for x in f["families"]:
        note = ("conflicting, " if x.get("conflicting") else "") + f"named by {', '.join(map(name, x['sources']))}"
        if x.get("aliases"):
            note += f"; also {', '.join(x['aliases'][:4])} [malpedia]"
        families.append(f"{link(x.get('link'), x['name'])} <small>{t(note)}</small>")
    actors = [f"{t(a['actor'])} <small>not observed, {t(a['basis'])}</small>" for a in f["attribution"][:4]]
    reports = [
        f"<small>{t(r['date'] + ' ' if r.get('date') else '')}</small>{link(r.get('link'), r['title'])} "
        f"<small>[{t(r['source'])}]</small>"
        for r in f["reports"]
    ]
    network = [
        f"<small>{t(LINKS.get(n['kind'], n['kind']))} </small>"
        f"<code>{t(n['value'] if n['kind'] == 'sample' else defang(n['value']))}</code> "
        f"<small>{t(_via(f, 'network', [n['value']]))}</small>"
        for n in f["network"][:12]
    ]
    failed = [t(f"{name(e['source'])}: {e['headline']}") for e in f["echoes"] if e["state"] == "error"]
    parts = [
        why and _block("Why this score", _list(why, "why")),
        _block("File" if f["kind"] == "file" else "Host", facts(f)),
        families and _block("Family", _list(families)),
        actors and _block("Threat actors", _list(actors)),
        f["context"] and _block("Context", _list(map(t, f["context"]))),
        f["leads"] and _block("Next steps", _list(map(t, f["leads"]))),
        network and _block("Related", _list(network)),
        reports and _block("Reports", _list(reports)),
        failed and _block("Did not answer", _list(failed)),
        _block("Open elsewhere", _list((link(h, n) for n, h in f["pivots"].items()), "inline")),
    ]
    rating = f["rating"] + ("" if f["rating"] == "unknown" else f" {f['score']}")
    query = f["query"] if f["kind"] == "file" else defang(f["query"])
    body = [
        f'<p class="hash">{t(query)}</p>',
        f["comment"] and f'<p class="comment">{t(f["comment"])}</p>',
        f'<p class="said">{t(f["summary"])}</p>',
        f["change"] and f'<p class="change">Changed: {t(f["change"])}</p>',
    ]
    if f["echoes"]:
        body.append(trace(f["echoes"], titles))
        columns = '<div class="cols">' + "".join(p for p in parts if p) + "</div>"
        body.append(f'<details class="more"{" open" if open_ else ""}><summary>Details</summary>{columns}</details>')
    band = [f"<b>{t(rating)}</b>"]
    if f["families"]:
        band.append(f"<span>{t(f['families'][0]['name'])}</span>")
    band.append(f'<span class="flags">{t(", ".join(FLAGS.get(x, x) for x in f["flags"]))}</span>')
    return (
        f'<article class="card" data-rating="{t(f["rating"])}"><div class="band">{"".join(band)}</div>'
        f'<div class="body">{"".join(b for b in body if b)}</div></article>\n'
    )


def failed_card(value: str, comment: str, problem: str) -> str:
    shown = defang(value) if "." in value else value
    extra = f'<p class="comment">{t(comment)}</p>' if comment else ""
    return (
        f'<article class="card"><div class="band">lookup failed: {t(problem)}</div>'
        f'<div class="body"><p class="hash">{t(shown)}</p>{extra}</div></article>\n'
    )


def _points(points: int) -> str:
    return f"{'+' if points > 0 else '−'}{abs(points)}" if points else "·"


def top(ready: str, *, status: str = "", locked: bool = False) -> str:
    """The page up to the results: header and the form. The textarea always opens empty."""
    header = (
        f"<header>{ascii_html()}<div>"
        f"<h1>hashbat</h1><p>{t(WHAT)}. <i>{t(SLOGAN)}</i></p>"
        f'<p><span class="ver">v{t(__version__)}</span> | {t(__author__)}</p>'
        f'<p class="ready">{t(ready)}</p></div></header>\n<main>\n'
    )
    if locked:
        return (
            HEAD
            + header
            + (
                '<p class="status">This hashbat needs its token. Open the link that <code>hashbat serve</code> '
                "printed when it started.</p>\n"
            )
        )
    form = (
        '<form method="post" action="/check" autocomplete="off">\n'
        '<label for="text">Enter a SHA-256, SHA-1 or MD5 hash. You can paste many, or a whole log or report.</label>\n'
        '<textarea id="text" name="text" rows="4" spellcheck="false" autocomplete="off" required autofocus>'
        "</textarea>\n"
        f'<div class="bar"><button type="submit">Check</button><p class="status" role="status">{t(status)}</p></div>\n'
        "</form>\n"
    )
    return HEAD + header + form


def key() -> str:
    return (
        '<p id="key">Each bar is one source. Taller means surer, a flat bar has never seen it, '
        'and stripes mean no answer.</p>\n<section id="results" aria-label="Results">\n'
    )


def export_form(rows: list[tuple[str, str]], formats: dict[str, Any]) -> str:
    """Download the checked hashes in another format. The rows ride along in the form, so nothing is remembered."""
    hidden = "".join(
        f'<input type="hidden" name="value" value="{t(v)}"><input type="hidden" name="comment" value="{t(c)}">'
        for v, c in rows
    )
    options = "".join(f'<option value="{t(s)}">{t(s[1:])}, {t(about)}</option>' for s, (_, about) in formats.items())
    return (
        f'<form method="post" action="/export" class="bar save">{hidden}'
        f'<select name="format" aria-label="Export format">{options}</select>'
        '<button type="submit" class="quiet">Export</button></form>\n'
    )


def bottom(sources: list[Any]) -> str:
    items = "".join(
        f'<li data-ready="{"true" if s.ready else "false"}"><b>{t(s.title)}</b>'
        f"<span>{t(s.about if s.ready else s.about + '. Needs a key.')}</span></li>"
        for s in sources
    )
    return f'<details id="sources"><summary>Sources</summary><ul>{items}</ul></details>\n</main>\n</body>\n</html>\n'
