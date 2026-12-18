# ruff: noqa: E501  (stylesheet rules, kept one per line as in CSS)
"""The web page's stylesheet, served at /app.css. Kept in Python so the package is Python only."""

CSS = r""":root {
  color-scheme: dark;
  --ground: #12151c;
  --raised: #1a1e28;
  --line: #2c3240;
  --text: #e6e9f0;
  --soft: #98a2b8;
  --accent: #a78bfa;
  --on-accent: #12151c;
  --malicious: #ff6b78;
  --suspicious: #f5b83d;
  --benign: #52b788;
  --neutral: #8fb8de;
  --mono: ui-monospace, "Cascadia Code", "JetBrains Mono", Menlo, Consolas, monospace;
}
@media (prefers-color-scheme: light) {
  :root {
    color-scheme: light;
    --ground: #f4f5f8;
    --raised: #ffffff;
    --line: #d5d9e2;
    --text: #1a1e28;
    --soft: #5a6478;
    --accent: #6d28d9;
    --on-accent: #ffffff;
    --malicious: #b81f30;
    --suspicious: #8f5f00;
    --benign: #1d7a4f;
    --neutral: #2d6696;
  }
}

* { box-sizing: border-box; }
[hidden] { display: none !important; }
body {
  margin: 0;
  background: var(--ground);
  color: var(--text);
  font: 15px/1.55 system-ui, "Segoe UI", sans-serif;
}
header, main { max-width: 1040px; margin: 0 auto; padding: 0 20px; }
header { padding-top: 32px; padding-bottom: 28px; }
.art { margin: 0 0 14px; font: 13px/1.2 var(--mono); color: var(--text); overflow-x: auto; }
@media (max-width: 640px) { .art { display: none; } }
h1 { margin: 0; font: 700 26px/1.1 var(--mono); letter-spacing: -.02em; }
header p { margin: 4px 0 0; color: var(--soft); }

label { display: block; margin-bottom: 8px; color: var(--soft); }
textarea {
  width: 100%; padding: 12px 14px; resize: vertical;
  background: var(--raised); color: var(--text);
  border: 1px solid var(--line); border-radius: 4px;
  font: 14px/1.5 var(--mono);
}
.bar { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; margin-top: 12px; }
.bar p { margin: 0; color: var(--soft); }
button {
  padding: 9px 16px; border: 1px solid var(--accent); border-radius: 4px;
  background: var(--accent); color: var(--on-accent); font: 600 14px/1.2 inherit; font-family: inherit; cursor: pointer;
}
button:hover { filter: brightness(1.12); }
button:disabled { opacity: .55; cursor: default; }
button.quiet { background: none; border-color: var(--line); color: var(--text); }
button.quiet:hover { border-color: var(--soft); }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }

#results { margin: 14px 0 32px; display: grid; gap: 16px; }
.card { min-width: 0; background: var(--raised); border: 1px solid var(--line); border-radius: 4px; overflow: hidden; }
.band { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 14px; padding: 8px 16px; background: #4a5266; color: #fff; }
.band b { font-family: var(--mono); font-size: 15px; }
.band .flags { margin-left: auto; font-size: 13px; }
.card[data-rating=malicious] .band { background: #c22f3d; }
.card[data-rating=suspicious] .band { background: #f5b83d; color: #12151c; }
.card[data-rating=clean] .band { background: #52b788; color: #12151c; }
.card[data-rating=inconclusive] .band { background: #8fb8de; color: #12151c; }
.body { padding: 14px 16px 16px; }
.hash { margin: 0; font: 600 14px/1.5 var(--mono); overflow-wrap: anywhere; }
.comment { margin: 2px 0 0; color: var(--soft); overflow-wrap: anywhere; }
.said { margin: 10px 0 0; max-width: 75ch; }

/* The trace: one bar per source, like a bat detector's readout. */
.trace { display: flex; align-items: flex-end; gap: 3px; height: 64px; margin: 14px 0 0; padding: 0; list-style: none; border-bottom: 1px solid var(--line); }
.trace li { flex: 1 1 0; max-width: 44px; height: 100%; display: flex; align-items: flex-end; }
.trace i { display: block; width: 100%; height: 4%; background: var(--line); }
.trace [data-level="1"] i { height: 14%; }
.trace [data-level="2"] i { height: 20%; }
.trace [data-level="3"] i { height: 30%; }
.trace [data-level="4"] i { height: 40%; }
.trace [data-level="5"] i { height: 50%; }
.trace [data-level="6"] i { height: 60%; }
.trace [data-level="7"] i { height: 70%; }
.trace [data-level="8"] i { height: 80%; }
.trace [data-level="9"] i { height: 90%; }
.trace [data-level="10"] i { height: 100%; }
.trace [data-mark=malicious] i { background: var(--malicious); }
.trace [data-mark=suspicious] i { background: var(--suspicious); }
.trace [data-mark=benign] i { background: var(--benign); }
.trace [data-mark=neutral] i { background: var(--neutral); }
.trace [data-mark=error] i { height: 100%; background: repeating-linear-gradient(0deg, var(--line) 0 2px, transparent 2px 7px); }
#key { margin: 28px 0 0; color: var(--soft); font-size: 13px; }

.more { margin-top: 12px; }
.more > summary, #sources > summary { cursor: pointer; color: var(--accent); width: fit-content; }
.cols { columns: 340px 2; column-gap: 32px; margin-top: 12px; }
.cols > div { break-inside: avoid; padding-bottom: 18px; }
.cols ul.inline { display: flex; flex-wrap: wrap; gap: 2px 14px; }
h3 { margin: 0 0 6px; font-size: 14px; }
.cols ul, .cols dl { margin: 0; padding: 0; list-style: none; }
.cols li { overflow-wrap: anywhere; padding: 2px 0; }
.cols small, .cols .dim { color: var(--soft); font-size: 13px; }
.cols code { font: 13px/1.5 var(--mono); }
dl { display: grid; grid-template-columns: max-content 1fr; gap: 3px 14px; }
dt { color: var(--soft); }
dd { margin: 0; min-width: 0; overflow-wrap: anywhere; }
.why li { display: grid; grid-template-columns: 34px 1fr; gap: 8px; }
.why b { text-align: right; font: 600 13px/1.7 var(--mono); }
.why [data-mark=malicious] b { color: var(--malicious); }
.why [data-mark=suspicious] b { color: var(--suspicious); }
.why [data-mark=benign] b { color: var(--benign); }
a { color: inherit; text-decoration-color: var(--soft); text-underline-offset: 2px; }
a:hover { text-decoration-color: currentColor; }


#sources { margin: 0 0 56px; }
#sources ul { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 300px), 1fr)); gap: 10px 28px; margin: 14px 0 0; padding: 0; list-style: none; }
#sources li span { display: block; color: var(--soft); font-size: 13px; }
#sources li[data-ready=false] b { font-weight: 400; color: var(--soft); }

.change { margin: 8px 0 0; color: var(--accent); }
.status { color: var(--soft); }
.status.done { margin: 0 0 10px; }
.save { margin: 0 0 32px; }
.ver { font-family: var(--mono); color: var(--accent); }
header p.ready { font-size: 13px; }
select {
  min-width: 0; max-width: 260px; padding: 8px 10px; background: var(--raised); color: var(--text);
  border: 1px solid var(--line); border-radius: 4px; font: inherit; font-size: 14px;
}
.cols button { margin-top: 10px; padding: 6px 12px; font-size: 13px; }
"""
