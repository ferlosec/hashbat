# Changelog

## Unreleased

- New default result layout: a verdict chip with the score, confidence and how many sources
  agree; the family with a short Malpedia description; one group for the file and its hashes;
  a Verdicts table with each source's verdict, evidence and points; and Tags, CVEs, Open and
  Next. Labels sit in a fixed 10-character column. Below 80 columns each label gets its own line.
- File types are shown in plain words, such as "Windows executable". The raw type stays in `-v`
  and `--json`.
- Colour only where it carries meaning: the chip, the verdict words and exploited CVEs.
  Secondary text is grey. Truecolor with 256 and 16-colour fallbacks.
- `--links` prints full addresses under Open. `--no-color` prints plain text, as `NO_COLOR` does.
- `-v` keeps the same layout and adds its sections after Open. `-q`, `--json` and the exports
  are unchanged.
- The menu's check prompt is grey and no longer prints a status line before each result.

## 1.0.0

First public release.

- Checks SHA-256, SHA-1 and MD5 file hashes against 24 sources at once. 8 of them work without
  an API key. hashbat checks files only: it never looks up or contacts IPs, domains or URLs.
- One verdict per indicator. Sources that copy each other are not counted twice, and every claim
  names the source it came from.
- Three levels of output: `-q` one line per indicator, a default analyst block with hashes,
  family, antivirus names, file facts, dates, per-source detections, YARA, network indicators,
  pivot links and next commands, and `-v` with everything, campaign context included.
- Families are normalised with Malpedia and a curated list: aliases are merged, tools and
  techniques are kept apart from malware families, and names that only pulses give are weak.
- Context from campaign reports (ATT&CK, threat groups, CVEs) is never shown as a fact about the
  file in the default view.
- `hashbat` on its own opens an interactive menu: check hashes, local samples or the hashes in a
  report, hunt, watch, history, sources and keys, and the web interface.
- Takes hashes on the command line, in files, logs and reports, or from a folder of samples,
  which are hashed locally and never uploaded.
- `hashbat init` and `hashbat keys` add, list and remove API keys.
- Hunting by family, imphash, YARA rule, threat group or technique, VirusTotal retrohunt triage,
  and `hashbat watch` with alerts to Slack, Teams or Discord.
- Exports to HTML, CSV, JSON, STIX 2.1, MISP, ATT&CK Navigator, YARA, Sigma, KQL, Splunk,
  Suricata and blocklists.
- `hashbat serve`: a local web page without JavaScript, and a JSON API.
- Answers are cached for 7 days. Each service's rate limit and quota are respected.
