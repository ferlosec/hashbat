# Changelog

## 0.1.3

- `hashbat` opens with only the logo, version, creator and a short list of options.
- Keys pressed before the prompt appears are dropped, so it always opens empty.
- The README no longer starts with commands that look up a WannaCry sample.

## 0.1.2

- Checks take file hashes only, on the command line, in files, at the prompt and on the web page.
  IPs, domains and URLs have their own command, `hashbat hosts`. This replaces `--iocs`.
- `hashbat` on its own prompts for a SHA-256, SHA-1 or MD5 hash, says what is wrong with an
  invalid one, and asks again. A pasted list, log or report is checked as one batch.
- The web page always opens with an empty box and explains invalid input the same way.

## 0.1.1

- Output fits narrow terminals. Hashes and URLs are never broken across lines.
- The banner caption sits below the artwork, and the artwork is dropped when there is no room.
- The progress line is cleared before results are printed.
- Every claim names its source. Threat-group links say what they are based on and are marked
  as not observed.
- CVEs appear as context with their origin, no longer as an instruction to patch.
- Download URLs have their own field, separate from file names.
- Dates are shown as YYYY-MM-DD, and reports are listed newest first.
- CSV files have new columns, `urls` and `actor_basis`, so start a new file when using `--append`.

## 0.1.0

First release.

- Checks hashes, IP addresses, domains and URLs against 34 built-in sources, plus your own
  MISP, CAPE and hashlookup servers.
- Explained scores, family consensus, CVE urgency, batch correlation and rating history.
- `hunt`, `retrohunt`, `fetch`, `watch`, `history` and `quota` commands.
- Local file inspection, including files inside ZIP archives.
- Fourteen export formats, from HTML to STIX, MISP, YARA, Sigma, KQL, Splunk and Suricata.
- Terminal and web interfaces, and a JSON API.
