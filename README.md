<p align="center"><img src="docs/images/logo.svg" width="420" alt="hashbat: a hash sign and a bat"></p>

# hashbat

Paste a hash, an IP address, a domain, a URL or a whole incident report. hashbat asks up
to 34 threat-intelligence sources at once and gives you one verdict per indicator, with the
reasons behind it.

![Terminal output for an incident report](docs/images/terminal.png)

Seventeen sources work without any API key, including AlienVault OTX, Shodan InternetDB,
GreyNoise and CIRCL hashlookup, so you can try it right after installing.

## Install

Needs Python 3.11 or newer.

```bash
pipx install git+https://github.com/ferlosec/hashbat
hashbat ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa
```

To add keys:

```bash
hashbat init             # creates ~/.config/hashbat/config.toml
hashbat sources --test   # shows which sources answer
```

Most keys are free. VirusTotal and abuse.ch add the most: the single abuse.ch key opens
MalwareBazaar, ThreatFox, URLhaus and YARAify. OTX and Maltiverse limit anonymous use, so
add their free keys before running larger batches. Keys can also come from environment
variables such as `HASHBAT_VIRUSTOTAL_KEY`.

## Check things

```bash
hashbat <hash> 45.9.148.3 evil[.]com             # any mix, defanged or not
hashbat -f incident.log                          # pull hashes out of any text, CSV or report
hashbat -f report.txt --iocs                     # IPs, domains and URLs too
hashbat -s ./samples                             # hash and inspect local files, also inside ZIPs
hashbat                                          # ask for indicators until you press Ctrl-D
hashbat <hash> --follow                          # then check its C2 hosts and delivery URLs
hashbat -f iocs.csv -o out.html -o out.stix.json # write reports
hashbat -f daily.log -o all.csv --append         # skip what all.csv already holds
grep evil *.log | hashbat --json | jq            # pipe in, JSON Lines out
hashbat <hash> --fail-on malicious               # exit code 3, for scripts
```

Try it on the [example report](examples/report.txt):
`hashbat -f examples/report.txt --iocs`.

### What it works out

- **An explained score.** Every point from 0 to 100 is attributed to a source. Sources that
  republish each other's data are not counted twice.
- **One family name.** `Heodo`, `Geodo` and `Trojan:Win32/Emotet.DN` all become Emotet.
  Sources vote, and Malpedia supplies aliases and linked threat groups.
- **Legitimate but dangerous files.** A vulnerable signed driver such as `RTCore64.sys` is
  neither clean nor malware. hashbat says so.
- **Host context.** Tor exits, newly registered domains, scanners, popular sites, network
  owner, open ports, and who to send an abuse report to.
- **Exploited vulnerabilities.** CVEs are ranked by CISA's list of known exploitation and by
  EPSS likelihood.
- **Hash resolution.** Start with an MD5 and it finds the SHA-256 through one source, then
  asks the sources that only accept SHA-256.
- **Links across a batch.** Shared imphash, signer, C2, address, registrar, CVE, actor or family.
- **What changed.** hashbat remembers past ratings and tells you when one has moved.
- **Honest gaps.** "Nobody has seen this" is reported as unknown, never as clean, and sources
  that failed are listed.

## Hunt, triage, watch

```bash
hashbat hunt emotet                              # samples and C2s by family
hashbat hunt imphash:<value> --max-age 30        # also tlsh, yara, rule, tag, cert, actor…
hashbat hunt T1055 --min-detections 5 --list     # by ATT&CK technique, bare list
hashbat hunt 'vt:type:peexe p:5+ tag:signed'     # VirusTotal Intelligence query
hashbat retrohunt <job-id> --enrich -o hits.html # triage a VirusTotal retrohunt
hashbat watch -f open-cases.txt --every 6h       # report changes to Slack, Teams or Discord
hashbat history <indicator>                      # how its rating moved over time
hashbat fetch <hash>                             # download the sample, still locked
hashbat quota                                    # what is left of your VirusTotal quota
```

With a VirusTotal key, `--deep` adds sandbox behaviour, contacted hosts and community
comments, `--vt-rescan` asks for a fresh scan, and `--vt-comment` posts a public comment.
`--wait-quota` sits out an exhausted quota instead of giving up.

Run `hashbat <command> --help` for every option.

## Export

The file name picks the format, and `-o` can be repeated.

| For | Suffixes |
|---|---|
| People | `.html` (one self-contained file), `.md`, `.csv` |
| Programs | `.json`, `.jsonl` |
| Platforms | `.stix.json` (STIX 2.1), `.misp.json` (MISP event), `.layer.json` (ATT&CK Navigator) |
| Detection | `.yar`, `.sigma.yml`, `.kql` (Defender, Sentinel), `.spl` (Splunk), `.rules` (Suricata) |
| Blocking | `.txt` |

Detection and blocking formats hold only what was rated malicious, plus its C2 hosts and
delivery URLs. Hosts that a sample merely contacted are left out, because malware talks to
Windows Update too. Review the rules before you deploy them.

## Web interface

```bash
hashbat serve    # http://127.0.0.1:8338
```

![Web interface](docs/images/web.png)

It also offers a JSON API: `GET /api/check?value=<indicator>`, `GET /api/sources`,
`POST /api/extract` and `POST /api/export`.

## Ratings

| Rating | Meaning |
|---|---|
| malicious | Score of 65 or more |
| suspicious | 30 to 64, and every abusable driver or bootloader |
| inconclusive | Known to someone, but the evidence is too thin to call |
| clean | Vouched for by a trusted list, with next to nothing against it |
| unknown | No source that answered has seen it |

`CONTESTED` marks strong evidence both ways, which is often a false positive. The method is
documented in [`verdict.py`](src/hashbat/verdict.py), and all sources with their weights are
in [docs/sources.md](docs/sources.md).

A score is a summary of what others have reported. It is not an analysis of the file.

## Before you use it on a live case

Every lookup tells the queried services what you are interested in. A few options go
further and contact the suspicious host itself or publish something. See
[SECURITY.md](SECURITY.md) for which ones, and how to limit what leaves your machine.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). [MIT licensed](LICENSE). hashbat is not affiliated
with the services it queries.
