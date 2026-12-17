<p align="center">
  <img src="docs/images/logo.svg" width="420" alt="hashbat: a hash sign and a bat"><br>
  <b>hashbat</b><br>
  Online checker for hashes, IPs, domains and URLs<br>
  <i>ping the dark, read the echoes</i>
</p>

## What is hashbat?

hashbat takes a hash, an IP address, a domain, a URL or a whole incident report, asks many
threat-intelligence services about it at once, and gives you one verdict per indicator. Every
claim in the output names the source it came from.

It queries 34 services. Those in **bold** work without an API key.

| | |
|---|---|
| Antivirus | [VirusTotal](https://www.virustotal.com), [Kaspersky OpenTIP](https://opentip.kaspersky.com), [MetaDefender](https://metadefender.com), [PolySwarm](https://polyswarm.network), **[Team Cymru MHR](https://hash.cymru.com)** |
| Malware feeds | [MalwareBazaar](https://bazaar.abuse.ch), [ThreatFox](https://threatfox.abuse.ch), [URLhaus](https://urlhaus.abuse.ch), [YARAify](https://yaraify.abuse.ch), **[Feodo Tracker](https://feodotracker.abuse.ch)** |
| Sandboxes | [Hybrid Analysis](https://hybrid-analysis.com), [Triage](https://tria.ge), [Joe Sandbox](https://www.joesandbox.com), [Intezer](https://analyze.intezer.com), **[FileScan.IO](https://www.filescan.io)** |
| Community | **[AlienVault OTX](https://otx.alienvault.com)**, **[Maltiverse](https://maltiverse.com)**, [Valhalla](https://valhalla.nextron-systems.com) |
| Repositories | [MalShare](https://malshare.com), [VirusShare](https://virusshare.com), [MWDB](https://mwdb.cert.pl) |
| Known files | **[CIRCL hashlookup](https://hashlookup.circl.lu)**, **[LOLDrivers](https://www.loldrivers.io)**, **[Bootloaders.io](https://www.bootloaders.io)** |
| Hosts | **[GreyNoise](https://www.greynoise.io)**, **[Shodan InternetDB](https://internetdb.shodan.io)**, **[SANS ISC DShield](https://isc.sans.edu)**, **[Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/)**, **[urlscan.io](https://urlscan.io)**, [AbuseIPDB](https://www.abuseipdb.com), **RDAP**, **DNS**, **Team Cymru ASN**, **Tor exit list** |

You can also connect your own MISP, CAPE and hashlookup servers. Family names and their links
to threat groups come from Malpedia, and CVE urgency from CISA KEV and EPSS. Weights and
details are in [docs/sources.md](docs/sources.md).

## Screenshot

Default mode, reading indicators from a file:

![Terminal output for an incident report](docs/images/terminal.png)

## Getting started

1. Install it. You need Python 3.11 or newer.

   ```bash
   pipx install git+https://github.com/ferlosec/hashbat
   ```

2. Check something. No key is needed for this.

   ```bash
   hashbat ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa
   ```

3. Create a config file and add [API keys](#get-the-api-keys) to it.

   ```bash
   hashbat init             # creates ~/.config/hashbat/config.toml
   hashbat sources --test   # shows which sources answer
   ```

4. Try the demo files in [examples](examples).

   ```bash
   git clone https://github.com/ferlosec/hashbat && cd hashbat
   hashbat -f examples/hashes.txt
   hashbat -f examples/report.txt --iocs
   ```

## Modes

| Command | What it does |
|---|---|
| `hashbat <indicator>` or `-f`, `-s` | Check indicators, a text file or a folder of samples |
| `hashbat` | Ask for indicators until you press Ctrl-D |
| `hashbat hunt <query>` | Find samples and C2s by family, rule, threat group, ATT&CK technique or imphash |
| `hashbat retrohunt <id>` | Triage the matches of a VirusTotal retrohunt |
| `hashbat watch -f <file>` | Check again later and report what changed |
| `hashbat history <indicator>` | Show how a rating moved over time |
| `hashbat fetch <hash>` | Download a sample, still locked in its archive |
| `hashbat serve` | Run the web interface and JSON API |
| `hashbat sources`, `quota`, `cache`, `init` | Look after keys, limits and stored answers |

## Typical command lines

```bash
# A mix of indicators, defanged or not
hashbat <hash> 45.9.148.3 evil[.]com

# Every hash in a log, CSV or report. Add --iocs for IPs, domains and URLs
hashbat -f incident.log --iocs

# A folder of samples. Only their hashes are sent
hashbat -s ~/malware/case34

# Check a bad file, then its C2 hosts and delivery URLs
hashbat <hash> --follow

# Write a report and detection rules
hashbat -f iocs.csv -o report.html -o rules.yar -o hunt.kql

# Add to yesterday's results and skip what they already hold
hashbat -f daily.log -o all.csv --append

# In a pipeline: JSON Lines out, exit code 3 if anything is malicious
grep evil *.log | hashbat --json --fail-on malicious | jq

# Hunt by imphash, by technique, or with a VirusTotal Intelligence query
hashbat hunt imphash:<value> --max-age 30
hashbat hunt T1055 --min-detections 5 --list
hashbat hunt 'vt:type:peexe p:5+ tag:signed'

# Re-check open cases and post changes to Slack, Teams or Discord
hashbat watch -f open-cases.txt --every 6h --webhook https://hooks.example.org/…
```

## What it shows

- Rating and score, with the points each source contributed
- Malware family, who named it, and its aliases
- Threat groups, always with the grounds for the link and marked as not observed
- File names, download URLs, product, signer, compile date and size
- First and last seen, tags, ATT&CK techniques, YARA matches
- C2 hosts, delivery URLs and other related indicators, defanged
- CVEs, where each was mentioned, and whether CISA lists it as exploited
- Recent reports, newest first
- For hosts: network owner, open ports, registrar, age, Tor and scanner status
- What changed since your last check
- Sources that failed, so a gap never looks like a clean result

Across a batch it points out shared imphashes, signers, C2s, registrars, CVEs and families.
All dates are shown as YYYY-MM-DD. A date that could be read two ways stays as it was written.

Hashes and URLs are never broken across lines, so they copy cleanly even in a narrow window.

### Labels

| Label | Meaning |
|---|---|
| `BYOVD DRIVER` | A legitimate driver that attackers load to reach the kernel |
| `CONTESTED` | Strong evidence both ways, often a false positive |
| `LIVE DELIVERY URL` | A download link for the file still works |
| `signed`, `REVOKED CERT`, `expired cert`, `BAD SIGNATURE` | State of the code signature |
| `known software`, `trusted vendor file` | Listed as ordinary software |
| `Tor exit`, `scanner`, `C2 SERVER`, `NEW DOMAIN`, `popular site` | Facts about a host |

### Ratings

| Rating | Meaning |
|---|---|
| malicious | Score of 65 or more |
| suspicious | 30 to 64, and every abusable driver or bootloader |
| inconclusive | Known to someone, but the evidence is too thin to call |
| clean | Vouched for by a trusted list, with next to nothing against it |
| unknown | No source that answered has seen it |

Sources that republish each other's data are not counted twice. The method is documented in
[`verdict.py`](src/hashbat/verdict.py).

A score is a summary of what others have reported. It is not an analysis of the file.

## Usage

Output of `hashbat check -h`. Every other command has its own `-h`.

    usage: hashbat check [-h] [-f FILE] [-s PATH] [--iocs] [--dups] [-o FILE]
                         [--append] [--json] [-v] [--sort {score,family,comment,seen}]
                         [--limit N] [-j N] [--fail-on {suspicious,malicious}]
                         [--follow [N]] [--vt-comment TEXT] [--vt-rescan] [-c FILE]
                         [--only A,B] [--skip A,B] [--deep] [--wait-quota]
                         [--cache FILE] [--no-cache] [--refresh] [--debug]
                         [--only-resolving] [--ping] [--fetch DIR]
                         [INDICATOR ...]

    positional arguments:
      INDICATOR             hashes, IPs, domains, URLs, or text with hashes in it; -
                            reads stdin

    options:
      -h, --help            show this help message and exit

    input:
      -f, --file FILE       text, CSV or log file to pull indicators from (repeatable)
      -s, --samples PATH    hash, inspect and check local files, also inside ZIPs;
                            nothing is uploaded (repeatable)
      --iocs                pull IPs, domains and URLs out of text too, not just
                            hashes
      --dups                keep repeated indicators

    results:
      -o, --output FILE     write results, by suffix: .csv .json .jsonl .md .html
                            .stix.json .misp.json .layer.json .yar .sigma.yml .kql
                            .spl .rules .txt (repeatable)
      --append              add to existing .csv or .jsonl files and skip what they
                            already hold
      --json                print JSON Lines instead of cards
      -v, --verbose         show everything, including links
      --sort {score,family,comment,seen}
                            order the results, which are then shown all at the end
      --limit N             stop after N indicators
      -j, --jobs N          indicators in flight at once (default 4)
      --fail-on {suspicious,malicious}
                            exit 3 if anything rates this or worse

    going further:
      --follow [N]          then check up to N C2 hosts, addresses and samples tied to
                            each bad result (default 5)
      --vt-comment TEXT     post a PUBLIC VirusTotal comment on each file; fills in
                            {comment}, {family} and {rating}
      --vt-rescan           ask VirusTotal to scan each known file again

    sources and cache:
      -c, --config FILE     config file (default: ./hashbat.toml, then ~/.config)
      --only A,B            query only these sources
      --skip A,B            leave these sources out
      --deep                also fetch VirusTotal behaviour, related hosts and
                            comments
      --wait-quota          when a source runs out of quota, wait for more
      --cache FILE          use this cache file, for example one per investigation
      --no-cache            do not read or write the cache
      --refresh             ignore cached answers and store new ones
      --debug               log every request (keys are never logged)

    hosts:
      --only-resolving      drop domains and URLs that no longer resolve
      --ping                ping each host. This contacts it from your network
      --fetch DIR           download what each URL serves into DIR. This contacts the
                            server from your network

## Export formats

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

## Get the API keys

Keys go under `[keys]` in the config file, or into environment variables such as
`HASHBAT_VIRUSTOTAL_KEY`. Start with the first three, which add the most and are free.

| Service | Config key | Where to find it |
|---|---|---|
| VirusTotal | `virustotal` | [My API key](https://www.virustotal.com/gui/my-apikey) |
| abuse.ch, for MalwareBazaar, ThreatFox, URLhaus and YARAify | `abusech` | [Authentication portal](https://auth.abuse.ch) |
| AlienVault OTX | `otx` | [Settings](https://otx.alienvault.com/settings). Optional, but anonymous use is limited |
| Hybrid Analysis | `hybridanalysis` | [My account, API key](https://hybrid-analysis.com/my-account?tab=%23api-key-tab) |
| Triage | `triage` | [Account](https://tria.ge/account) |
| Kaspersky OpenTIP | `opentip` | [Token](https://opentip.kaspersky.com/token) |
| MetaDefender | `metadefender` | [Account](https://metadefender.com/account) |
| PolySwarm | `polyswarm` | [API keys](https://polyswarm.network/account/api-keys) |
| Intezer | `intezer` | [Account details](https://analyze.intezer.com/account-details) |
| Joe Sandbox | `joesandbox` | [User settings](https://jbxcloud.joesecurity.org) |
| MalShare | `malshare` | [Register](https://malshare.com/register.php) |
| MWDB | `mwdb` | [Profile, API keys](https://mwdb.cert.pl) |
| AbuseIPDB | `abuseipdb` | [API](https://www.abuseipdb.com/account/api) |
| Maltiverse, GreyNoise, urlscan.io | `maltiverse`, `greynoise`, `urlscan` | Optional, they raise the limits |
| VirusShare, Valhalla | `virusshare`, `valhalla` | By invitation or subscription |

## Web interface and API

```bash
hashbat serve            # http://127.0.0.1:8338
hashbat serve -p 8080
```

![Web interface](docs/images/web.png)

| Request | Answer |
|---|---|
| `GET /api/check?value=<indicator>` | One finding as JSON, in the same form as `--json` |
| `GET /api/sources` | Sources and whether they are ready |
| `POST /api/extract` | The indicators found in the text you send |
| `POST /api/export` | Checked indicators in any export format |

On any address other than your own machine it asks for the token it prints at startup.

## Before you use it on a live case

Every lookup tells the queried services what you are interested in. A few options go
further and contact the suspicious host itself or publish something. See
[SECURITY.md](SECURITY.md) for which ones, and how to limit what leaves your machine.

Answers are stored for 7 days, or 1 day if nobody knew the indicator. Use `--refresh` to ask again.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). [MIT licensed](LICENSE). hashbat is not affiliated
with the services it queries.
