[![ci](https://github.com/ferlosec/hashbat/actions/workflows/ci.yml/badge.svg)](https://github.com/ferlosec/hashbat/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-6d28d9)
[![MIT licence](https://img.shields.io/badge/licence-MIT-6d28d9)](LICENSE)
![Works without keys](https://img.shields.io/badge/API%20keys-optional-6d28d9)

```text
   _  _       __          __
 _| || |_    /  \_/\__/\_/  \       __               __    __          __
|_  __  _|  /__   (o  o)   __\     / /_  ____ ______/ /_  / /_  ____ _/ /_
 _| || |_      \_/  \/  \_/       / __ \/ __ `/ ___/ __ \/ __ \/ __ `/ __/
|_  __  _|          ''           / / / / /_/ (__  ) / / / /_/ / /_/ / /_
  |_||_|                        /_/ /_/\__,_/____/_/ /_/_.___/\__,_/\__/

  hashbat | online checker for file hashes
  ping the dark, read the echoes
  v1.0.0 | Benjamin Ferlauto
```

**Contents:** [What is hashbat?](#what-is-hashbat) ·
[Screenshots](#screenshots) ·
[Features](#features) ·
[Requirements](#requirements) ·
[Installation](#installation) ·
[Getting started](#getting-started) ·
[API keys](#add-keys-in-2-minutes) ·
[Typical command lines](#typical-command-lines) ·
[What it shows](#what-it-shows) ·
[Usage](#usage) ·
[Configuration](#configuration) ·
[Web interface and API](#web-interface-and-api) ·
[Troubleshooting](#troubleshooting) ·
[Author](#author)

## What is hashbat?

hashbat takes SHA-256, SHA-1 and MD5 hashes, or any text that contains them, asks many
threat-intelligence services about each one at once, and gives you one verdict per file. Every
claim in the output names the source it came from.

It knows 24 sources for files. Those in **bold** work without an API key.

| | |
|---|---|
| Antivirus | [VirusTotal](https://www.virustotal.com), [Kaspersky OpenTIP](https://opentip.kaspersky.com), [MetaDefender](https://metadefender.com), [PolySwarm](https://polyswarm.network), **[Team Cymru MHR](https://hash.cymru.com)** |
| Malware feeds | [MalwareBazaar](https://bazaar.abuse.ch), [ThreatFox](https://threatfox.abuse.ch), [URLhaus](https://urlhaus.abuse.ch), [YARAify](https://yaraify.abuse.ch), **[Feodo Tracker](https://feodotracker.abuse.ch)** |
| Sandboxes | [Hybrid Analysis](https://hybrid-analysis.com), [Triage](https://tria.ge), [Joe Sandbox](https://www.joesandbox.com), [Intezer](https://analyze.intezer.com), **[FileScan.IO](https://www.filescan.io)** |
| Community | **[AlienVault OTX](https://otx.alienvault.com)**, **[Maltiverse](https://maltiverse.com)**, **[urlscan.io](https://urlscan.io)**, [Valhalla](https://valhalla.nextron-systems.com) |
| Repositories | [MalShare](https://malshare.com), [VirusShare](https://virusshare.com), [MWDB](https://mwdb.cert.pl) |
| Known files | **[CIRCL hashlookup](https://hashlookup.circl.lu)**, **[LOLDrivers](https://www.loldrivers.io)**, **[Bootloaders.io](https://www.bootloaders.io)** |

You can also connect your own MISP, CAPE and hashlookup servers. Family names and their links
to threat groups come from Malpedia, and CVE urgency from CISA KEV and EPSS. Weights and
details are in [docs/sources.md](docs/sources.md).

## Screenshots

A hash checked with no API keys set:

![hashbat in a terminal](docs/images/terminal.svg)

The same check on the web page, from `hashbat serve`:

![hashbat web interface](docs/images/web.png)

## Features

- **One verdict from many sources.** 24 file sources are asked at once. Sources that copy each
  other's data are not counted twice, and every claim names where it came from.
- **Works with no keys.** 8 sources need no account. `hashbat init` adds free keys in about two
  minutes, one service at a time.
- **Any input.** Hashes on the command line, pasted lists, logs, CSVs, reports, or a folder of
  samples, which are hashed locally and never uploaded.
- **Interactive menu.** Run `hashbat` alone to check, hunt, watch or manage keys from one menu.
  Commands and pipes work the same as ever for scripts.
- **Three levels of detail.** `-q` gives one line per indicator, the default a short analyst
  block with the source of every claim, and `-v` everything, with pivot links and next commands.
- **Families you can trust.** Antivirus and feed names are normalised to one family, aliases are
  merged, and tools and techniques are told apart from malware. Names only from pulses are
  marked weak. Bulk OTX pulses and pulses about other families are ignored.
- **Context, kept apart from evidence.** ATT&CK techniques, threat groups and CVEs from
  campaign reports appear under "campaign context", never as facts about the file.
- **Honest gaps.** A source that failed says why and what to do. A failure never looks like a
  clean result.
- **Follow the trail.** `--follow` checks a bad file's C2 hosts and delivery URLs next.
- **Exports for every tool.** HTML, CSV, JSON, STIX 2.1, MISP, ATT&CK Navigator, YARA, Sigma,
  KQL, Splunk, Suricata and plain blocklists.
- **Hunting and monitoring.** Hunt by family, imphash or technique, triage VirusTotal
  retrohunts, and re-check open cases on a schedule with alerts to Slack, Teams or Discord.
- **Cached and polite.** Answers are cached for 7 days, and each service's rate limit and
  quota are respected.
- **Web page without JavaScript.** `hashbat serve` runs a local page and a JSON API.

## Example output

The same run as plain text, for copying:

```text
 1 / 1 > Malicious  80  (3 of 8 sources, high confidence)
HASH: 304c528554cbe9dc262dd40cd8d1c8aeaa7fcfc748f456ea5dd86f13e7c91dd1  SIZE: 22,546,760 bytes (21.5 MB) [filescan]
SHA1: 69cba13bff9fddcf437fd821083b893091310038  MD5: faafa4242c9e1d3eb0cac86480d1f94e [filescan, cymru, otx]
FAMILY: Metasploit (Meterpreter) tool [otx x2] weak  also: XMRig tool [otx] weak, SweetPotato tool [otx] weak +1 more
AV: IKARUS: Trojan.WinGo.Agent / OPSWAT Predictive Alin AI: Win/malicious_85 [filescan]
TYPE: application/x-msdownload; format=pe64 [filescan]  FILENAMES: 1.exe [filescan]
IMPHASH: ed8b780a3ce7ca4aba78a21f6bc3d4e0 [filescan]
FIRST_SEEN: 2026-12-10 (8 days ago) [otx]  LAST_SEEN: 2026-12-17 (1 day ago) [cymru]  KNOWN_BY: 3/8 [filescan, otx, cymru]  AV: 3/16 [filescan], 13% [cymru]
DETECTION: filescan: likely malicious, 2 reports, score 75/100; found: PE imports APIs used for code injection (thread execution hijacking); OSINT source detected malicious resource; May dynamically load APIs that use the raw socket API to access the internet +5 more  https://www.filescan.io/uploads/6b213401353c2b5bef0df6be/reports/b3156b2c-4ede-4dcc-aac7-0c93cbe54585/overview
DETECTION: otx: malicious, 3 pulses (2 ignored as bulk or off-topic)  https://otx.alienvault.com/indicator/file/304c528554cbe9dc262dd40cd8d1c8aeaa7fcfc748f456ea5dd86f13e7c91dd1
DETECTION: cymru: suspicious, 13% AV detection rate  https://hash.cymru.com
YARA: anti_dbg, disable_dep, suspicious_obfuscation_using_unescape, with_sqlite, SHA224, DebuggerCheck__QueryInfo +4 more [filescan]
RESULT: 80 MALICIOUS  [filescan +40] [otx +29] [cymru +10]  TAGS:  PEEXE   ANTI-VM   OVERLAY   GOLANG  [filescan]
LINKS: https://www.virustotal.com/gui/file/304c528554cbe9dc262dd40cd8d1c8aeaa7fcfc748f456ea5dd86f13e7c91dd1  https://bazaar.abuse.ch/sample/304c528554cbe9dc262dd40cd8d1c8aeaa7fcfc748f456ea5dd86f13e7c91dd1/  https://tria.ge/s?q=304c528554cbe9dc262dd40cd8d1c8aeaa7fcfc748f456ea5dd86f13e7c91dd1  https://www.filescan.io/uploads/6b213401353c2b5bef0df6be/reports/b3156b2c-4ede-4dcc-aac7-0c93cbe54585/overview
NEXT: hashbat hunt --imphash ed8b780a3ce7ca4aba78a21f6bc3d4e0  from [filescan]
[!] 3 OTX pulses mention this hash (campaign context, see -v) [otx]
```

## Requirements

- Python 3.11 or newer, on Linux, macOS or Windows
- Internet access to the services you use. A proxy and networks that inspect TLS are
  supported, see [Configuration](#configuration)
- API keys are optional

## Installation

[pipx](https://pipx.pypa.io) installs hashbat as its own command and keeps it apart from
other Python packages.

```bash
# Linux and macOS
python3 -m pip install --user pipx && python3 -m pipx ensurepath
pipx install git+https://github.com/ferlosec/hashbat

# Windows (PowerShell)
py -m pip install --user pipx; py -m pipx ensurepath
pipx install git+https://github.com/ferlosec/hashbat

# Update later
pipx upgrade hashbat
```

From a clone, for development:

```bash
git clone https://github.com/ferlosec/hashbat && cd hashbat
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]" && pytest
```

## Getting started

1. [Install it](#installation).

2. Open it. It starts empty, shows its options and waits for your hash. No key is needed.

   ```bash
   hashbat
   ```

3. [Add free API keys](#add-keys-in-2-minutes) when you want more sources.

   ```bash
   hashbat init             # asks for one key at a time, Enter skips
   hashbat sources --test   # shows which sources answer
   ```

To see it work on known malware, choose option 2 and give it one of the demo files in
[examples](examples). Those hold sample hashes, such as WannaCry, not anything from your computer.

## No keys? No problem

hashbat works straight after installation, without signing up anywhere. These sources need no key:

| For | Source | Adds |
|---|---|---|
| Hashes | AlienVault OTX | Community reports, families, ATT&CK techniques. Throttled without a key |
| Hashes | Maltiverse | Aggregated blocklists. Lower limit without a key |
| Hashes | FileScan.IO | Emulation verdicts and families |
| Hashes | urlscan.io | Pages that served the file. Lower limit without a key |
| Hashes | Team Cymru MHR | Antivirus detection rate |
| Hashes | CIRCL hashlookup | Known software |
| Hashes | LOLDrivers, Bootloaders.io | Abusable drivers and revoked bootloaders |
| Hosts | OTX, Maltiverse, urlscan.io, GreyNoise | Reports, blocklists, scans and known scanners |
| Hosts | Feodo Tracker, Spamhaus DROP, SANS ISC DShield | C2 servers, criminal networks, attack reports |
| Hosts | Shodan InternetDB, RDAP, DNS, Team Cymru ASN, Tor exit list | Open ports, owner, age and addresses |

Until you add a key, each run starts with one line and then carries on:

    Keyless mode: 8 sources. Run 'hashbat init' to add free keys for VirusTotal and more.

Sources without a key are listed as `– needs key`. They do not count as failures.

## Add keys in 2 minutes

`hashbat init` walks through the main free services. For each one it shows where to sign up and
asks for the key. Paste it, or press Enter to skip. Nothing shows while you type.

    $ hashbat init

      1/6  VirusTotal
           70+ antivirus engines, signatures and YARA
           Sign up: https://www.virustotal.com/gui/join-us
           Your key: https://www.virustotal.com/gui/my-apikey
           Key:
           It works.
           Saved as ****a1b2.

      2/6  abuse.ch
           MalwareBazaar, ThreatFox, URLhaus and YARAify with one key
           …

The order is VirusTotal, abuse.ch, AlienVault OTX, Maltiverse, MalShare, Hybrid Analysis. Each key
is checked for its format, tried with one call, and saved at once in
`~/.config/hashbat/config.toml`, which only you can read. Run it again whenever you like: Enter
keeps what is already there.

```bash
hashbat keys                      # what is set, masked
hashbat keys set triage           # add or replace one, also from a pipe
hashbat keys remove triage
hashbat -c work.toml <hash>       # use a different config file, with any command
```

A key with the wrong format, or one that the service rejects, gives a clear message and turns that
source off for the run. The others carry on.

### VirusTotal limits

The free API allows 4 requests a minute, so hashbat leaves 15 seconds between them. With a premium
key, raise the pace in the config file:

```toml
[virustotal]
vt_requests_per_minute = 1000
```

When the quota runs out, VirusTotal is left out for the rest of the run. With `--vt-wait-quota`
hashbat waits and tries again instead, and counts down while it does. The daily quota resets at
00:00 UTC, so that can take hours. `--wait-quota` does the same for every source.

## Modes

| Command | What it does |
|---|---|
| `hashbat <hash>` or `-f`, `-s` | Check hashes, a text file or a folder of samples |
| `hashbat` | The interactive main menu, see [below](#interactive-menu) |
| `hashbat hunt <query>` | Find samples and C2s by family, rule, threat group, ATT&CK technique or imphash |
| `hashbat retrohunt <id>` | Triage the matches of a VirusTotal retrohunt |
| `hashbat watch -f <file>` | Check again later and report what changed |
| `hashbat hosts <ip, domain or URL>` | The same check for hosts, see [below](#checking-hosts) |
| `hashbat history <hash>` | Show how a rating moved over time |
| `hashbat fetch <hash>` | Download a sample, still locked in its archive |
| `hashbat serve` | Run the web interface and JSON API |
| `hashbat init`, `hashbat keys` | [Add, list and remove API keys](#add-keys-in-2-minutes) |
| `hashbat sources`, `quota`, `cache` | Look after sources, limits and stored answers |

## Interactive menu

Run `hashbat` with no arguments in a terminal and it shows the banner, then:

```text
  [1] Check hashes, IPs, domains or URLs
  [2] Check local files or a folder of samples
  [3] Extract and check IOCs from a report or log file
  [4] Hunt samples (family, imphash, YARA rule, actor)
  [5] Watch indicators and report changes
  [6] History of an indicator
  [7] Sources and API keys
  [8] Start the web interface
  [h] Help    [q] Quit

hashbat>
```

- Pick an option by number. Each one asks only for what it needs, and after a result asks again.
- At the check prompt one indicator runs as soon as you press Enter. Paste several lines and
  hashbat waits for an empty line, so a long list can arrive in pieces, then checks them together.
- Paste a hash, IP, domain or URL straight at `hashbat>` to check it at once.
- `m` or `menu` goes back to the main menu, `q` quits from any prompt, and Ctrl-C goes back one
  level or stops a check that is running. Ctrl-Z does the same instead of suspending hashbat.
- The up arrow brings back earlier input from the session, and Tab completes file names.
- Option 7 lists the sources and adds, replaces or removes API keys.

`hashbat check` or `hashbat hosts` with nothing else asks for indicators straight away. With any
input on the command line, or when stdin is not a terminal, there is no menu, so scripts and pipes
work as before.

## Typical command lines

```bash
# One or more hashes
hashbat <hash> <hash>

# Every hash in a log, CSV or report. The rest of each line becomes its comment
hashbat -f incident.log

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
hashbat hunt --imphash <value> --max-age 30
hashbat hunt T1055 --min-detections 5 --list
hashbat hunt 'vt:type:peexe p:5+ tag:signed'

# Re-check open cases and post changes to Slack, Teams or Discord
hashbat watch -f open-cases.txt --every 6h --webhook https://hooks.example.org/…
```

## What it shows

Three levels. `-q` prints one line per indicator for bulk triage:

```text
MALICIOUS 80  304c5285…91dd1  Metasploit (weak)  pe64  3/8 sources  first 2026-12-10
```

The default is one block per indicator, about 8 to 15 lines, with only the lines that have
something to say. Every line names the source of each claim in brackets, such as `[filescan]`:

| Line | Content |
|---|---|
| Rating bar | Position, rating, score, and how many independent sources agree (high, medium or low confidence) |
| `HASH`, `SHA256`, `SHA1`, `MD5`, `SIZE` | The hash you entered, the others any source resolved, and the size |
| `FAMILY` | Malware families and tools, with aliases merged ("Metasploit (Meterpreter)"), who named each and how often. `weak` means only pulses name it |
| `ABOUT` | One line on the leading family, from Malpedia |
| `TECHNIQUE` | Techniques and campaigns such as EtherHiding, kept out of `FAMILY` |
| `AV` | Up to 5 antivirus names, by vendor |
| `TYPE`, `FILENAMES`, `IMPHASH`, `SIGNER`, `COMPILED`, `ORIGNAME`, `PACKER` | What the file is. The signer is green when valid, red when revoked or expired |
| `FIRST_SEEN`, `LAST_SEEN`, `KNOWN_BY`, `AV` | Dates with their age, which sources know the file, and each source's AV tally |
| `DETECTION` | One line per source that took a side: its verdict, what it found (signals, emulation), and its report |
| `YARA`, `NETWORK` | Rule matches, and C2s and contacted or embedded hosts, defanged |
| `RESULT`, `TAGS` | Score, rating, the points each source contributed, and tags |
| `LINKS` | Pages to open by hand, no key needed. Clickable in terminals that support it |
| `NEXT` | Up to 3 hashbat commands to pivot on, such as `hashbat hunt --imphash <value>` |
| `[!]` | Notable facts: a revoked signer, a KEV-listed CVE tied to the file, a downloadable sample |
| `[x]` | Sources that failed and what to do about it, so a gap never looks like a clean result |

`-v` shows everything: all links, signals, names and engines, file details, and under the heading
"CAMPAIGN CONTEXT" the reports, ATT&CK techniques, threat groups and CVEs that pulses mention, the
reasons for the score, and how every source answered. Nothing a pulse says is shown as a fact
about the file in the default view. Export files always hold everything.

OTX pulses describe campaigns, and some are dumps of thousands of unrelated hashes. Pulses with
more than 500 indicators, or about a family other than the agreed one, are not used for families,
techniques, groups, CVEs or reports. JSON exports still list them, with the reason under `ignored`.

Across a batch it points out shared imphashes, signers, C2s and families.
All dates are shown as YYYY-MM-DD. A date that could be read two ways stays as it was written.

hashbat never breaks a line itself. Your terminal wraps it, so hashes and URLs copy cleanly
even in a narrow window.

### Tags

| Colour | Tags |
|---|---|
| Red | `REVOKED`, `BAD SIGNATURE`, `EXPLOIT`, `CVE-…`, `BYOVD` (a driver attackers load to reach the kernel) |
| Amber | `UPX`, `PACKED`, `MACROS`, `EXPIRED CERT` |
| Green | `SIGNED`, `MSSOFT` (signed by Microsoft), `KNOWN SOFTWARE`, `TRUSTED VENDOR` |
| Grey | Anything else a source tagged the file with |

Colours carry meaning only for ratings, tags and outcomes. The prompt, status marks, buttons and
links are purple. The menu has no background colours: labels are bold and numbers are in your
terminal's default colour.

With `NO_COLOR` set, or when the output is not a terminal, hashbat prints no colour at all.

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

Output of `hashbat check -h`, from hashbat 1.0.0 on Python 3.14. Every other command has its own
`-h`, and `hashbat -h` lists them.

    usage: hashbat check [-h] [--no-banner] [-s PATH] [-f FILE] [--dups] [-o FILE]
                         [--append] [--json] [-v] [-q]
                         [--sort {score,family,comment,seen}] [--limit N] [-j N]
                         [--fail-on {suspicious,malicious}] [--follow [N]]
                         [--vt-comment TEXT] [--vt-rescan] [-c PATH] [--only A,B]
                         [--skip A,B] [--deep] [--wait-quota] [--vt-wait-quota]
                         [--cache FILE] [--no-cache] [--refresh] [--debug]
                         [HASH ...]
    
    positional arguments:
      HASH                  SHA-256, SHA-1 or MD5, or text containing them; - reads stdin
    
    options:
      -h, --help            show this help message and exit
      --no-banner           leave out the banner and status lines, as HASHBAT_NO_BANNER=1
                            does
      -s, --samples PATH    hash, inspect and check local files, also inside ZIPs; nothing
                            is uploaded (repeatable)
      -c, --config PATH     config file (default: ./hashbat.toml, then
                            ~/.config/hashbat/config.toml)
    
    input:
      -f, --file FILE       text, CSV or log file to search, whatever its layout
                            (repeatable)
      --dups                keep repeated entries
    
    results:
      -o, --output FILE     write results, by suffix: .csv .json .jsonl .md .html
                            .stix.json .misp.json .layer.json .yar .sigma.yml .kql .spl
                            .rules .txt (repeatable)
      --append              add to existing .csv or .jsonl files and skip what they
                            already hold
      --json                print JSON Lines instead of text
      -v, --verbose         show everything: campaign context, scoring, links
      -q, --quiet           one line per indicator, for triage in bulk
      --sort {score,family,comment,seen}
                            order the results, which are then shown all at the end
      --limit N             stop after N lookups
      -j, --jobs N          lookups in flight at once (default 4)
      --fail-on {suspicious,malicious}
                            exit 3 if anything rates this or worse
    
    going further:
      --follow [N]          then check up to N C2 hosts, addresses and samples tied to
                            each bad result (default 5)
      --vt-comment TEXT     post a PUBLIC VirusTotal comment on each file; fills in
                            {comment}, {family} and {rating}
      --vt-rescan           ask VirusTotal to scan each known file again
    
    sources and cache:
      --only A,B            query only these sources
      --skip A,B            leave these sources out
      --deep                also fetch VirusTotal behaviour, related hosts and comments
      --wait-quota          when a source runs out of quota, wait for more
      --vt-wait-quota       the same for VirusTotal only: wait and retry instead of
                            failing
      --cache FILE          use this cache file, for example one per investigation
      --no-cache            do not read or write the cache
      --refresh             ignore cached answers and store new ones
      --debug               log every request (keys are never logged)

## Checking hosts

File hashes are the main job. For the addresses that turn up next to them there is a separate
command, with the same options and output:

```bash
hashbat hosts 45.9.148.3 evil[.]com
hashbat hosts -f incident.log --only-resolving
```

It asks 16 sources, among them **[GreyNoise](https://www.greynoise.io)**, **[Shodan InternetDB](https://internetdb.shodan.io)**, **[SANS ISC DShield](https://isc.sans.edu)**, **[Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/)**, **[urlscan.io](https://urlscan.io)**, [AbuseIPDB](https://www.abuseipdb.com), **RDAP**, **DNS**, **Team Cymru ASN**, **Tor exit list**.
It shows the network owner, open ports, registrar, domain age, and whether the address is a
Tor exit, a known scanner or a C2 server.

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

CSV and HTML files have one column for each source that was queried, and JSON lists only those.
Sources without a key are left out.

## All API keys

`hashbat keys set <name>` adds any of these. They can also go under `[keys]` in the config file, or
into environment variables such as `HASHBAT_VIRUSTOTAL_KEY`, which win.
[config.example.toml](config.example.toml) lists every source with its signup page, price and limit.

| Service | Name | Where to find it |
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

## Configuration

hashbat reads `./hashbat.toml` if there is one, then `~/.config/hashbat/config.toml`. `-c PATH`
picks another file. Every setting is optional. [config.example.toml](config.example.toml) has
them all, with comments.

```toml
[general]
timeout = 20                   # seconds per request
proxy = "http://127.0.0.1:8080" # blank uses HTTPS_PROXY if set
ca_bundle = "/etc/ssl/corp.pem" # if your network inspects TLS
disabled = ["polyswarm"]       # sources never to ask

[keys]
virustotal = "…"
abusech = "…"

[virustotal]
vt_requests_per_minute = 4     # raise it for a premium key
```

| Environment variable | Effect |
|---|---|
| `HASHBAT_<SOURCE>_KEY` | A key, such as `HASHBAT_VIRUSTOTAL_KEY`. Wins over the file |
| `HASHBAT_NO_BANNER=1` | No banner, like `--no-banner` |
| `NO_COLOR=1` | No colour |
| `XDG_CONFIG_HOME`, `XDG_CACHE_HOME` | Where the config file and the cache live |

The cache is `~/.cache/hashbat/echoes.db`. `hashbat cache stats` shows what it holds, and
`hashbat cache clear` empties it.

## Web interface and API

```bash
hashbat serve            # http://127.0.0.1:8338
hashbat serve -p 8080
```

![Web interface](docs/images/web.png)

| Request | Answer |
|---|---|
| `GET /api/check?value=<hash>` | One finding as JSON, like `--json` plus the sources that were not asked |
| `GET /api/sources` | Sources and whether they are ready |
| `POST /api/extract` | The hashes found in the text you send |
| `POST /api/export` | Checked hashes in any export format |

A shortened answer from `GET /api/check`:

```json
{
  "query": "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa",
  "kind": "file",
  "rating": "malicious",
  "score": 98,
  "summary": "5 of 8 sources know this file and 5 hold something against it. Best family match is WannaCryptor, named by 2 sources.",
  "hashes": {"sha256": "ed01ebfb…", "sha1": "5ff465af…", "md5": "84c82835…"},
  "families": [{"name": "WannaCryptor", "sources": ["filescan", "maltiverse"], "conflicting": false}],
  "reasons": [
    {"source": "filescan", "points": 31, "stance": "malicious", "text": "malicious, 2 reports"},
    {"source": "cymru", "points": 30, "stance": "malicious", "text": "97% AV detection rate"}
  ],
  "first_seen": "2018-02-05",
  "last_seen": "2026-12-15",
  "echoes": [
    {"source": "otx", "state": "hit", "stance": "suspicious", "confidence": 0.8, "headline": "50+ pulses"}
  ]
}
```

The full answer also has names, URLs, tags, techniques, CVEs, related hosts, reports and links,
with the sources behind each value under `origins`. `--json` prints the same structure.

```bash
curl -s "http://127.0.0.1:8338/api/check?value=<hash>" | jq '.rating, .score'
```

The page is plain HTML built by hashbat: no JavaScript runs in your browser. Results arrive
one by one as each hash is checked, and Export downloads them in any format.

On any address other than your own machine it asks for the token it prints at startup. Open
the link it prints once; the token then lives in a cookie only that page can send.

## Before you use it on a live case

Every lookup tells the queried services what you are interested in. A few options go
further and contact the suspicious host itself or publish something. See
[SECURITY.md](SECURITY.md) for which ones, and how to limit what leaves your machine.

Answers are stored for 7 days, or 1 day if nobody knew the hash. Use `--refresh` to ask again.

## Troubleshooting

| Problem | What to do |
|---|---|
| `hashbat: command not found` after installing | Run `pipx ensurepath`, then open a new terminal |
| A source says "rate limit" or "quota" | Add its free key with `hashbat init`. For VirusTotal, `--vt-wait-quota` waits for the quota instead, and `hashbat quota` shows what is left |
| `CERTIFICATE_VERIFY_FAILED` | Your network inspects TLS. Set `ca_bundle` to your company's CA file, see [Configuration](#configuration) |
| Nothing answers behind a proxy | Set `proxy` in the config file, or `HTTPS_PROXY` |
| A key is rejected | `hashbat sources --test` sends one live query per source and says which keys work |
| Old answers | `--refresh` asks again and stores the new answer. `hashbat cache clear` empties the cache |
| The prompt shows a hash you did not type | Your shell brought back an old command. Type just `hashbat`; it ignores anything typed before its prompt appears |
| No banner or colour | Normal in a pipe, with `--json`, below 50 columns, or with `NO_COLOR` or `HASHBAT_NO_BANNER` |
| The web page asks for a token | It listens on more than your own machine. Open the link `hashbat serve` printed |
| Something else | Run with `--debug` to log every request (keys are never logged) and [open an issue](https://github.com/ferlosec/hashbat/issues) |

## Author

hashbat is written and maintained by **Benjamin Ferlauto**
([@ferlosec](https://github.com/ferlosec)). Bug reports and ideas are welcome in
[issues](https://github.com/ferlosec/hashbat/issues). Report security problems privately, as
described in [SECURITY.md](SECURITY.md).

## Contributing and licence

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md). hashbat is
[MIT licensed](LICENSE), © 2026 Benjamin Ferlauto. It is not affiliated with the services it
queries.
