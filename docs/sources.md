# Sources

Run `hashbat sources` to see what is ready and `hashbat sources --test` to prove
that each one answers.

Signup pages, prices and rate limits are in [config.example.toml](../config.example.toml).

"Weight" is the most a fully confident answer from that source can count for.

## Files, no key needed

| Source | Adds | Hash types | Weight |
|---|---|---|---|
| `otx` AlienVault OTX | Pulses: campaign context, and a weak vote on the family | all | 0.60 |
| `maltiverse` Maltiverse | Aggregated blocklists, contacted hosts, file names | all | 0.70 |
| `filescan` FileScan.IO | Verdict and score, signals, emulation, YARA, AV names and tally, hashes, PE details, embedded IOCs | SHA-256 | 0.80 |
| `urlscan` urlscan.io | Recently scanned pages that served the file | SHA-256 | 0.50 |
| `cymru` Team Cymru MHR | AV detection rate and last-seen date | MD5, SHA-1 | 0.75 |
| `hashlookup` CIRCL hashlookup | NSRL and Linux package membership | all | 0.85 |
| `loldrivers` LOLDrivers | Vulnerable and malicious Windows drivers | all | 0.90 |
| `bootloaders` Bootloaders.io | Revoked and malicious UEFI bootloaders | all | 0.90 |

OTX and Maltiverse accept an optional key that raises their limits. Anonymous OTX
access is throttled often, and Maltiverse allowed 20 anonymous lookups
per half day or so when last checked, so get both keys if you check batches.

urlscan.io also takes an optional key.

Team Cymru is asked through Google's DNS-over-HTTPS service, so it works behind a proxy.
It also means Google sees those lookups. Add `cymru` to `disabled` to avoid that.

## Files, key needed

| Source | Config key | Adds | Hash types | Weight |
|---|---|---|---|---|
| `virustotal` VirusTotal | `virustotal` | AV engines, signatures, YARA, imphash; behaviour, hosts and comments with `--deep` | all | 0.95 |
| `malwarebazaar` MalwareBazaar | `abusech` | Family, vendor intel, YARA, delivery method | all | 0.92 |
| `threatfox` ThreatFox | `abusech` | C2 addresses tied to the sample | SHA-256, MD5 | 0.90 |
| `urlhaus` URLhaus | `abusech` | Delivery URLs and whether they are live | SHA-256, MD5 | 0.88 |
| `yaraify` YARAify | `abusech` | YARA and ClamAV matches, also on unpacked layers | all | 0.55 |
| `joesandbox` Joe Sandbox | `joesandbox` | Sandbox verdict, threat name | all | 0.88 |
| `triage` Triage | `triage` | Sandbox score, family, C2 configuration | all | 0.88 |
| `intezer` Intezer | `intezer` | Code-reuse verdict and family | all | 0.88 |
| `hybridanalysis` Hybrid Analysis | `hybridanalysis` | Falcon Sandbox verdict and score | SHA-256 | 0.85 |
| `opentip` Kaspersky OpenTIP | `opentip` | Reputation, detection names, popularity | all | 0.85 |
| `valhalla` Valhalla | `valhalla` | Nextron YARA rule matches | SHA-256 | 0.85 |
| `metadefender` MetaDefender | `metadefender` | OPSWAT multi-engine results | all | 0.80 |
| `mwdb` MWDB | `mwdb` | CERT Polska tags and parsed configurations | all | 0.80 |
| `polyswarm` PolySwarm | `polyswarm` | Engine verdicts and PolyScore | all | 0.75 |
| `virusshare` VirusShare | `virusshare` | Archived AV results | all | 0.75 |
| `malshare` MalShare | `malshare` | Sample availability and origin URLs | all | 0.55 |

## Your own servers

Add one config block per server. Names must differ, and become `misp-<name>` and so on.

| Source | Config block | Adds | Takes | Weight |
|---|---|---|---|---|
| `misp` MISP | `[[misp]]` | Events, threat actors, galaxy clusters | all hashes | 0.85 |
| `cape` CAPEv2 | `[[cape]]` | Sandbox score and family | all hashes | 0.85 |
| `hashlookup-<name>` hashlookup | `[[hashlookup]]` | Your gold images and allowlists | all hashes | 0.85 |

## Reference data

Family names, aliases and the groups linked to them come from
[Malpedia](https://malpedia.caad.fkie.fraunhofer.de)'s public family list
(Fraunhofer FKIE, CC BY-NC-SA 3.0), downloaded on first use and refreshed weekly.

CVE urgency comes from CISA's Known Exploited Vulnerabilities catalogue and from
[EPSS](https://www.first.org/epss/) by FIRST.

Each service has its own terms. Several free tiers rule out commercial use, so check
before using hashbat at work.

## Linked only

ANY.RUN, Censys, crt.sh and the Wayback Machine appear as links to open by hand.
hashbat does not scrape pages.
