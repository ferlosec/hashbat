# Security

Report vulnerabilities privately through
[GitHub security advisories](https://github.com/ferlosec/hashbat/security/advisories/new),
not in a public issue.

Worth knowing when you run hashbat:

- **Lookups disclose indicators.** Every source you enable learns what you ask about. For a
  targeted intrusion that can tip off an attacker who watches for it. Use `--only` to stay
  with sources you trust, such as your own MISP.
- **Your files never leave your machine.** `--samples` only sends hashes.
- **hashbat never contacts a suspicious host.** It only asks threat-intelligence services
  about hashes.
- **`--vt-comment` publishes.** Anyone on VirusTotal can read the comment.
- **Downloads are real malware.** `hashbat fetch` saves samples from collections in their locked
  or compressed archive, and never opens or runs them.
- **Keys** live in a config file written with mode 0600, or in environment variables. They are
  typed without echo, shown only as their last four characters, and kept out of error messages,
  `--debug` logs, exports and the cache. `hashbat init` and `keys set` send a new key to its own
  service once, to test it.
- **The web interface** listens on 127.0.0.1. On any other address it requires a
  random token, but traffic is plain HTTP, so put a TLS proxy in front of it.
