# Contributing

```bash
git clone https://github.com/ferlosec/hashbat && cd hashbat
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check . && ruff format --check . && pytest
```

Tests never touch the network. Connectors are tested against canned replies.

## Adding a source

1. Subclass `Source` in the module under `src/hashbat/sources/` that fits best.
2. Set `name`, `title`, `about`, `weight`, and `key_name` if it needs a key.
   Set `accepts` if it takes anything other than all three hash types (hosts are `ip`,
   `domain` and `url`, most specific first), `pace` if it has a
   rate limit, and `lineage` if it republishes another source's data.
3. Implement `lookup`. Return `self.echo(...)` for a known indicator and raise
   `NotFound` for an unknown one. Use `self.get` and `self.post`, which handle
   pacing, quota waits, errors and keeping keys out of messages. Raise `KeyRejected` or
   `QuotaReached` if the service says so in a way that HTTP status codes do not show.
4. List the class in `FILE_SOURCES` or `HOST_SOURCES` in `sources/__init__.py`.
5. Describe the key in `SERVICES` in `keys.py`, or list the source in `KEYLESS` if it has none.
   Only give a strict format if the service documents one. Override `probe` if a lookup
   would not notice a wrong key.
6. Regenerate the example file:
   `python -c "from hashbat.config import TEMPLATE; print(TEMPLATE, end='')" > config.example.toml`
7. Add a row to `docs/sources.md`, and a test.

Use official APIs only. Do not scrape pages or work around bot protection.

### Choosing a stance and weight

`weight` is how far to trust the source when it is fully confident. `confidence`
is how sure this particular answer is. Ask what a false positive looks like:
being listed somewhere is weaker evidence than being convicted there.

Tie a host to a file as `c2` or `delivery` only when the source says so. Everything else is
`contacted`, because `c2` and `delivery` end up in blocklists and detection rules.

## Adding an export format

Write a function that takes the findings and an open file, and list it in `FORMATS` in
`export/__init__.py`. The command line and the web interface pick it up from there. Text
from sources is untrusted, so escape it for the format you write.
