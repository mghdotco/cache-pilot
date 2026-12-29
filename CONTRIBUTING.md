# Contributing to cache-pilot

Contributions, RFC edge cases, and new header-config parsers are welcome!

## Local Verification

```bash
python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m cache_pilot.cli demo
```

## Guidelines

- Keep runtime dependencies at zero (`dependencies = []`).
- Add unit tests for every new directive, config parser, or rule.
