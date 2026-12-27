---
name: verify
description: Verify Deco MAC Guard runtime changes with fast static checks and offline synthetic fixtures before shipping.
---

# Verify Deco MAC Guard

For docs-only or test-only changes, skip this runtime workflow. Check the
changed material and run targeted tests when needed.

## Fast checks

From the repository root with Python 3 available:

```sh
git diff --check
python -m compileall -q custom_components/deco_mac_guard tests
python -m unittest discover -s tests -v
```

On Windows, `py -3` can replace `python`. The suite uses standard-library
`unittest` and `tests/helpers.py` to load integration modules without Home
Assistant. The integration has no separate build step.

## Exercise shipped code offline

- Use the fake coordinators, Home Assistant bus, in-memory store, and
  blocklist client in `tests/test_guard.py` to run controller evaluation
  through dry-run, scoped enforcement, and capacity pruning. Check events,
  fake router writes, and preservation of manual blocks.
- Use `tests/test_deco_api.py` to exercise request and response handling with
  the fake upstream API. Cover the empty blocklist and plain acknowledgements.
- Try to break the changed path with synthetic input. For MAC parsing, run the
  malformed-input cases in `tests/test_mac_utils.py`. For router error paths,
  inject an `OSError` from the fake blocklist read. Check Probe API reports
  failure and retains the last known list. When testing writes, inject a fake
  write failure and check the reported action and per-MAC cooldown.
- Use only synthetic identifiers. Keep sockets and the router offline by
  substituting fakes for transport, probes, and optional AdGuard calls.
- Report the commands, cases and observed results, plus any behavior the
  fixtures could not verify on Home Assistant or Deco firmware.
