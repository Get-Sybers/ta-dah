# Conformance suite

Proves an executor implements `core/SPEC.md` exactly:

```sh
conformance/run.sh python3 executors/python/tadah.py
conformance/run.sh executors/go/tadah
conformance/run.sh pwsh -NoProfile -File executors/powershell/tadah.ps1
conformance/run.sh bash executors/bash/tadah.sh
```

Each case in `cases/<name>/` has a fixed `workspace/` (key, terms, canary pool,
config), an optional `input/` and an optional `bulk_extractor/` output dir. The
harness runs scan, map, apply, restore and verify. Feature files and output trees
must match `expected/` byte for byte, and vaults must match semantically. It also
checks idempotence (map twice, re-scan the output) and runs `mint` against
`tools/mock_canarytokens.py`.

| Case | Covers |
| --- | --- |
| `basic` | a small fake company dataset: every detector, terms, pins, paired AWS canaries, binary skip, excluded dirs, CRLF, UTF-8, path anonymisation, edge cases |
| `stress` | 600 generated lines (`tools/gen_stress.py`) of adjacent, overlapping and near-miss values: the regex-engine and boundary torture test (`ADVERSARIAL`: skips the "output is clean" checks) |
| `bulk-extractor` | importing bulk_extractor 2.x feature files (octal escapes, `-R` forensic paths, invalid UTF-8, Luhn failures) merged with the built-in scan |
| `url-canaries` | opt-in URL → web canary, then pool exhaustion → template fallback |

Expectations come from the Python reference. After an intended behaviour change:

```sh
conformance/run.sh --regen python3 executors/python/tadah.py
git diff conformance/          # review every changed expectation
```

All fixture secrets are fake: AWS's documented example key, `pk_test_EXAMPLE…`,
and canary values on `.invalid` hosts.
