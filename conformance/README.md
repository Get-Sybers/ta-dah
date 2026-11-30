# Conformance suite

Proves the `tadah` binary implements `core/SPEC.md` exactly, on every OS:

```sh
go test ./conformance                  # check
go test ./conformance -update          # rewrite expectations after an intended change; review git diff
```

The test drives the CLI in-process (`tadah.Run`) with the core embedded in the
binary. Each case in `cases/<name>/` has a fixed `workspace/` (key, terms, canary
pool, config), an optional `input/` and an optional `bulk_extractor/` output dir.
The test runs scan, map, apply, restore and verify. Feature files and output
trees must match `expected/` byte for byte, and vaults must match semantically.
It also checks idempotence (map twice, re-scan the output), `--core` overrides
and the CLI basics, and runs `mint` against an in-process mock of the
canarytokens API (expectations in `mint/`).

| Case | Covers |
| --- | --- |
| `basic` | a small fake company dataset: every detector, terms, pins, paired AWS canaries, binary skip, excluded dirs, CRLF, UTF-8, path anonymisation, edge cases |
| `stress` | 600 generated lines of adjacent, overlapping and near-miss values: the regex and boundary torture test (`ADVERSARIAL`: skips the "output is clean" checks) |
| `bulk-extractor` | importing bulk_extractor 2.x feature files (octal escapes, `-R` forensic paths, invalid UTF-8, Luhn failures) merged with the built-in scan |
| `url-canaries` | opt-in URL → web canary, then pool exhaustion → template fallback |
| `decode` | secrets inside encodings: PowerShell `-EncodedCommand`, `base64 -d`, Kubernetes secret, basic auth, Docker/npm auth, JWT (and one that is not), UTF-16LE and UTF-16BE files, percent escapes, PEM keys (LF, CRLF, JSON-escaped), nested base64, and an untouched control file; `restored/` equals `input/` except the skipped binary |
| `secrets` | credentials in commands and config (`curl -u`, `sshpass`, `net use`, `ldapsearch`, `mysql`, URL userinfo, `.netrc`, XML), provider keys with their prefix and hex-ness kept, unquoted `password:` lines, and the placeholders and code that must not change |
| `slopmop` | importing slopMop's `exposure.csv` (`slopmop/exposure.csv` is real slopMop 0.6.5 output for `input/`): usernames, a tenant GUID, hosts, short values refused |

The expectations were first produced by an independent reference implementation
and cross-checked against this one, so they are not just a snapshot of the Go
code. Treat any `-update` diff as a behaviour change to review.

All fixture secrets are fake: AWS's documented example key, `pk_test_EXAMPLE…`,
and canary values on `.invalid` hosts. The fixture canary values are in the format of
the real thing (`AKIAFIXTURECANARY001`, a 40-character secret) because a substitute
that is not in the format of what it replaces is rejected (SPEC §3.2). `.gitattributes` keeps the fixtures'
line endings (some are CRLF on purpose) identical on every OS.
