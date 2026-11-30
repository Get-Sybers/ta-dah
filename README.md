# ta-dah

**Anonymise real data before it goes into AI-assisted development, and plant
canary tokens so you find out if it ever leaks.**

ta-dah scans a directory of real data (code, configs, logs, CSVs, docs) and
extracts everything sensitive, in the style of
[bulk_extractor](https://github.com/simsong/bulk_extractor). It maps each value
into a **pre-established fake business, Ta-dah Holdings**, and swaps credentials
and links for **[canarytokens](https://github.com/thinkst/canarytokens)**. The
anonymised copy is consistent, realistic and safe to hand to an AI. If someone
uses one of the planted keys or opens one of the planted links, you get an alert.

```
John Smith <john.smith@acmewidgets.com>, +61 412 345 678     Orla Olsen <orla.olsen@tadah.example>, +44 7700 900298
DB_HOST=prdsql01.corp.acmewidgets.com                  ──▶   DB_HOST=saiph-76.corp.tadah.example
aws_access_key_id = AKIAIOSFODNN7EXAMPLE                     aws_access_key_id = <your AWS canarytoken>
REDIS_HOST=10.20.30.40                                       REDIS_HOST=198.19.65.212
```

The same real value always becomes the same fake, across files, runs and
executors. You can therefore anonymise a repo today and more logs next week, and
the AI still sees one coherent company. `restore` maps AI output (code, reports,
patches) back to the real values.

## One core, four executors

The behaviour lives in **one place**, `core/`, as data plus a normative spec.
Four native executors implement it, so ta-dah runs wherever you are: a static
Go binary, a stdlib-only Python script, a PowerShell script for Windows shops, or
Bash on any Linux box.

```
core/                       ← the single source of truth
  ruleset.json              what is sensitive (detectors) and how each category is mapped (generators, keep-lists)
  context/tadah.json        the fake business every value is mapped into
  SPEC.md                   the algorithm, precise enough for byte-identical output
  tools/lint_ruleset.py     keeps detector regexes in a dialect that is identical in RE2, Python, .NET and POSIX awk
conformance/                ← proves each executor matches the core
executors/
  go/  python/  powershell/  bash/
```

Executors contain no rules of their own. Add a detector, keep-list entry or fake
company to `core/` and every executor picks it up. `conformance/run.sh` runs the
same cases (including a 600-line adversarial corpus) against any executor and
requires byte-identical feature files, outputs and vaults. CI runs it for all
four.

| Executor | Run | Needs |
| --- | --- | --- |
| Python | `python3 executors/python/tadah.py …` | Python 3.8+ (stdlib only) |
| Go | `cd executors/go && go build -o tadah ./cmd/tadah` then `executors/go/tadah …` | Go 1.24 to build; the binary has no dependencies |
| PowerShell | `pwsh -File executors/powershell/tadah.ps1 …` | PowerShell 7.2+ |
| Bash | `bash executors/bash/tadah.sh …` | bash 4+, gawk (not mawk), jq, openssl, curl |

All four take the same arguments, which are used below as `tadah`.

## Workflow

```sh
tadah init                                  # creates ./.tadah (secret key, vault, terms, canary pool)
$EDITOR .tadah/terms.json                   # tell it your company, people and project names (see below)
tadah mint --kind aws_keys --count 5 --email you@yourco.com   # optional: fill the canary pool
tadah run ./real-data ./for-ai              # scan + map + apply
tadah verify ./for-ai                       # advisory leak check against every real value in the vault
# ... give ./for-ai to your AI tool ...
tadah restore ./ai-output ./ai-output-real  # map fakes in the AI's work back to real values
```

`run` is three steps you can also run separately:

1. **`scan INPUT`** writes bulk_extractor-style feature files to
   `.tadah/features/<category>.txt` (`path  offset  detector  feature  context`).
   Review them: delete a false-positive line, then run `map`.
2. **`map`** assigns each value a fake and records it in `.tadah/vault.json`.
   Existing mappings never change.
3. **`apply INPUT OUTPUT`** writes the anonymised copy. File names are
   anonymised too, and binary files are skipped, not copied.

> **`.tadah/` contains the real values and the reversible mapping.** It is
> gitignored. Never commit it, share it, or let an AI read it.

### Telling ta-dah what regexes can't find

Emails, domains, IPs, keys, tokens, card numbers, phones and MACs are found
automatically. Names of people, your company, customers, projects and hosts
are not. List them in `.tadah/terms.json`:

```json
{
  "terms": [
    {"category": "org",      "values": ["Acme Widgets", "AcmeWidgets", "ACME"], "fake": "Ta-dah Holdings"},
    {"category": "domain",   "values": ["acmewidgets.com"], "fake": "tadah.example"},
    {"category": "person",   "values": ["John Smith", "Smith, John", "jsmith"]},
    {"category": "project",  "values": ["Project Falcon", "Falcon"]},
    {"category": "hostname", "values": ["PRDSQL01"]}
  ],
  "keep": ["localhost"]
}
```

Values in one entry are one entity. `John Smith`, `Smith, John` and `jsmith`
become `Orla Olsen`, `Olsen, Orla` and `oolsen`, and `john.smith@…` becomes
`orla.olsen@…`. `fake` pins an entity to a specific member of the fake business,
for example your company → Ta-dah Holdings and your domain → `tadah.example`.

## The fake business: Ta-dah Holdings

`core/context/tadah.json` defines a fictional services group (logistics,
payments, software), with staff, subsidiaries, systems, offices and the pools
every fake is drawn from. It is built so that nothing it produces can belong to a
real third party:

* domains use the reserved `.example` TLD (RFC 2606), for example `tadah.example`
  and `limelight-presto.example`, and fake emails always land on reserved
  domains;
* IPv4 addresses come from `198.18.0.0/15` (RFC 2544 benchmarking);
* phone numbers come from ranges reserved for fiction (US 555-01xx, Ofcom drama
  numbers);
* card numbers use the `400000` test prefix with a valid Luhn digit;
* AWS account IDs come from an `11112222xxxx` range, modelled on the
  `111122223333` example ID in AWS's documentation.

Mappings are deterministic: `HMAC-SHA256(workspace key, category:value)` picks
from the pools, with collision probing so two real values never share a fake.
Format-preserving "shape" fakes keep token prefixes (`ghp_`, `xoxb-`) and
separators, so code still parses. Public infrastructure (`github.com`,
`s3.amazonaws.com`, `pypi.org`, code namespaces such as `System.Net`) is left
alone, while tenant names inside SaaS domains (`acme.sharepoint.com`) are
anonymised.

To give data from another industry a matching fake world, add another context
file and point `.tadah/config.json` `"context"` at it.

## Canary tokens

`tadah mint` calls the canarytokens API
(`POST /d3aece8093b71007b5ccfedad91ebb11/generate`, as in
[thinkst/canarytokens](https://github.com/thinkst/canarytokens)) on
canarytokens.org or your self-hosted server (`--server`). It needs `--email` or
`--webhook` for alerts. Tokens go into `.tadah/canaries.json`, a pool that `map`
draws from offline:

| Real value | Replaced by | Default |
| --- | --- | --- |
| AWS access key ID + secret | an `aws_keys` canary, **paired**: the secret next to a key ID gets that canary's secret | on (falls back to a format-preserving fake when the pool is empty) |
| URLs | a `web` canary URL | opt-in: `{"categories": {"url": {"enabled": true}}}` in `.tadah/config.json` |
| emails / hostnames | `smtp` / `dns` canaries | opt-in: override that category's generator in `config.json` |

Each canary is used for exactly one real value, and the vault records which.
When an alert fires, the token ID tells you which value and dataset leaked.
Credit-card canaries need a browser captcha on canarytokens.org, so they can't be
minted by a script.

Keep in mind that an AI agent that *executes* code containing a canary AWS key
will trigger the alert itself. That is intended (you learn the key was used), but
expect it in agentic setups.

## bulk_extractor

ta-dah's feature files use bulk_extractor's shape and escaping (`\ooo`), and it
can use bulk_extractor directly:

```sh
tadah scan ./data --bulk-extractor              # runs bulk_extractor -o .tadah/bulk_extractor -R ./data, imports it, and merges with the built-in scan
tadah scan --from-bulk-extractor ./be-out       # import an existing bulk_extractor output directory
```

`email`, `domain`, `url`, `telephone`, `ccn`, `ip` and `ether` recorders map to
ta-dah categories (`core/ruleset.json` → `bulk_extractor.recorders`). Features
bulk_extractor found inside compressed or encoded data (`…-GZIP-…`) are mapped
and replaced wherever they appear in plain text. The compressed bytes themselves
are not rewritten.

## Limitations (v0.1)

* People, company and project names are only found through `terms.json`. There
  is no NER.
* Not yet detected: IPv6 addresses, PEM private key blocks (multi-line), cloud
  keys other than AWS, GitHub, Slack, Stripe and Google.
* Binary files are skipped (not copied). Archives are not unpacked or rewritten.
* `restore` is exact except where two real spellings of one entity share a fake
  (`Project Falcon` and `Falcon` → `Labyrinth-Wisp`). It then picks one.
* `verify` is advisory: a fake can contain a short real value by coincidence.
* The Bash executor needs gawk. Ubuntu's default mawk mis-handles regex
  intervals. Other awks must pass its self-test.

## Contributing

* Changing behaviour means changing `core/` (and `SPEC.md` if the algorithm
  changes), then `python3 core/tools/lint_ruleset.py`, then regenerating
  expectations with `conformance/run.sh --regen python3 executors/python/tadah.py`.
  Review the diff, then make the other executors pass `conformance/run.sh <executor>`.
* Detector regexes must stay in the portable dialect (SPEC §3.1). The linter
  rejects anything that would behave differently in RE2, Python, .NET or POSIX
  awk.
