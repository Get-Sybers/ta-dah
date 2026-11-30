# ta-dah

**Anonymise real data before it goes into AI-assisted development, and plant
canary tokens so you find out if it ever leaks.**

ta-dah scans a directory of real data (code, configs, logs, CSVs, docs) and
extracts everything sensitive, in the style of
[bulk_extractor](https://github.com/simsong/bulk_extractor), **including what is
hidden inside encoded content** (base64, PowerShell `-EncodedCommand`, JWTs,
basic-auth headers, Kubernetes secrets, URL escapes, PEM keys, UTF-16 files),
using the decoders and credential rules of
[slopMop](https://github.com/Get-Sybers/slopMop). It maps each value
into a **pre-established fake business, Ta-dah Holdings**, and swaps credentials
and links for **[canarytokens](https://github.com/thinkst/canarytokens)**. The
anonymised copy is consistent, realistic and safe to hand to an AI. If someone
uses one of the planted keys or opens one of the planted links, you get an alert.

```
John Smith (john.smith@acmewidgets.com, +61 412 345 678)     Sakura Hatake (sakura.hatake@tadah.example, +44 7700 900298)
DB_HOST=prdsql01.corp.acmewidgets.com                  ──▶   DB_HOST=konoha-db07.corp.tadah.example
aws_access_key_id = AKIAIOSFODNN7EXAMPLE                     aws_access_key_id = <your AWS canarytoken>
REDIS_HOST=10.20.30.40                                       REDIS_HOST=198.19.65.212
```

The same real value always becomes the same fake, across files and runs. You can
anonymise a repo today and more logs next week, and the AI still sees one
coherent company. `restore` maps AI output (code, reports, patches) back to the
real values.

## Install

`tadah` is a single self-contained binary for Linux, macOS and Windows (amd64
and arm64), with no runtime dependencies. The rules and the fake business are
compiled in.

* **Download** a build from the latest CI run (Actions → `ci` → artifacts
  `tadah-<os>-<arch>`), or
* **build it** with Go 1.24+:

  ```sh
  go build -o tadah ./cmd/tadah            # tadah.exe on Windows
  # or for another platform:
  GOOS=windows GOARCH=amd64 go build -o tadah.exe ./cmd/tadah
  ```

## Workflow

```sh
tadah init                                  # creates ./.tadah (secret key, vault, terms, canary pool)
# edit .tadah/terms.json: your company, people and project names (see below)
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
   anonymised too, text inside encodings is rewritten in the encoding it had,
   UTF-16 and UTF-32 files keep their encoding, and other binary files are
   skipped, not copied.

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

Values in one entity share one fake, written in the form of each real value:
`John Smith`, `Smith, John` and `jsmith` become `Sakura Hatake`, `Hatake, Sakura`
and `shatake`, `john_smith` becomes `sakura_hatake`, `JohnSmith` becomes
`SakuraHatake`, and `john.smith@…` becomes `sakura.hatake@…`. `fake` pins an entity to a specific member of the fake business,
for example your company → Ta-dah Holdings and your domain → `tadah.example`.

## Encoded content

A secret is often not in the file as text. `scan` finds **regions** of encoded text,
decodes them, and runs the detectors and your terms on what they hold; `apply` and
`restore` change the decoded text and write it back **in the encoding it had**. A
region that nothing changes is never rewritten.

| Found inside | Example | Becomes |
| --- | --- | --- |
| PowerShell `-EncodedCommand` (UTF-16LE base64) | `powershell -enc bgBlAHQA…` | the same command, its hosts, users and passwords faked |
| `echo … \| base64 -d`, `FromBase64String("…")`, `b64decode("…")` | a script in base64 | the script with fakes, base64 again |
| basic authentication, Docker `auth`, `.npmrc` `_auth` | `Authorization: Basic c3ZjX2JhY2t1cDpC…` | `user:password` faked, base64 again |
| Kubernetes-style `password:`, `username:` fields | `db_password: UHIwZERiUEBz…` | the password faked in the same shape |
| a JWT | `eyJhbGciOi….eyJzdWIiOi….c2ln…` | still a JWT: the claims (email, name, tenant GUID) faked, the signature replaced |
| gzip / zlib / deflate inside base64 | a compressed config | decompressed, faked, compressed again |
| URL escapes | `mail=john.smith%40acme.com`, `password=p%40ss` | the same escapes around the fake |
| PEM private keys, also as a JSON string | `-----BEGIN RSA PRIVATE KEY-----` | a body of the same length, wrapped as before |
| UTF-16 / UTF-32 files with a byte-order mark | a Windows event log | anonymised and written back in UTF-16 |

Encodings nest (up to three deep). A feature found inside one carries its path in the
offset column, in bulk_extractor's style: `142-BASE64-7` is byte 7 of the text that
the base64 at byte 142 decodes to. `verify` reads decoded text too, so a real value
that only a decoder can see is still reported. `restore` is exact, with one limit:
an unpadded base64 text whose length, after a substitution, is a multiple of four
looks the same padded or not, so it is written padded. What it holds is restored
exactly.

The decoders are data (`core/ruleset.json` → `decoders`) and the codecs follow
slopMop's. To switch decoding off, set `{"decode": {"enabled": false}}` in
`.tadah/config.json`: UTF-16 files are then binary again, and `scan`, `apply`, `restore`
and `verify` must all use the same setting. ta-dah cannot decrypt: it opens encodings
and compression, not ciphertext.

### Credentials in commands and config

Many of slopMop's rules for secrets in command lines and config are ported, so a
password or a login is found where it stands, not only after `password=`:
`curl -u`, `sshpass -p`, `net use /user:`, `net user … /add`, `ConvertTo-SecureString`,
`-Password '…'`, `ldapsearch -D … -w`, `mysql -u … -p…`, `schtasks /rp`,
`user:password@host` in a URL, `.netrc`, `<add key="…Password" value="…"/>`,
`--password`/`--token` options, and an unquoted `password: value` line (a value with
a digit or a symbol, so that `password = password_input` in code is left alone).
Provider keys are recognised by their format, with the prefix kept in the fake
(`sk-ant-…`, `hf_…`, `npm_…`, `glpat-…`, `dapi…` and 32 more) and a hex token staying
hex. A rule that takes both a login and a password from one match gives each its own
category. Placeholders (`${DB_PASS}`, `<redacted>`, `changeme`, type names such as
`password: string`) are left alone, using slopMop's lists.

## How it is organised

```
core/                       ← the single source of truth, embedded into the binary
  ruleset.json              what is sensitive (detectors), how encoded text is opened (decoders) and how each category is mapped (generators, keep-lists)
  context/tadah.json        the fake business every value is mapped into
  SPEC.md                   the algorithm, precise enough to give byte-identical output
cmd/tadah/                  the CLI entry point
internal/tadah/             the implementation (scan, decode, map, apply/restore/verify, slopMop import, mint)
conformance/                fixtures + expected outputs; `go test ./...` proves the binary matches the spec
tools/fgnwctx/              generates core/context/tadah.json from the fake data in FGNW
```

Behaviour is data. To add a detector, a keep-list entry or a whole new fake
company, edit `core/`. To try an edit without rebuilding, run
`tadah --core ./core …` (or set `TADAH_CORE`). Rebuild to bake it in.

## The fake business: Ta-dah Holdings

`core/context/tadah.json` is the established fictional group every real value is
mapped into. Its data comes from the fake data of **FGNW**, the Fourth Great Ninja
War range ([Get-Sybers/FGNW](https://github.com/Get-Sybers/FGNW)): the characters
are the people, the hidden villages, clans and offices the organisations and
subsidiaries, the Active Directory forest the domains, the VM names
(`konoha-ws1`, `akatsuki-dc1`) the host naming, the themed websites the domain
words and the techniques the project code names. FGNW is what ta-dah swaps
sensitive data **for**, never input to be scanned. The names are fictional
characters of the Naruto franchise and are used as placeholder data only (see
FGNW's `credits.md`).

The file is generated, not hand-edited. `source` in it records the FGNW commit:

```sh
go run ./tools/fgnwctx --fgnw ../FGNW        # rewrites core/context/tadah.json
go test ./... && go test ./conformance -update   # then review the git diff
FGNW_DIR=../FGNW go test ./tools/...         # checks the committed file is what FGNW produces
```

### A substitute is in the format of what it replaces

FGNW's raw values are not substitutes yet: a given name with a macron or a space,
a `.ninja` domain, a 22-character login. The generator reduces every value to the
format of the value it will replace, and `core/ruleset.json` declares each format
once (`format`, `max_length` and `list_formats`):

| Replaces | Replaced by | Format |
| --- | --- | --- |
| person | `Sakura Hatake`, a given name and a family name from FGNW | two ASCII words; written as the real value is: `Hatake, Sakura`, `sakura.hatake`, `sakura_hatake`, `SakuraHatake`, `shatake`, `shatake2` |
| username, login | the same people | `first.last` or `flast`, at most 20 characters (sAMAccountName) |
| e-mail address | `sakura.hatake@navigation-suna.example` | `local@domain` on a reserved domain |
| domain | FGNW website and village words: `shinobi-news.example` | DNS labels of at most 63 characters, under the reserved `.example` TLD |
| host name | FGNW's `<site>-<role><n>`: `konoha-ws07`, `akatsuki-db3` | letters, digits and hyphens, at most 15 characters (NetBIOS) |
| SaaS tenant | `tadah-kiri-841.sharepoint.com` | one DNS label |
| organisation | `Hidden Leaf Village`, `Uchiha Holdings` | capitalised words |
| project | a jutsu name: `Rasengan`, `Chidori-Kamui` | one code name; an identifier stays one (`acme_corp` → `tsurugi_logistics`, `AcmeCorp` → `TsurugiLogistics`) |
| place | `Konohagakure`, `Land of Fire`, `Upper Kirigakure Harbour` | a capitalised proper noun |
| IPv4 | `198.18.0.0/15` (RFC 2544) | dotted quad |
| phone | ranges reserved for fiction (US 555-01xx, Ofcom drama numbers) | the separators of the real number: `+61 412 345 678` keeps spaces, `555-123-4567` hyphens |
| card | `400000…` (16 digits), `370000…` (15, American Express) | Luhn-valid, the length and layout of the real number |
| AWS key, token, password | an AWS canarytoken, else a shape-preserving fake | same prefix (`AKIA`, `ghp_`, `github_pat_`, `xoxb-`), length and character classes |
| AWS account ID | `11112222xxxx` | 12 digits |

A context that breaks a format does not load, a fake that breaks it (a generated
one, a canary value or a pin in `terms.json`) stops `map` with an error that names
the category and the value, and the tests render the whole space of every
template against the formats. A workspace can override a category's `format` or
`max_length` in `config.json` when it needs to.

FGNW has 143 usable given names and 37 family names, so ta-dah can offer 5,291
distinct fake people (and as many e-mail local parts for each fake domain), about
17,000 host names, 60,000 domain roots, 800 organisations, 1,000 project names
and 800 places (at the commit in `source`). That is enough for the people, hosts
and domains of a large repository. A dataset with more distinct people than that
needs a larger FGNW (more characters flow through on regeneration) or its own
context.

Mappings are deterministic: `HMAC-SHA256(workspace key, category:value)` picks
from the pools, with collision probing so two real values never share a fake.
Nothing a context produces can belong to a real third party. Fake domains use
`.example` (RFC 2606); FGNW's own `.ninja`, which anyone can register, never
appears (`--tld` on the generator is the one knob, limited to the reserved TLDs).
Public infrastructure (`github.com`, `s3.amazonaws.com`, `pypi.org`, code
namespaces such as `System.Net`) is left alone, while tenant names inside SaaS
domains (`acme.sharepoint.com`) are anonymised.

To give data from another industry a matching fake world, add another context
file and point `.tadah/config.json` `"context"` at it. A context needs the lists
of `core/context/tadah.json` and passes the same formats.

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

## slopMop

[slopMop](https://github.com/Get-Sybers/slopMop) is a static analyser for incident
response: it reads files without running or writing anything, and lists the secrets,
accounts, tenants, hosts and addresses they hold. ta-dah takes its list as one more
recorder, as it takes bulk_extractor's:

```sh
tadah scan ./data --slopmop                     # runs slopmop report on ./data (slopmop on the PATH, or $TADAH_SLOPMOP), imports exposure.csv
tadah scan ./data --from-slopmop ./slopmop-out  # import an existing slopMop output directory
```

slopMop reads files by type (JSON, XML, INI, scripts), so it finds what text rules
cannot safely find: the `user` of a config, a tenant GUID, a hostname with no term to
name it. Its rows become features (`offset` `L<line>`, detector `slopmop:<kind>`),
and a base64 value is imported as what it decodes to. `ruleset.json` →
`slopmop` maps each kind to a category, and drops values too short to be safe:
slopMop cuts `Rt4&yU8` at the `&`, and a three-character password would be replaced
everywhere it occurs.

## Development

```sh
go vet ./...
go test ./...                          # ruleset consistency + the conformance suite
go test ./conformance -update          # after an intended behaviour change: rewrite expectations, then review git diff
```

CI runs the tests on Linux, macOS and Windows and builds binaries for six
OS/architecture pairs. `.gitattributes` disables line-ending conversion because
the conformance fixtures are compared byte for byte.

## Limitations (v0.1)

* People, company and project names are only found through `terms.json`. There
  is no NER.
* Not yet detected: IPv6 addresses, PGP private key blocks, and encodings other
  than the ones above (hex strings, `\uXXXX` escapes, ROT13, XOR). Ciphertext is
  not decrypted.
* Binary files are skipped (not copied), except UTF-16 and UTF-32 text with a
  byte-order mark. Archives are not unpacked or rewritten.
* A value inside an encoding is found only where a decoder's pattern says
  encoded text may stand: a context-free blob must be at least 24 characters, and
  text that does not read as text (a binary, a hash) is left alone.
* The detectors take names by value, everywhere: a service account such as `app`
  or `deploy` would rename files and words with it, so generic account names
  (`root`, `app`, `deploy`, `postgres`…) are kept (`categories.username.keep`).
  Review `features/` before `map`.
* `restore` is exact except where two real spellings of one entity share a fake
  (`Project Falcon` and `Falcon` → `Labyrinth-Wisp`). It then picks one.
* `verify` is advisory: a fake can contain a short real value by coincidence.
* A value found in two categories (by the built-in scan and by slopMop) takes the
  category of the feature that sorts first.
* `--bulk-extractor` (running the tool itself) has only been exercised with a
  stand-in binary. Importing its output (`--from-bulk-extractor`) is covered by
  the tests.
