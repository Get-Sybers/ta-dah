# ta-dah core specification (v1)

This document is **normative**. The `tadah` binary (Go, in `internal/tadah`)
implements exactly this behaviour, driven by the data files in `core/`, which are
embedded into the binary at build time:

| File | What it centralises |
| --- | --- |
| `core/ruleset.json` | what counts as sensitive (detectors), how encoded text is opened (decoders), how each category is mapped (generators), keep-lists |
| `core/context/*.json` | the pre-established **fake business** every real value is mapped into |
| `core/SPEC.md` | the algorithm (this file) |
| `conformance/` | fixtures and expected outputs that prove the binary matches the spec (`go test ./...`) |

When this text and the code disagree, fix whichever is wrong and regenerate
the expectations with `go test ./conformance -update`, then review the diff. A
change is done only when `go test ./...` passes on Linux, macOS and Windows.

Key words: *bytes* means raw octets; *string* means the UTF-8 encoding of a
JSON string. All comparisons and sorts are **bytewise** unless stated.

---

## 1. Pipeline

```
          ┌──────────┐   features/   ┌─────┐  vault.json   ┌───────┐
INPUT ──▶ │   scan   │ ────────────▶ │ map │ ────────────▶ │ apply │ ──▶ OUTPUT (safe for AI)
          └──────────┘  (bulk_ext-   └─────┘  real ⇄ fake  └───────┘
   (built-in detectors,  ractor-style      fake business              restore: OUTPUT' ──▶ real
    decoders, and/or      feature files)  + canary tokens            verify:  leak check
    bulk_extractor, slopMop)
```

`run` = `scan` + `map` + `apply`.

## 2. Workspace

All state lives in a **workspace** directory (default `./.tadah`, overridden by
`--workspace DIR` or env `TADAH_WORKSPACE`). It holds real sensitive values and
must never be committed or shown to an AI.

| Path | Created by | Content |
| --- | --- | --- |
| `.gitignore` | init | the single line `*` |
| `key` | init | 64 lowercase hex chars (32 random bytes) + `\n`: the HMAC key |
| `config.json` | init | `{"context": null, "categories": {}}` |
| `terms.json` | init | `{"terms": [], "keep": []}` |
| `canaries.json` | init / mint | `{"version": 1, "tokens": []}` |
| `vault.json` | init / map | `{"version": 1, "entities": [], "substitutions": []}` |
| `features/` | scan | feature files (§5) |

`init` creates the directory and any missing files; it never overwrites an
existing file.

### 2.1 Locating the core

`--core DIR` › env `TADAH_CORE` › the core **embedded in the binary**. A directory
given with `--core` or `TADAH_CORE` must contain `ruleset.json`; this is how to
try rule edits without rebuilding.

The context file is `config.json:context` (relative to the workspace) when not
null, else `ruleset.json:context` (relative to the core dir).

### 2.2 Config overrides

`config.json:categories` is an object of category name → object. Each key in the
override object **replaces** the same key of that category in the ruleset
(shallow merge). Example: enable URL canaries with
`{"categories": {"url": {"enabled": true}}}`.

### 2.3 terms.json

```json
{
  "terms": [
    {"category": "org", "values": ["Acme Corp", "ACME"], "fake": "Ta-dah Holdings"},
    {"category": "person", "values": ["John Smith", "Smith, John", "jsmith"]},
    {"category": "domain", "values": ["acme.com"], "fake": "tadah.example"}
  ],
  "keep": ["localhost"]
}
```

* `category` must be a category in the ruleset.
* `values` are searched for in the data (§4.4). A value must not contain
  `\t`, `\n` or `\r`.
* The **entity key** of a term entry is `ascii_lower(id)` when an `id` field is
  present, else `ascii_lower(values[0])`. All values of an entry share that key,
  so they map to the same fake entity.
* `fake` (optional) **pins** the entity to that canonical fake (§6.2).
* `keep` lists values that are never anonymised (compared with `ascii_lower`).

### 2.4 Context files

A context file is a JSON object. Only its `lists` are read: an object of list
name → list of strings. A list holds plain values (`first_names`) or templates
(`host_label_templates`, §6.5). The optional `profile` (a description of the fake
business) and `source` (where its data came from) are informational and never
read by `tadah`.

The shipped context, `core/context/tadah.json`, is generated from the fake data of
the FGNW repository by `tools/fgnwctx`
(`go run ./tools/fgnwctx --fgnw DIR [--tld example]`), which reduces every value to
the format of the value it replaces (§3.2) and refuses to write a list that
breaks `list_formats`. The one knob is `--tld`: every generated domain ends in an
RFC 2606 reserved TLD (`example`, `test` or `invalid`), never in one of FGNW's own,
so no fake can belong to a third party.

## 3. Primitives

* `ascii_lower(b)` / `ascii_upper(b)`: map only bytes `A-Z` / `a-z`; all other
  bytes unchanged.
* **alnum**: bytes `A-Z a-z 0-9`.
* **charset**: `ruleset.charsets[name]` is a string of bytes. `"none"` is empty.
* **normalize(mode, s)**: `lower` → `ascii_lower(s)`; `digits` → only the bytes
  `0-9` of `s`; `none` → `s`.
* **upper rule**: if `s` contains at least one `A-Z` and no `a-z`, render the
  fake with `ascii_upper`, else unchanged.
* **boundary_ok(D, s, e, B)**: with `B` a charset, a span `[s, e)` of `D` is valid
  iff
  `(D[s] ∉ B or s == 0 or D[s-1] ∉ B) and (D[e-1] ∉ B or e == len(D) or D[e] ∉ B)`.
  Only edges whose own byte belongs to `B` are checked.
* **HMAC**: `HMAC-SHA256(key_bytes, msg)` where
  `msg = UTF8(category + ":" + attempt + ":" + block + ":" + key)`, with `attempt`
  and `block` as decimal integers.
* **h48(category, key)**: the first 12 lowercase hex characters of
  `HMAC(category, 0, 0, key)` parsed as an unsigned integer (< 2^48).
* **keystream(category, key, attempt, n)**: concatenation of
  `HMAC(category, attempt, 0, key) ‖ HMAC(category, attempt, 1, key) ‖ …`
  truncated to `n` bytes.
* **escape(b)** (feature files): every byte `< 0x20`, `0x5C` (`\`) and
  `>= 0x7F` becomes `\` followed by exactly three octal digits (`\011`, `\134`,
  `\303`). This is bulk_extractor's escaping. **unescape** reverses `\ooo`, and
  also accepts `\xHH` (bulk_extractor 1.x).

### 3.1 Detector regex style

Regexes use Go RE2 syntax and are matched leftmost-first against raw bytes. The
shipped ruleset keeps to a conservative subset (it behaves identically in other
regex engines too, which keeps the rules easy to reason about), and new rules
should follow it:

* literal ASCII characters; escapes only of punctuation outside brackets
  (`\.` `\+` `\(` …);
* bracket classes `[...]` of explicit ASCII characters and ranges: no
  negation, no escapes, no POSIX classes, `-` first or last, no `]`;
* groups `( … )` (no `(?:`, no flags, no named groups) and alternation `|`
  whose alternatives are ordered **longest first** and are never a prefix of a
  later alternative;
* greedy quantifiers `? * + {n} {n,} {n,m}`;
* `$` only as the final character of a `value` regex; no `^` in detectors;
* nothing may match `\n`, `\r` or any byte `>= 0x80`; a literal TAB character
  (never the two characters `\t`) may appear inside a pattern's bracket class, to
  match whitespace around `=`, but never in a `value` regex;
* when `ignore_case` is true the pattern contains no `A-Z`.

`go test ./core` checks that every regex compiles, that `value` regexes end with
`$`, that `ignore_case` patterns contain no `A-Z`, and that every list or
category a generator names exists. The hard rules are the ones the algorithm
relies on: values must not contain `\n`, `\r` or bytes `>= 0x80`, and `value`
regexes are anchored with `$`. `keep.regex` entries are filters, not detectors,
and may use `^`, `$`, `.` and `[^…]`.

### 3.2 Substitute formats

A fake is in the format of the value it replaces: a person is "First Last", a
host label is DNS-safe and fits in 15 characters (NetBIOS), an e-mail address is
`local@domain`, a card number passes the Luhn check, a token keeps its prefix.
`ruleset.json` declares the formats:

* `categories.<name>.format`: an anchored RE2 regex (it starts with `^` and ends
  with `$`, else the core does not load) that the canonical fake of the category
  matches. `max_length` (optional) bounds the canonical fake in bytes. The
  category's `validator` (§4.3) must accept it too.
* `list_formats`: an object of context list name → anchored regex that every item
  of that list matches. A list the context does not define is skipped.

They are enforced in three places:

1. **Loading the core.** An item that does not match its list's format stops the
   run: `context list 'L': item "X" does not match its format R (ruleset list_formats)`.
   For an enabled category with `max_length` and a `template` or `person`
   generator, the longest fake it can render must fit: the sum, over a template,
   of its literal bytes, one byte per `#` and the longest item of each list it
   names (for `person`: the longest first name, a space, the longest last name).
   Otherwise: `category C: the context can produce a fake of N characters, longer than max_length M`.
2. **Mapping.** A canonical fake that is generated, taken from a canary token or
   pinned in `terms.json` must match `format`, fit `max_length` and satisfy
   `validator`, else the run stops with an error that names the category, the real
   value and the format. Entities already in the vault are not checked: existing
   mappings never change.
3. **The test suite.** It renders every template space (or an even sample of the
   larger ones) and a sample of every category against the formats, and requires
   every enabled category to declare one.

`config.json:categories` (§2.2) may replace `format` and `max_length` of a
category, for a context whose fakes follow other rules.

## 4. scan

`tadah scan INPUT [--bulk-extractor] [--from-bulk-extractor BEDIR] [--slopmop] [--from-slopmop SMDIR]`

### 4.1 Walking the input

* If `INPUT` is a file, it is the only file and its `path` is its base name.
* If `INPUT` is a directory, walk it recursively. Skip any directory whose name
  is in `scan.exclude_dirs`. Include only regular files; symlinks are ignored.
  `path` is relative to `INPUT`, using `/` separators.
* Files are processed in bytewise order of `path`.
* A file is **text** when it is in UTF-16 or UTF-32 with a byte-order mark and
  decodes (§4.8.5), or else when its first `scan.binary_sniff_bytes` bytes hold no
  `0x00` byte. Any other file is **binary**. Binary files are skipped by scan,
  apply, restore and verify, and apply/restore report them on stderr.

### 4.2 Keep sets

* `fakes` = `ascii_lower` of every `substitutions[].fake` in the vault, plus
  every value in `canaries.json:tokens[].values`.
* `workspace_keep` = `ascii_lower` of each `terms.json:keep` entry, ∪ `fakes`.
* A category's `keep` is evaluated against `k = ascii_lower(value)`:
  `exact` (k equals an entry), `suffix` (k equals an entry or ends with
  `"." + entry`), `regex` (a search for the regex in k succeeds).

### 4.3 Detectors

For each detector in `ruleset.detectors` order whose category is enabled, with
`H = ascii_lower(D)` if `ignore_case` else `D`, and `B` the category's boundary
charset:

```
pos = 0
loop:
  find the leftmost match of pattern in H starting at or after pos → [s, e); none → stop
  if e == s: pos = s + 1; continue
  [vs, ve) = [s, e)
  if detector.value: find the leftmost match of value inside H[s:e] → [vs, ve) (offset by s);
                     none → reject
  value = D[vs:ve]
  valid iff boundary_ok(D, vs, ve, B)
          and not (detector.not_preceded_by matches a suffix of H[ls:vs])
          and not (detector.not_followed_by matches a prefix of H[ve:le])
          and validator(category.validator, value)
  not valid                                       → pos = s + 1   (maybe misaligned: retry)
  ascii_lower(value) ∈ workspace_keep or category keep(value)
                                                  → pos = e       (deliberately kept: skip it whole)
  otherwise → candidate(priority, vs, ve - vs, order = detector index, category, detector.id, value); pos = e
```

`ls`/`le` are the bounds of the line holding the value (as for context in §4.6).
`not_preceded_by` / `not_followed_by` are optional regexes (without `$`); they
stand in for the lookarounds RE2 does not support. A
*suffix match* means `(?:re)$` is found in that slice, and a *prefix match* means
`re` matches anchored at its start.

A detector may have `needs`, a list of lower-case literals: it runs only on a
text whose `ascii_lower` holds one of them (no `needs` means it always runs).

Validators: `ipv4` requires four `.`-separated decimal parts, each 0–255 and
without a leading zero (unless the part is `0`). `luhn` takes the digits of the
value; there must be at least 12 and they must pass the Luhn check.

#### 4.3.1 Field detectors

A detector with `fields` (a list of `{"group": g, "category": c}`) instead of
`category` takes several values from one match, each in a category of its own: the
username and the password of `curl -u name:password`. Its `pattern` is an RE2 regex
with capture groups; the subset of §3.1 does not apply, but the pattern must stay on
one line (a bare `\s` that could cross a line is written `[ \t]`), and `value`,
`not_preceded_by` and `not_followed_by` are not used. A rule that reads the options
of one tool names the tool in the pattern, on the same line (`needs` only decides
whether the pattern is tried on a text at all): `msbuild /p:Configuration=Release`
and `forfiles /p c:\` are not passwords. A category may set `min_length`, the
shortest value that a field detector, an extract rule (§4.8.4) or an import (§4.9)
takes (0 by default): a three-character password would be replaced wherever it occurs.

```
pos = 0
loop:
  find the leftmost match of pattern in H at or after pos, with its groups → [s, e); none → stop
  if e == s: pos = s + 1; continue
  for each field (g, c) in order:
      group g took no part, or is empty                          → skip
      value = D[gs:ge]
      skip unless the category c is enabled, value is safe (§6), len(value) ≥ min_length_c,
           boundary_ok(D, gs, ge, B_c), validator(c, value), ascii_lower(value) ∉ workspace_keep
           and not keep_c(value)
      candidate(priority_c, gs, ge - gs, order = detector index, c, detector.id, value)
  pos = e
```

### 4.4 Terms

Term values are flattened in `terms.json` order (entry order, then value order),
lower-cased with `ascii_lower`, and deduplicated (the first one wins). Values
shorter than `scan.min_term_length` bytes are dropped. Term number `i` has
`order = len(detectors) + i`, detector id `term`, and its entry's category
(skipped if disabled). Occurrences are found in `H = ascii_lower(D)`:

```
pos = 0
loop: p = first index of the term in H at or after pos; none → stop
      if not boundary_ok(D, p, p + len, B): pos = p + 1
      elif ascii_lower(D[p:p+len]) ∈ workspace_keep: pos = p + len
      else: candidate(priority, p, len, order, category, "term", D[p:p+len]); pos = p + len
```

Category `keep` rules and validators do not apply to terms.

### 4.5 Overlap resolution

Sort candidates by `(priority asc, start asc, length desc, order asc)`. Accept
each candidate in that order if its span does not overlap a span already
accepted. Emit accepted candidates in `start` order.

### 4.6 Feature files

`features/` is emptied of `*.txt` first. Each category with at least one feature
gets `features/<category>.txt`:

```
# ta-dah-features: 1
# Feature-Recorder: <category>
<path>\t<offset>\t<detector>\t<feature>\t<context>
```

* `offset` is the decimal byte offset of the feature in the file, or, for a feature
  found in decoded text, a forensic path (§4.8.4) such as `142-BASE64-7`.
* `context` is `D[max(ls, s - n) : min(le, e + n)]` (`D` being the decoded text for a
  feature found in one) where `n = scan.context_bytes`,
  `ls` is the index just after the last `\n` before `s` (0 if none) and `le` is the
  index of the first `\n` at or after `e` (`len(D)` if none).
* All five fields are `escape`d (for built-in features `offset` and `detector`
  are plain ASCII, so escaping does not change them).
* Lines are sorted by `(path, leading integer of offset, offset, feature)`.

This is bulk_extractor's feature-file shape (`offset \t feature \t context`) with
two extra columns: `path` in front and `detector` in the middle.

### 4.7 bulk_extractor

* `--from-bulk-extractor BEDIR` imports an existing bulk_extractor output
  directory. For each `recorder → category` in `ruleset.bulk_extractor.recorders`
  (in recorder order) whose category is enabled and whose `BEDIR/<recorder>.txt`
  exists, each non-`#` line `pos0 \t feature [\t context]` becomes a feature with
  `path = "bulk_extractor"`, `offset = pos0` (bulk_extractor's forensic path,
  such as `1234` or `dir/file.txt-56-GZIP-7`), `detector = "bulk_extractor:<recorder>"`,
  `value = unescape(feature)` and `context = unescape(context)`. It is dropped if
  the value is empty, is not valid UTF-8 or contains a byte `< 0x20` (with a
  warning), fails the category validator, is in `workspace_keep`, or matches the
  category keep rules.
* `--bulk-extractor` first runs `bulk_extractor -o <workspace>/bulk_extractor [-R] INPUT`
  (deleting that output directory first; `-R` when INPUT is a directory), then
  imports it as above.
* Imported features are **added** to the built-in scan of `INPUT` (when INPUT is
  given). No overlap resolution is applied to them; apply's longest-match rule
  handles nesting.

### 4.8 Decoding

Sensitive values often sit inside encoded text: the argument of PowerShell
`-EncodedCommand`, the `user:password` of basic authentication, the claims of a JWT,
a Kubernetes secret, a percent-encoded URL component, a UTF-16 log. A **region** is
encoded text in a file that decodes to text; the detectors and terms run on that
text too, and `apply` and `restore` change the text and encode it again in the form
it had. The decoding follows slopMop's: base64 in either alphabet, UTF-16LE for an
encoded command, the claims of a JWT, the user and password of basic authentication,
and its test for text that is readable.

#### 4.8.1 Decoders

`ruleset.json:decode` sets `enabled` (default true), `max_depth` (3: how many
encodings may be nested), `max_regions` (2048 for one text), `max_region_bytes`
(8 MiB of encoded text in one region) and `max_inflate_bytes` (16 MiB of one
decompressed region). `config.json:decode.enabled` set to false switches decoding off
for every command; `scan`, `apply`, `restore` and `verify` must run with the same
setting. With it off, a file with a zero byte is binary again.

`ruleset.json:decoders` lists decoders, in precedence order. A decoder has:

| key | meaning |
| --- | --- |
| `id` | unique name |
| `codec` | `base64`, `jwt`, `percent` or `pem` (§4.8.3) |
| `pattern`, `ignore_case` | where encoded text may stand: leftmost matches, as in §4.3 (RE2; `ignore_case` patterns hold no `A-Z`) |
| `value` or `value_group` | the encoded text within the match: the leftmost match of `value` (ending with `$`) inside it, or the capture group `value_group` of `pattern` (default: the whole match) |
| `not_preceded_by`, `not_followed_by` | as in §4.3 |
| `boundary` | the charset of `boundary_ok` for the encoded text (default `alnum`) |
| `min_length` | the least length of the encoded text (default 16) |
| `text` | what the decoded bytes must be: `plain` (default), `utf8` or `utf16le` |
| `raw_deflate` | also try the bytes as a headerless deflate stream |
| `owns` | the region keeps its span when nothing inside it is a feature (§4.8.4) |
| `extract` | rules that take typed values from the decoded text (§4.8.4) |

#### 4.8.2 Regions

`regions(D)` is a function of the text and the ruleset only, so that scan, apply,
restore and verify find the same regions:

```
for each decoder, in order, with H = ascii_lower(D) if ignore_case else D:
    pos = 0
    loop:
      find the leftmost match of pattern in H at or after pos → [s, e); none → stop
      if e == s: pos = s + 1; continue
      [vs, ve) = the group value_group of the match, else the leftmost match of value inside H[s:e], else [s, e)
      valid iff min_length ≤ ve - vs ≤ max_region_bytes and boundary_ok(D, vs, ve, boundary)
                and not_preceded_by / not_followed_by (as in §4.3) do not match
      not valid → pos = s + 1;  valid → keep (decoder, vs, ve); pos = e
sort the kept spans by (decoder order asc, vs asc, length desc).
accept each in that order if it overlaps no accepted region and its codec decodes it (§4.8.3),
stop at max_regions accepted. Return the accepted regions in start order.
```

#### 4.8.3 Codecs

A codec turns the encoded text into UTF-8 text, and a text back into encoded text
of the same form. A region is accepted only if encoding the text it decoded to gives
back exactly the encoded text, so that a region nothing changes is never rewritten.

* **base64.** `=` only at the end (at most two; with it the length is a multiple of 4);
  not both of `+/` and `-_`; the unused bits are zero. The form is the alphabet
  (`-_` if the text has `-` or `_`, else `+/`) and the padding (padded if the text
  ends in `=`, or if the alphabet is `+/` and the length is a multiple of 4; else not).
  The bytes are taken as, in order: a gzip or zlib stream (inflated, at most
  `max_inflate_bytes`, and encoded again compressed in the same way); with
  `raw_deflate`, bytes that are not text, as a deflate stream; UTF-16LE text, when
  `text` is `utf16le` or the bytes look like it (at least 80% of their pairs are an
  ASCII character and a zero byte), strictly (no lone surrogate) and readable (at
  least 90% printable ASCII or white space); or UTF-8. `text = plain` needs at least
  8 bytes of valid UTF-8 without control characters (other than tab, CR, LF) and at
  least 60% letters, digits and spaces; `utf8` needs at least 3 bytes of valid UTF-8
  without control characters. UTF-16LE is written without a byte-order mark.
* **jwt.** `header.payload.signature`: the first two parts are base64url without
  padding of a JSON object that holds no CR or LF, the third is not empty. The text is
  the three parts, header and payload decoded, joined by LF; encoding splits the text
  on LF into three lines (the third of `A-Za-z0-9_-` only), writes the first two as
  base64url without padding and joins them with `.`.
* **percent.** `%XX` escapes (hex digits of one case) that decode to printable UTF-8.
  Encoding writes every byte other than `A-Za-z0-9-._~` as `%XX`, in the case the
  text used.
* **pem.** The base64 body of a PEM block: lines of base64 characters, all of one
  width but the last, which is not longer, joined by one line ending (CR LF, LF, or the
  two characters `\r\n` or `\n` of a JSON string), with or without one at the end.
  The text is the body on one line (at least 32 characters); encoding cuts it at that
  width again with the same line ending.

#### 4.8.4 Scan of a region

`scan_text(D, prefix, depth, extra)` returns the features of the text `D`, `prefix`
being its forensic path (empty for a file):

```
plain = the candidates of D (§4.3, §4.4, and extra), resolved as in §4.5
for each region R of D, when depth < max_depth:
    inner = scan_text(R.text, prefix + start(R) + "-" + codec_name + "-", depth + 1, fields(R))
    R is active iff inner is not empty, or the decoder of R has owns
drop each candidate of plain whose span overlaps the span of an active region
the features are the inner features of every region, and the remaining candidates with
offset = prefix + the decimal start
```

`codec_name` is `BASE64`, `JWT`, `PERCENT` or `PEM`. A region owns its span: a
candidate of the plain text that overlaps an active region is dropped, so a base64
password is replaced as the password it decodes to, not as an opaque token. A decoder
that takes typed fields owns its span even when it holds only fakes, so that scanning
an anonymised copy does not hand the span back to the plain detectors.

`fields(R)` are the candidates of the decoder's `extract` rules on `R.text`: a rule is
`{"pattern": re, "fields": [{"group": g, "category": c}]}`; each match of `re` (RE2,
non-overlapping, leftmost first) gives a candidate for each field whose group took
part, with the checks of §4.3.1 except `boundary_ok`. `order` follows every detector
and term. This is how basic authentication gives a username and a password, a JWT its
signature, a name, a login and its identifiers, and a `password:` field in base64 its
password.

#### 4.8.5 Files in UTF-16 and UTF-32

A file that starts with `FF FE` (UTF-16LE; `FF FE 00 00` is tried as UTF-32LE first),
`FE FF` (UTF-16BE) or `00 00 FE FF` (UTF-32BE) is decoded to UTF-8 text if its bytes
decode (an even number, no lone surrogate, no code point above U+10FFFF) and encoding
the text gives the same bytes; otherwise it is binary. Its features have the prefix
`0-UTF16LE-` (`UTF16BE`, `UTF32LE`, `UTF32BE`). `apply` and `restore` write the
changed text with the same byte-order mark and byte order. Line endings are not
changed.

### 4.9 slopMop

slopMop (github.com/Get-Sybers/slopMop) reads the files of an investigation without
running or writing anything, and lists the secrets, accounts, tenants, hosts and
addresses they hold in `exposure.csv`
(`kind,value,decoded,account,form,service,seen,severity,count,files`).

* `--from-slopmop SMDIR` imports `SMDIR/exposure.csv`. A row is dropped if its `form`
  is in `ruleset.slopmop.skip_forms`. Its value `v` is `decoded` when `kind` is
  `password`, `decoded` is not empty and `value` has none of the prefixes of
  `slopmop.decoded_not` (a JWT's `decoded` is a summary, not text), else `value`. It
  is dropped if `v` is shorter than `slopmop.min_length[kind]`. Its category is that
  of the first of `slopmop.routes` (`{kind, match, category}`, `match` a regex on `v`)
  that fits, else `slopmop.kinds[kind]`; none → dropped. It is also dropped if `v` is
  not safe (§6), is shorter than the category's `min_length`, fails the category
  validator, is in `workspace_keep` or matches the category keep rules.
* Each kept row gives one feature for each entry of `files` (split at `, `): `path` is
  the entry up to its last `:` followed by digits, `offset` is `L<line>` (`L0` with no
  line), `detector` is `slopmop:<kind>` and `context` is `slopmop <kind> <form>`.
* `--slopmop` first runs `slopmop -inputdir INPUT report -outdir <workspace>/slopmop
  -progress hidden` (deleting that directory first; the program is `$TADAH_SLOPMOP`,
  else `slopmop` on the `PATH`; INPUT must be a directory), then imports as above.
* Imported features are **added** to the built-in scan, with no overlap resolution.
  A value that both find, in two categories, takes the category of the feature that
  sorts first (§6.1).

## 5. Vault

```json
{
  "version": 1,
  "entities": [
    {"category": "domain", "key": "acme.com", "fake": "tadah.example",
     "generator": "pinned", "attempt": 0, "canary": null}
  ],
  "substitutions": [
    {"real": "ACME.COM", "fake": "TADAH.EXAMPLE", "category": "domain"}
  ]
}
```

* An **entity** is one real-world thing `(category, key)` and its canonical fake.
  `generator` is the generator type that produced it (`pinned` for pins).
  `canary` is `null` or `{"id": <token id>, "field": <value field>}`.
* A **substitution** is one surface spelling of a real value and the exact text
  that replaces it.
* Writers sort `entities` by `(category, key)` and `substitutions` by
  `(real, category)`, and always emit every field. Readers ignore unknown fields.

## 6. map

`tadah map` reads every `features/*.txt` (category = file stem; unknown or
disabled categories are skipped with a warning) and updates the vault. Each
non-`#` line is split on `\t`, and the first four fields are unescaped
(`path`, `offset`, `detector`, `value`). Lines with fewer than four fields, and
values that are empty, are not valid UTF-8 or contain a byte `< 0x20`, are
skipped with a warning.

### 6.1 Order

Records are sorted by `(path, leading integer of offset, offset, category, value)`.
`all_keys[c]` is the set of entity keys of category `c`: those already in the
vault plus the key of every record (computed before any generation).

### 6.2 Pins

The **term index** maps `(category, ascii_lower(value))` → entity key for every
term value (the first one wins). Each term entry with `fake` is a pin
`(category, key, fake)`. In terms order: if the entity does not exist, check the
pinned fake against its category's format (§3.2) and create it with
`generator = "pinned"`, `attempt = 0`, `canary = null`. If it exists with a
different fake, stop with an error (pins never silently rewrite a mapping).

### 6.3 Records

For each record `(category c, path, value v)`:

```
key = term_index[(c, ascii_lower(v))] if present else normalize(c.normalize, v)
ent = entity(c, key, record)          # §6.4, may be KEEP
if ent is KEEP: continue
last_entity[(path, c)] = ent
fake = render(c, ent, v)              # §6.6
if v not in substitutions and fake != v:
    substitutions[v] = {real: v, fake: fake, category: c}
```

Existing substitutions are never changed.

### 6.4 entity(c, key, record)

Return the existing entity `(c, key)` if present. Otherwise run the category's
generator. If it returns a fake, check it against the category's format (§3.2), store the new entity and return it.

**Acceptable fake**: a candidate fake `f` for category `c` is acceptable iff
`f != key`, `f` is not the fake of any entity of `c`, and `f ∉ all_keys[c]`.

### 6.5 Generators

#### template

Parameters: `templates` (a context list of template strings), `case`
(`none`/`lower`/`upper`).

A template is parsed left to right into literal bytes, `{name}` placeholders
(radix = length of context list `name`) and `#` (radix 10). Its size is the
product of its radices (1 when there are none). `N` = the sum of the sizes of all
templates. To render index `i`: walk the templates in order, subtracting sizes
until `i` < the current template's size. Then, for each variable token **left to
right**: `v = i mod radix; i = i div radix`, and emit `list[v]` or the digit `v`.
Then apply `case`.

```
h = h48(c, key)
for attempt in 0, 1, 2, …, N-1:
    f = render((h + attempt) mod N)
    if acceptable(f): return entity(fake=f, generator="template", attempt=attempt)
error "template space exhausted"
```

#### person

Parameters: `first`, `last` (context lists). Index `i` → `First = first[i mod |first|]`,
`Last = last[(i div |first|) mod |last|]`, canonical `"First Last"`. The probing
loop is the same as for template with `N = |first| × |last|`.

#### ipv4

Parameter: `networks` (a context list of CIDRs, prefix ≤ 30). Network `j` has
`size_j = 2^(32 - prefix) - 2`, and index `r` within it is the address
`network + 1 + r`. `N = Σ size_j`, and the probing loop is the same as for
template. The fake is dotted decimal.

#### shape (format-preserving)

Parameters: `keep_prefix`, `keep_prefixes`, `keep_re`, `hex`, `auto_hex`, `fixed_digits`, `luhn`.

`kp` is the larger of `keep_prefix`, the length of the longest string of
`keep_prefixes` that `key` starts with, and the length of the match of the regex
`keep_re` at the start of `key`, so a token family whose prefixes differ in length
(`ghp_`, `github_pat_`, `sk-ant-`, `hf_`) keeps each of them whole. With `auto_hex`,
a key whose part after `kp` holds at least 16 hex digits and no letter outside `a-f`
is treated as hex (`hex` true), so that a hex token stays hex. `fixed_digits` is a
string, or an object mapping the number of digits in `key` to a string with an
optional `default`: a 15-digit card number is American Express and gets the
`370000` test prefix, any other length `400000`. `fixed` below is that string.

```
for attempt in 0 … 99:
    ks = keystream(c, key, attempt, len(key))
    out = key (bytes)
    fixed = fixed_digits (for key)
    for i in kp … len(key)-1:
        b = key[i]; k = ks[i]
        if hex and b in 0-9a-fA-F: out[i] = "0123456789abcdef"[k mod 16]
        elif b in 0-9:
            if fixed: out[i] = fixed[0]; fixed = fixed[1:]
            else:     out[i] = "0123456789"[k mod 10]
        elif b in a-z: out[i] = "abcdefghijklmnopqrstuvwxyz"[k mod 26]
        elif b in A-Z: out[i] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"[k mod 26]
    if luhn and out has ≥ 2 digits: replace the last digit with the Luhn check digit of the preceding digits
    if acceptable(out): return entity(fake=out, generator="shape", attempt=attempt)
error
```

#### uuid

No parameters. `key` is a UUID, 36 characters with `-` at 8, 13, 18 and 23.

```
for attempt in 0 … 99:
    ks = keystream(c, key, attempt, 36)
    out = key
    for each position i that holds a hex digit: out[i] = "0123456789abcdef"[ks[i] mod 16], except
        i = 14 (the version): ascii_lower(key[14])
        i = 19 (the variant): "0123456789abcdef"[(hexval(key[19]) and 0xC) or (ks[19] and 3)]
    if acceptable(out): return entity(fake=out, generator="uuid", attempt=attempt)
error
```

#### email

Parameters: `local_templates`, `role_mailboxes` (list), `domain_category`,
`mail_domain_category`, `person_categories` (list), `safe_suffixes`.

```
local, dom = split key at its last "@"
d = entity(domain_category, dom)             # recursion; KEEP if the domain is kept
fdom = d.fake if d is not KEEP else None
if fdom is None or fdom does not end with any safe_suffix:
    fdom = entity(mail_domain_category, dom).fake
if local in role_mailboxes:
    f = local + "@" + fdom → acceptable ? return(attempt 0) : error
# reuse a known person: john.smith@ → the fake of the term "John Smith"
for pc in person_categories:
    for probe in (local, local with each of . _ - replaced by a space):
        tk = term_index[(pc, probe)]; if absent continue
        p = entity(pc, tk)
        if p is not KEEP:
            f = ascii_lower(render(pc, p, local)) + "@" + fdom
            if acceptable(f): return entity(fake=f, generator="email", attempt=0)
h = h48(c, key); N = size(local_templates)
for attempt in 0 … N-1:
    f = ascii_lower(render_template(local_templates, (h + attempt) mod N)) + "@" + fdom
    if acceptable(f): return entity(fake=f, generator="email", attempt=attempt)
```

A domain is *kept* when it matches the domain category's `keep` rules.

#### domain

Parameters: `root_templates`, `second_levels`, `tenant_roots`, `generic_labels`,
`label_category`, `tenant_label_category`.

```
if keep(domain category, key) or key in tenant_roots: return KEEP
labels = key split on "."
if some tenant root t satisfies key ends with "." + t (take the longest such t):
    root = t; subs = the labels before t; fake_root = t; label_cat = tenant_label_category
else:
    n = 3 if len(labels) ≥ 3 and labels[-2] in second_levels and len(labels[-1]) == 2 else 2
    n = min(n, len(labels)); root = last n labels; subs = the rest; label_cat = label_category
    if subs is empty:                       # this entity *is* a registrable root
        probe root_templates exactly like `template` → return entity(generator="domain")
    r = entity(c, root)                     # recursion: the root's own entity
    if r is KEEP: return KEEP               # e.g. chrome.storage.local under a kept root
    fake_root = r.fake
fake_subs = [l if l in generic_labels else entity(label_cat, l).fake for l in subs]
                                            # (a KEEP label entity keeps the label as is)
f = join(fake_subs + [fake_root], ".")
if f == key: return KEEP                    # e.g. s3.amazonaws.com: nothing private in it
acceptable(f) ? return entity(fake=f, generator="domain", attempt=0) : error "domain collision"
```

#### canary

Parameters: `kind`, `field`, `pair_with` (category or null), `fallback`
(generator or null).

```
if pair_with:
    p = last_entity[(record.path, pair_with)]
    if p and p.canary and (p.canary.id, field) is not used by any entity:
        return entity(fake=token(p.canary.id).values[field], generator="canary",
                      canary={id, field})
t = the first token in canaries.json order with kind == kind whose id is not
    used by any entity
if t: return entity(fake=t.values[field], generator="canary", canary={t.id, field})
if fallback: run the fallback generator (its own type is recorded)
else error "canary pool exhausted for kind <kind>: run tadah mint"
```

### 6.6 render(c, ent, surface)

The canonical fake is written in the form of the real surface `s` it replaces:
the same separators, case and trailing digits.

Let `g = ent.generator`, except that `pinned` is replaced by the type of the
category's configured generator.

* `g == person`: the person forms below.
* `g == canary`: the fake unchanged.
* `g == shape` and `normalize == digits`: copy the surface, replacing its digits
  left to right with the fake's digits (in order).
* `normalize == digits` (any other generator, such as phone numbers): the groups
  of the fake, which are separated by spaces or hyphens, joined by the separator
  `s` uses between two of its digits (a space, `-` or `.`), or by nothing when it
  uses none: `+61 412 345 678` keeps spaces, `0412345678` becomes
  `+447700900308`, `555-123-4567` keeps hyphens. A fake without groups is unchanged.
* otherwise: start from the fake. If `s` contains no space, the fake does, and
  `s` looks like an identifier (it has no `A-Z`, or no `a-z`, or an `A-Z` after its
  first byte: `acme`, `ACME`, `AcmeWidgets`, but not `Brisbane`), join the words of
  the fake (split at spaces and hyphens) the way an identifier joins its own: with
  `_` when `s` contains `_`; with nothing, each word capitalised and the first
  kept lower case if `s` starts with a lower case letter (`acmeWidgets`), when `s`
  is camel case (an `a-z` and an `A-Z` after its first byte, and no `-` or `_`);
  otherwise with `-`. Then `ascii_lower` the result if `s` has no `A-Z`, and apply
  the upper rule if `normalize == lower`.

#### Person forms

`First` and `Last` are the canonical fake split at its first space (`Last` is
empty if there is no space). Let `D` be the trailing ASCII digits of `s` when the
rest of `s` holds a letter (else empty), and `s'` the rest. The result is
`form(s') + D`, then the upper rule on `s`.

`mimic(part, word)` writes `word` the way the real name part `part` is written. A
`part` of one letter, optionally followed by `.` (an initial), gives the first
letter of `word` in the case of `part`, then the `.`. Any other `part` gives
`word` in upper case if `part` has an upper case letter and no lower case one, in
lower case if it has a lower case letter and no upper case one, and as it stands
otherwise (Unicode case).

`form(s')` is the first of these that applies:

1. `s'` contains `,`: `mimic(left, Last) + sep + mimic(right, First)`, where
   `left` and `right` are the trimmed text before and after the first comma and
   `sep` is `", "` if the text after the comma starts with a space, else `","`.
2. `s'` contains a space: `mimic(left, First) + " " + mimic(right, Last)`, split at
   the first space.
3. `s'` has `.`, `_` or `-` after its first byte; the first of them is the
   separator, and a hyphen counts only when `s'` is not mixed case (`Mary-Jane`
   is one name). Split at the separator: if there are two parts or more and the
   first and last are not empty, `mimic(first part, First) + sep + mimic(last part,
   Last)` (middle parts are dropped).
4. `s'` is letters only and camel case, where a lower case letter is followed by
   an upper case one, or one capital initial by a capital and a lower case letter:
   split there (`JohnSmith`, `johnSmith`, `JSmith`), `mimic(left, First) +
   mimic(right, Last)`.
5. `s'` has a letter but no `A-Z`: `ascii_lower(First[0] + Last)`.
6. otherwise `First`.

| Real surface | Fake (for `Naruto Uzumaki`) |
| --- | --- |
| `John Smith`, `JOHN SMITH`, `J. Smith` | `Naruto Uzumaki`, `NARUTO UZUMAKI`, `N. Uzumaki` |
| `Smith, John` | `Uzumaki, Naruto` |
| `john.smith`, `John.Smith`, `j.smith` | `naruto.uzumaki`, `Naruto.Uzumaki`, `n.uzumaki` |
| `john_smith`, `john-smith`, `JOHN_SMITH` | `naruto_uzumaki`, `naruto-uzumaki`, `NARUTO_UZUMAKI` |
| `jsmith`, `jsmith2`, `john.smith01` | `nuzumaki`, `nuzumaki2`, `naruto.uzumaki01` |
| `JohnSmith`, `johnSmith`, `JSmith` | `NarutoUzumaki`, `narutoUzumaki`, `NUzumaki` |

## 7. apply / restore

`tadah apply INPUT OUTPUT` and `tadah restore INPUT OUTPUT`.

* `OUTPUT` must not already exist, unless it is an empty directory. It must not be
  inside `INPUT`, and `INPUT` must not be inside `OUTPUT`.
* The table is every substitution `(real → fake)` for apply, or `(fake → real)` for
  restore (when several share a fake, the one with the smallest `real` wins),
  with `B` = the boundary charset of the substitution's category (`alnum` if
  unknown). Sort by `(length desc, from bytes asc)`.
* `substitute(D)`: scan left to right; at index `i`, take the first table entry
  that equals `D[i:i+len]` and satisfies `boundary_ok(D, i, i+len, B)`, emit its
  replacement and advance by `len`; otherwise emit `D[i]` and advance by 1.
* `transform(D, depth)` is `substitute` that also opens the regions (§4.8.2) of `D`
  while `depth < max_depth`: for each region, `T' = transform(R.text, depth + 1)`; if
  `T' = R.text` the region is left as it is, otherwise `T'` is encoded (§4.8.3) and
  replaces the encoded text of the region (if it cannot be encoded the region is left).
  The substitution over `D` then skips the replaced regions: a match may not start in,
  or reach into, one, though `boundary_ok` still looks at the bytes of `D` around it.
* Every text file is written to `OUTPUT/substitute(path)` with content
  `transform(D, 0)` (a UTF-16 or UTF-32 file is decoded first and written again with
  its byte-order mark, §4.8.5). If `INPUT` is a file, `OUTPUT` is the output file. Two
  paths that collide after substitution are an error.
* `restore` is exact when every encoded text is written back in the form it had. The
  one form that cannot be told after a substitution is an unpadded base64 text whose
  new length is a multiple of 4 with no `=` and no `-` or `_`: it is written padded.
  What it holds is restored exactly.

## 8. verify

`tadah verify PATH` searches every text file (and its path), and what every region of
it decodes to (§4.8.2, to `max_depth`), for the
`ascii_lower` of each substitution `real` that is at least 4 bytes long, as a
plain substring of `ascii_lower(T)` for each of those texts `T`, without boundaries. It prints
`<path>\t<category>` lines (sorted, unique), and the values themselves only with
`--show`. It exits with status 1 if anything was found. Verify is advisory: a fake
can contain a short real value by coincidence.

## 9. mint (canarytokens)

`tadah mint --kind KIND [--count N] (--email ADDR | --webhook URL) [--memo TEXT] [--server URL]`

Defaults: `N = 1`, server `https://canarytokens.org`, memo
`ta-dah canary (<kind>)`. For each token:

```
POST <server>/d3aece8093b71007b5ccfedad91ebb11/generate
Content-Type: application/json
{"token_type": KIND, "memo": MEMO, "email": ADDR}     (or "webhook_url": URL)
```

The response must be JSON without a non-null `error`. Append to
`canaries.json:tokens`:

```json
{"id": "<token>", "kind": "<kind>", "memo": "<memo>", "created": "YYYY-MM-DDTHH:MM:SSZ",
 "server": "<server>", "auth_token": "<auth_token>",
 "manage_url": "<server>/nest/manage/<auth_token>/<token>",
 "values": { … }}
```

| kind | values |
| --- | --- |
| `aws_keys` | `aws_access_key_id`, `aws_secret_access_key`, `region` |
| `dns` | `hostname` |
| `web` | `token_url` |
| `smtp` | `unique_email` (else `token + "@" + the last two labels of hostname`) |

Any other kind is an error. canarytokens.org needs an alert email or webhook. Credit
card tokens need a browser captcha, so they cannot be minted by a script.

## 10. CLI contract

```
tadah init
tadah scan INPUT [--bulk-extractor] [--from-bulk-extractor BEDIR] [--slopmop] [--from-slopmop SMDIR]
tadah map
tadah apply INPUT OUTPUT
tadah run INPUT OUTPUT [--bulk-extractor] [--slopmop]
tadah restore INPUT OUTPUT
tadah verify PATH [--show]
tadah mint --kind KIND [--count N] (--email E | --webhook URL) [--memo M] [--server URL]
global: --workspace DIR  --core DIR
```

Options (`--name VALUE` or `--name=VALUE`) may appear anywhere, before or after
the command; the first positional argument is the command. `-h`/`--help` prints
usage and exits 0. Exit status: 0 = success, 1 =
error or leak found, 2 = usage error. Human-readable progress goes to stderr and
is not part of conformance.
