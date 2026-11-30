#!/usr/bin/env python3
"""ta-dah Python executor.

Implements core/SPEC.md using only the standard library. Everything operates
on raw bytes so behaviour matches the Go, PowerShell and Bash executors.
"""
import bisect
import datetime
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import urllib.error
import urllib.request

VERSION = "0.1.0"
API_GENERATE = "/d3aece8093b71007b5ccfedad91ebb11/generate"
KEEP = object()

USAGE = """usage: tadah <command> [options]

commands:
  init                                  create the workspace (key, vault, terms, canaries)
  scan INPUT [--bulk-extractor] [--from-bulk-extractor DIR]
                                        find sensitive values -> workspace/features/*.txt
  map                                   map features to the fake business + canaries -> vault
  apply INPUT OUTPUT                    write an anonymised copy of INPUT to OUTPUT
  run INPUT OUTPUT [--bulk-extractor]   scan + map + apply
  restore INPUT OUTPUT                  reverse the mapping (e.g. on AI-generated output)
  verify PATH [--show]                  check PATH for any real value that leaked through
  mint --kind KIND [--count N] (--email E | --webhook URL) [--memo M] [--server URL]
                                        create canarytokens and add them to the pool

global options: --workspace DIR (default .tadah)  --core DIR
"""


class TadahError(Exception):
    pass


class UsageError(Exception):
    pass


def warn(msg):
    sys.stderr.write("tadah: " + msg + "\n")


# --------------------------------------------------------------------------
# primitives (SPEC §3)

ALNUM = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
DIGITS = b"0123456789"
LOWER = b"abcdefghijklmnopqrstuvwxyz"
UPPER = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
HEX = b"0123456789abcdef"


def alower(b):
    return b.lower()  # bytes.lower() only touches ASCII


def aupper(b):
    return b.upper()


def has_upper(b):
    return any(65 <= c <= 90 for c in b)


def has_lower(b):
    return any(97 <= c <= 122 for c in b)


def upper_rule(surface, fake):
    if has_upper(surface) and not has_lower(surface):
        return aupper(fake)
    return fake


def normalize(mode, s):
    if mode == "lower":
        return alower(s)
    if mode == "digits":
        return bytes(c for c in s if 48 <= c <= 57)
    return s


def boundary_ok(d, s, e, b):
    if d[s] in b and s > 0 and d[s - 1] in b:
        return False
    if d[e - 1] in b and e < len(d) and d[e] in b:
        return False
    return True


def escape(b):
    out = bytearray()
    for c in b:
        if c < 0x20 or c == 0x5C or c >= 0x7F:
            out += b"\\%03o" % c
        else:
            out.append(c)
    return bytes(out)


_UNESC = re.compile(rb"\\([0-7]{3})|\\x([0-9A-Fa-f]{2})")


def unescape(b):
    return _UNESC.sub(lambda m: bytes([int(m.group(1), 8) if m.group(1) else int(m.group(2), 16)]), b)


def leading_int(b):
    m = re.match(rb"[0-9]+", b)
    return int(m.group(0)) if m else 0


def hm(key, cat, attempt, block, k):
    msg = ("%s:%d:%d:" % (cat, attempt, block)).encode("utf-8") + k
    return hmac.new(key, msg, hashlib.sha256).digest()


def h48(key, cat, k):
    return int(hm(key, cat, 0, 0, k).hex()[:12], 16)


def keystream(key, cat, k, attempt, n):
    out = b""
    block = 0
    while len(out) < n:
        out += hm(key, cat, attempt, block, k)
        block += 1
    return out[:n]


def luhn_digit(digits):
    """Check digit for a payload of digit bytes."""
    total = 0
    for i, c in enumerate(reversed(digits)):
        d = c - 48
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (10 - total % 10) % 10


def luhn_valid(digits):
    return len(digits) >= 2 and luhn_digit(digits[:-1]) == digits[-1] - 48


def validate(name, v):
    if not name:
        return True
    if name == "ipv4":
        parts = v.split(b".")
        if len(parts) != 4:
            return False
        for p in parts:
            if not p or not p.isdigit() or int(p) > 255 or (len(p) > 1 and p[:1] == b"0"):
                return False
        return True
    if name == "luhn":
        d = bytes(c for c in v if 48 <= c <= 57)
        return len(d) >= 12 and luhn_valid(d)
    raise TadahError("unknown validator %r" % name)


def utf8(b):
    return b.decode("utf-8")


def is_safe_value(b):
    try:
        b.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return all(c >= 0x20 for c in b)


# --------------------------------------------------------------------------
# core + workspace loading

def load_json(path):
    try:
        with open(path, "rb") as f:
            return json.loads(f.read().decode("utf-8"))
    except FileNotFoundError:
        raise TadahError("missing file: %s" % path)
    except ValueError as e:
        raise TadahError("invalid JSON in %s: %s" % (path, e))


def write_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write((json.dumps(obj, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
    os.replace(tmp, path)


class Template:
    def __init__(self, text, lists):
        self.tokens = []
        self.size = 1
        i = 0
        lit = bytearray()
        while i < len(text):
            ch = text[i]
            if ch == "{":
                j = text.index("}", i)
                name = text[i + 1:j]
                if name not in lists:
                    raise TadahError("template %r references unknown list %r" % (text, name))
                if lit:
                    self.tokens.append(("lit", bytes(lit)))
                    lit = bytearray()
                values = [v.encode("utf-8") for v in lists[name]]
                self.tokens.append(("list", values))
                self.size *= len(values)
                i = j + 1
            elif ch == "#":
                if lit:
                    self.tokens.append(("lit", bytes(lit)))
                    lit = bytearray()
                self.tokens.append(("digit", None))
                self.size *= 10
                i += 1
            else:
                lit += ch.encode("utf-8")
                i += 1
        if lit:
            self.tokens.append(("lit", bytes(lit)))

    def render(self, i):
        out = bytearray()
        for kind, payload in self.tokens:
            if kind == "lit":
                out += payload
            elif kind == "list":
                out += payload[i % len(payload)]
                i //= len(payload)
            else:
                out += DIGITS[i % 10:i % 10 + 1]
                i //= 10
        return bytes(out)


class TemplateSet:
    def __init__(self, texts, lists):
        self.templates = [Template(t, lists) for t in texts]
        self.size = sum(t.size for t in self.templates)

    def render(self, i):
        for t in self.templates:
            if i < t.size:
                return t.render(i)
            i -= t.size
        raise AssertionError("index out of range")


class Core:
    def __init__(self, core_dir, ws):
        self.dir = core_dir
        self.ruleset = load_json(os.path.join(core_dir, "ruleset.json"))
        ctx_path = ws.config.get("context")
        if ctx_path:
            ctx_path = os.path.join(ws.path, ctx_path)
        else:
            ctx_path = os.path.join(core_dir, self.ruleset["context"])
        self.context = load_json(ctx_path)
        self.lists = self.context["lists"]
        self.charsets = {k: frozenset(v.encode("utf-8")) for k, v in self.ruleset["charsets"].items()}
        self.categories = {}
        for name, c in self.ruleset["categories"].items():
            self.categories[name] = dict(c)
        for name, override in (ws.config.get("categories") or {}).items():
            if name not in self.categories:
                raise TadahError("config.json overrides unknown category %r" % name)
            self.categories[name].update(override)
        self.scan_cfg = self.ruleset["scan"]
        self.detectors = []
        for d in self.ruleset["detectors"]:
            self.detectors.append({
                "id": d["id"],
                "category": d["category"],
                "ignore_case": bool(d.get("ignore_case")),
                "re": re.compile(d["pattern"].encode("ascii")),
                "value": re.compile(d["value"].encode("ascii")) if d.get("value") else None,
                "npb": re.compile(b"(?:" + d["not_preceded_by"].encode("ascii") + b")$") if d.get("not_preceded_by") else None,
                "nfb": re.compile(d["not_followed_by"].encode("ascii")) if d.get("not_followed_by") else None,
            })
        self._keep_re = {}
        self._tsets = {}

    def enabled(self, cat):
        c = self.categories.get(cat)
        return bool(c) and c.get("enabled", True)

    def boundary(self, cat):
        c = self.categories.get(cat)
        return self.charsets[c.get("boundary", "alnum")] if c else self.charsets["alnum"]

    def keep(self, cat, value):
        k = alower(value)
        rules = self.categories[cat].get("keep") or {}
        for x in rules.get("exact", []):
            if k == x.encode("utf-8"):
                return True
        for x in rules.get("suffix", []):
            x = x.encode("utf-8")
            if k == x or k.endswith(b"." + x):
                return True
        for x in rules.get("regex", []):
            r = self._keep_re.get(x)
            if r is None:
                r = self._keep_re[x] = re.compile(x.encode("utf-8"))
            if r.search(k):
                return True
        return False

    def tset(self, list_name):
        t = self._tsets.get(list_name)
        if t is None:
            if list_name not in self.lists:
                raise TadahError("context has no list %r" % list_name)
            t = self._tsets[list_name] = TemplateSet(self.lists[list_name], self.lists)
        return t

    def blist(self, name):
        if name not in self.lists:
            raise TadahError("context has no list %r" % name)
        return [v.encode("utf-8") for v in self.lists[name]]


class Workspace:
    def __init__(self, path):
        self.path = path
        cfg = os.path.join(path, "config.json")
        self.config = load_json(cfg) if os.path.exists(cfg) else {}

    def p(self, *parts):
        return os.path.join(self.path, *parts)

    def require(self):
        if not os.path.isfile(self.p("key")):
            raise TadahError("no workspace at %s (run: tadah init)" % self.path)

    def key(self):
        with open(self.p("key"), "rb") as f:
            text = f.read().strip()
        if not re.fullmatch(rb"[0-9a-f]{64}", text):
            raise TadahError("workspace key must be 64 lowercase hex characters")
        return bytes.fromhex(text.decode("ascii"))

    def terms(self):
        t = load_json(self.p("terms.json")) if os.path.exists(self.p("terms.json")) else {}
        return t.get("terms", []), t.get("keep", [])

    def canaries(self):
        if not os.path.exists(self.p("canaries.json")):
            return {"version": 1, "tokens": []}
        return load_json(self.p("canaries.json"))

    def vault(self):
        if not os.path.exists(self.p("vault.json")):
            return {"version": 1, "entities": [], "substitutions": []}
        return load_json(self.p("vault.json"))


def default_core():
    here = os.path.dirname(os.path.abspath(__file__))
    for c in (os.path.join(here, "..", "..", "core"), os.path.join(os.getcwd(), "core")):
        if os.path.isfile(os.path.join(c, "ruleset.json")):
            return os.path.normpath(c)
    return None


def find_core(opt):
    for c in (opt, os.environ.get("TADAH_CORE")):
        if c:
            if not os.path.isfile(os.path.join(c, "ruleset.json")):
                raise TadahError("no ruleset.json in core dir %s" % c)
            return c
    c = default_core()
    if not c:
        raise TadahError("cannot locate the core directory (use --core)")
    return c


# --------------------------------------------------------------------------
# file walking (SPEC §4.1)

def walk(core, root):
    """Yield (relpath_bytes, abspath) sorted by relpath."""
    if os.path.isfile(root) and not os.path.islink(root):
        return [(os.fsencode(os.path.basename(root)), root)]
    if not os.path.isdir(root):
        raise TadahError("input not found: %s" % root)
    exclude = set(core.scan_cfg.get("exclude_dirs", []))
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in exclude and not os.path.islink(os.path.join(dirpath, d))]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            st = os.lstat(full)
            if not stat.S_ISREG(st.st_mode):
                continue
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            out.append((os.fsencode(rel), full))
    out.sort(key=lambda x: x[0])
    return out


def is_binary(core, data):
    return b"\x00" in data[:core.scan_cfg.get("binary_sniff_bytes", 8192)]


def read_bytes(path):
    with open(path, "rb") as f:
        return f.read()


# --------------------------------------------------------------------------
# scan (SPEC §4)

def workspace_keep(ws):
    _, keep = ws.terms()
    s = set(alower(k.encode("utf-8")) for k in keep)
    for sub in ws.vault().get("substitutions", []):
        s.add(alower(sub["fake"].encode("utf-8")))
    for tok in ws.canaries().get("tokens", []):
        for v in (tok.get("values") or {}).values():
            if isinstance(v, str):
                s.add(alower(v.encode("utf-8")))
    return s


def flat_terms(core, ws):
    terms, _ = ws.terms()
    seen = set()
    out = []
    min_len = core.scan_cfg.get("min_term_length", 2)
    for entry in terms:
        cat = entry.get("category")
        if cat not in core.categories:
            raise TadahError("terms.json uses unknown category %r" % cat)
        for v in entry.get("values", []):
            b = v.encode("utf-8")
            if any(c in b for c in b"\t\n\r"):
                raise TadahError("term values must not contain tabs or newlines: %r" % v)
            lb = alower(b)
            if lb in seen:
                continue
            seen.add(lb)
            if len(lb) < min_len:
                continue
            out.append((cat, lb))
    return out


def scan_file(core, data, terms, wkeep):
    lower = alower(data)
    cands = []
    for order, det in enumerate(core.detectors):
        cat = det["category"]
        if not core.enabled(cat):
            continue
        c = core.categories[cat]
        b = core.boundary(cat)
        hay = lower if det["ignore_case"] else data
        rx, vrx = det["re"], det["value"]
        pos = 0
        n = len(hay)
        while pos <= n:
            m = rx.search(hay, pos)
            if not m:
                break
            s, e = m.span()
            if e == s:
                pos = s + 1
                continue
            vs, ve = s, e
            ok = True
            if vrx is not None:
                vm = vrx.search(hay, s, e)
                if vm:
                    vs, ve = vm.span()
                ok = vm is not None and ve > vs
            if ok:
                value = data[vs:ve]
                ok = boundary_ok(data, vs, ve, b)
                if ok and (det["npb"] is not None or det["nfb"] is not None):
                    ls = data.rfind(b"\n", 0, vs) + 1
                    le = data.find(b"\n", ve)
                    le = len(data) if le < 0 else le
                    if det["npb"] is not None and det["npb"].search(hay, ls, vs):
                        ok = False
                    if ok and det["nfb"] is not None and det["nfb"].match(hay, ve, le):
                        ok = False
                ok = ok and validate(c.get("validator"), value)
            if not ok:
                pos = s + 1  # possibly misaligned: retry one byte later
                continue
            if alower(value) not in wkeep and not core.keep(cat, value):
                cands.append((c["priority"], vs, -(ve - vs), order, cat, det["id"], value))
            pos = e  # accepted, or deliberately kept: skip it whole
    base = len(core.detectors)
    for i, (cat, term) in enumerate(terms):
        if not core.enabled(cat):
            continue
        c = core.categories[cat]
        b = core.boundary(cat)
        pos = 0
        while True:
            p = lower.find(term, pos)
            if p < 0:
                break
            q = p + len(term)
            if not boundary_ok(data, p, q, b):
                pos = p + 1
                continue
            if alower(data[p:q]) not in wkeep:
                cands.append((c["priority"], p, -len(term), base + i, cat, "term", data[p:q]))
            pos = q
    cands.sort(key=lambda x: (x[0], x[1], x[2], x[3]))
    return resolve(cands)


def resolve(cands):
    """SPEC §4.5: greedy, in (priority, start, -length, order) order."""
    occupied = []  # sorted, non-overlapping (start, end)
    accepted = []
    for cnd in cands:
        s, e = cnd[1], cnd[1] - cnd[2]
        i = bisect.bisect_left(occupied, (s, -1))
        if i > 0 and occupied[i - 1][1] > s:
            continue
        if i < len(occupied) and occupied[i][0] < e:
            continue
        occupied.insert(i, (s, e))
        accepted.append(cnd)
    accepted.sort(key=lambda x: x[1])
    return accepted


def context_of(core, data, s, e):
    n = core.scan_cfg.get("context_bytes", 16)
    ls = data.rfind(b"\n", 0, s) + 1
    le = data.find(b"\n", e)
    if le < 0:
        le = len(data)
    return data[max(ls, s - n):min(le, e + n)]


def import_bulk_extractor(core, bedir, wkeep):
    recs = []
    recorders = core.ruleset.get("bulk_extractor", {}).get("recorders", {})
    for recorder in sorted(recorders):
        cat = recorders[recorder]
        if not core.enabled(cat):
            continue
        fpath = os.path.join(bedir, recorder + ".txt")
        if not os.path.isfile(fpath):
            continue
        c = core.categories[cat]
        for line in read_bytes(fpath).split(b"\n"):
            if line.endswith(b"\r"):
                line = line[:-1]
            if not line or line.startswith(b"#"):
                continue
            fields = line.split(b"\t")
            if len(fields) < 2:
                continue
            value = unescape(fields[1])
            ctx = unescape(fields[2]) if len(fields) > 2 else b""
            if not value or not is_safe_value(value):
                warn("bulk_extractor %s: skipping a value that is not printable UTF-8" % recorder)
                continue
            if not validate(c.get("validator"), value) or alower(value) in wkeep or core.keep(cat, value):
                continue
            recs.append((cat, b"bulk_extractor", unescape(fields[0]), b"bulk_extractor:" + recorder.encode(), value, ctx))
    return recs


def run_bulk_extractor(ws, input_path):
    exe = shutil.which("bulk_extractor")
    if not exe:
        raise TadahError("bulk_extractor is not on PATH")
    out = ws.p("bulk_extractor")
    if os.path.exists(out):
        shutil.rmtree(out)
    cmd = [exe, "-o", out]
    if os.path.isdir(input_path):
        cmd.append("-R")
    cmd.append(input_path)
    warn("running " + " ".join(cmd))
    r = subprocess.run(cmd, stdout=sys.stderr)
    if r.returncode != 0:
        raise TadahError("bulk_extractor failed with status %d" % r.returncode)
    return out


def cmd_scan(core, ws, input_path, bulk=False, from_be=None):
    ws.require()
    if not input_path and not from_be:
        raise UsageError("scan needs INPUT and/or --from-bulk-extractor DIR")
    wkeep = workspace_keep(ws)
    terms = flat_terms(core, ws)
    recs = []
    nfiles = 0
    if input_path:
        for rel, full in walk(core, input_path):
            data = read_bytes(full)
            if is_binary(core, data):
                warn("skipping binary file %s" % os.fsdecode(rel))
                continue
            nfiles += 1
            for (_p, s, negl, _o, cat, det, value) in scan_file(core, data, terms, wkeep):
                recs.append((cat, rel, str(s).encode(), det.encode(), value, context_of(core, data, s, s - negl)))
    if bulk:
        from_be = run_bulk_extractor(ws, input_path)
    if from_be:
        recs.extend(import_bulk_extractor(core, from_be, wkeep))
    fdir = ws.p("features")
    os.makedirs(fdir, exist_ok=True)
    for fn in os.listdir(fdir):
        if fn.endswith(".txt"):
            os.remove(os.path.join(fdir, fn))
    by_cat = {}
    for r in recs:
        by_cat.setdefault(r[0], []).append(r)
    for cat in sorted(by_cat):
        rows = sorted(by_cat[cat], key=lambda r: (r[1], leading_int(r[2]), r[2], r[4]))
        out = bytearray(b"# ta-dah-features: 1\n# Feature-Recorder: " + cat.encode() + b"\n")
        for (_c, path, off, det, value, ctx) in rows:
            out += b"\t".join([escape(path), escape(off), det, escape(value), escape(ctx)]) + b"\n"
        with open(os.path.join(fdir, cat + ".txt"), "wb") as f:
            f.write(out)
    summary = ", ".join("%s=%d" % (c, len(by_cat[c])) for c in sorted(by_cat)) or "nothing found"
    warn("scanned %d file(s): %s" % (nfiles, summary))


# --------------------------------------------------------------------------
# map (SPEC §6)

class Mapper:
    def __init__(self, core, ws):
        self.core = core
        self.ws = ws
        self.key = ws.key()
        v = ws.vault()
        self.entities = {}
        self.fakes = {}
        self.all_keys = {}
        self.canary_used_ids = set()
        self.canary_used_fields = set()
        for e in v.get("entities", []):
            can = e.get("canary")
            ent = {"category": e["category"], "key": e["key"].encode("utf-8"), "fake": e["fake"].encode("utf-8"),
                   "generator": e["generator"], "attempt": int(e.get("attempt", 0)),
                   "canary": (can["id"], can["field"]) if can else None}
            self._store(ent)
        self.subs = {}
        for s in v.get("substitutions", []):
            self.subs[s["real"].encode("utf-8")] = (s["fake"].encode("utf-8"), s["category"])
        self.tokens = ws.canaries().get("tokens", [])
        self.token_by_id = {t["id"]: t for t in self.tokens}
        self.last_entity = {}
        self.term_index = {}
        self.pins = []

    def _store(self, ent):
        cat = ent["category"]
        self.entities[(cat, ent["key"])] = ent
        self.fakes.setdefault(cat, set()).add(ent["fake"])
        self.all_keys.setdefault(cat, set()).add(ent["key"])
        if ent["canary"]:
            self.canary_used_ids.add(ent["canary"][0])
            self.canary_used_fields.add(ent["canary"])

    def acceptable(self, cat, key, f):
        return f != key and f not in self.fakes.get(cat, ()) and f not in self.all_keys.get(cat, ())

    def cat(self, name):
        c = self.core.categories.get(name)
        if c is None:
            raise TadahError("unknown category %r" % name)
        return c

    # -- generators
    def probe(self, cat, key, size, render, gen_name):
        if size <= 0:
            raise TadahError("empty generator space for %s" % cat)
        h = h48(self.key, cat, key)
        for attempt in range(size):
            f = render((h + attempt) % size)
            if self.acceptable(cat, key, f):
                return f, gen_name, attempt, None
        raise TadahError("template space exhausted for category %s" % cat)

    def generate(self, cat, key, rec, gen):
        t = gen["type"]
        core = self.core
        if t == "template":
            ts = core.tset(gen["templates"])
            case = gen.get("case", "none")

            def render(i):
                f = ts.render(i)
                return alower(f) if case == "lower" else aupper(f) if case == "upper" else f
            return self.probe(cat, key, ts.size, render, "template")
        if t == "person":
            first, last = core.blist(gen["first"]), core.blist(gen["last"])
            return self.probe(cat, key, len(first) * len(last),
                              lambda i: first[i % len(first)] + b" " + last[(i // len(first)) % len(last)], "person")
        if t == "ipv4":
            nets = []
            for cidr in core.lists[gen["networks"]]:
                addr, prefix = cidr.split("/")
                prefix = int(prefix)
                a = [int(x) for x in addr.split(".")]
                base = (a[0] << 24) | (a[1] << 16) | (a[2] << 8) | a[3]
                mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
                nets.append((base & mask, (1 << (32 - prefix)) - 2))
            total = sum(sz for _, sz in nets)

            def render(i):
                for base, sz in nets:
                    if i < sz:
                        x = base + 1 + i
                        return ("%d.%d.%d.%d" % (x >> 24, (x >> 16) & 255, (x >> 8) & 255, x & 255)).encode()
                    i -= sz
            return self.probe(cat, key, total, render, "ipv4")
        if t == "shape":
            kp = int(gen.get("keep_prefix", 0))
            hexmode = bool(gen.get("hex"))
            fixed_all = gen.get("fixed_digits", "").encode()
            luhn = bool(gen.get("luhn"))
            for attempt in range(100):
                ks = keystream(self.key, cat, key, attempt, len(key))
                out = bytearray(key)
                fixed = fixed_all
                for i in range(kp, len(key)):
                    b, k = key[i], ks[i]
                    if hexmode and (48 <= b <= 57 or 97 <= b <= 102 or 65 <= b <= 70):
                        out[i] = HEX[k % 16]
                    elif 48 <= b <= 57:
                        if fixed:
                            out[i] = fixed[0]
                            fixed = fixed[1:]
                        else:
                            out[i] = DIGITS[k % 10]
                    elif 97 <= b <= 122:
                        out[i] = LOWER[k % 26]
                    elif 65 <= b <= 90:
                        out[i] = UPPER[k % 26]
                if luhn:
                    idx = [i for i, c in enumerate(out) if 48 <= c <= 57]
                    if len(idx) >= 2:
                        out[idx[-1]] = 48 + luhn_digit(bytes(out[i] for i in idx[:-1]))
                f = bytes(out)
                if self.acceptable(cat, key, f):
                    return f, "shape", attempt, None
            raise TadahError("shape generator could not find a unique fake for category %s" % cat)
        if t == "email":
            at = key.rfind(b"@")
            local, dom = key[:at], key[at + 1:]
            d = self.entity(gen["domain_category"], dom, rec)
            fdom = d["fake"] if d is not KEEP else None
            safe = [s.encode() for s in gen.get("safe_suffixes", [])]
            if fdom is None or not any(fdom.endswith(s) for s in safe):
                md = self.entity(gen["mail_domain_category"], dom, rec)
                if md is KEEP:
                    raise TadahError("mail domain category may not keep values")
                fdom = md["fake"]
            if local.decode("utf-8") in gen.get("role_mailboxes", []):
                f = local + b"@" + fdom
                if not self.acceptable(cat, key, f):
                    raise TadahError("email collision for %s" % utf8(key))
                return f, "email", 0, None
            spaced = bytes(32 if ch in b"._-" else ch for ch in local)
            for pc in gen.get("person_categories", []):
                for probe in (local, spaced):
                    tk = self.term_index.get((pc, probe))
                    if tk is None:
                        continue
                    p = self.entity(pc, tk, rec)
                    if p is KEEP:
                        continue
                    f = alower(self.render(pc, p, local)) + b"@" + fdom
                    if self.acceptable(cat, key, f):
                        return f, "email", 0, None
            ts = core.tset(gen["local_templates"])
            return self.probe(cat, key, ts.size, lambda i: alower(ts.render(i)) + b"@" + fdom, "email")
        if t == "domain":
            tenants = sorted((x.encode() for x in gen.get("tenant_roots", [])), key=len, reverse=True)
            if core.keep(cat, key) or key in tenants:
                return KEEP
            labels = key.split(b".")
            tenant = next((x for x in tenants if key.endswith(b"." + x)), None)
            if tenant is not None:
                subs = key[:-len(tenant) - 1].split(b".")
                fake_root = tenant
                label_cat = gen["tenant_label_category"]
            else:
                n = 3 if (len(labels) >= 3 and labels[-2].decode() in gen.get("second_levels", [])
                          and len(labels[-1]) == 2) else 2
                n = min(n, len(labels))
                root = b".".join(labels[-n:])
                subs = labels[:-n]
                label_cat = gen["label_category"]
                if not subs:
                    ts = core.tset(gen["root_templates"])
                    return self.probe(cat, key, ts.size, ts.render, "domain")
                r = self.entity(cat, root, rec)
                if r is KEEP:
                    return KEEP
                fake_root = r["fake"]
            generic = set(x.encode() for x in gen.get("generic_labels", []))
            parts = []
            for l in subs:
                if l in generic:
                    parts.append(l)
                else:
                    le = self.entity(label_cat, l, rec)
                    parts.append(l if le is KEEP else le["fake"])
            f = b".".join(parts + [fake_root])
            if f == key:
                return KEEP
            if not self.acceptable(cat, key, f):
                raise TadahError("domain collision for %s" % utf8(key))
            return f, "domain", 0, None
        if t == "canary":
            field = gen["field"]
            if gen.get("pair_with"):
                p = self.last_entity.get((rec[1], gen["pair_with"]))
                if p and p["canary"] and (p["canary"][0], field) not in self.canary_used_fields:
                    tok = self.token_by_id.get(p["canary"][0])
                    if tok is not None and field in tok.get("values", {}):
                        return tok["values"][field].encode("utf-8"), "canary", 0, (tok["id"], field)
            for tok in self.tokens:
                if tok.get("kind") == gen["kind"] and tok["id"] not in self.canary_used_ids:
                    if field not in tok.get("values", {}):
                        raise TadahError("canary %s has no value %r" % (tok["id"], field))
                    return tok["values"][field].encode("utf-8"), "canary", 0, (tok["id"], field)
            if gen.get("fallback"):
                return self.generate(cat, key, rec, gen["fallback"])
            raise TadahError("canary pool exhausted for kind %s: run tadah mint" % gen["kind"])
        raise TadahError("unknown generator type %r" % t)

    def entity(self, cat, key, rec):
        ent = self.entities.get((cat, key))
        if ent is not None:
            return ent
        c = self.cat(cat)
        res = self.generate(cat, key, rec, c["generator"])
        if res is KEEP:
            return KEEP
        fake, gen_name, attempt, canary = res
        ent = {"category": cat, "key": key, "fake": fake, "generator": gen_name, "attempt": attempt, "canary": canary}
        self._store(ent)
        return ent

    def render(self, cat, ent, s):
        c = self.cat(cat)
        g = ent["generator"]
        if g == "pinned":
            g = c["generator"]["type"]
        fake = ent["fake"]
        if g == "person":
            sp = fake.find(b" ")
            first, last = (fake, b"") if sp < 0 else (fake[:sp], fake[sp + 1:])
            if b"," in s:
                out = last + b", " + first
            elif b" " in s:
                out = first + b" " + last
            elif b"." in s:
                out = alower(first + b"." + last)
            elif (has_upper(s) or has_lower(s)) and not has_upper(s):
                out = alower(first[:1] + last)
            else:
                out = first
            return upper_rule(s, out)
        if g == "canary":
            return fake
        if g == "shape" and c.get("normalize") == "digits":
            out = bytearray(s)
            digits = iter([ch for ch in fake if 48 <= ch <= 57])
            for i, ch in enumerate(s):
                if 48 <= ch <= 57:
                    out[i] = next(digits, ch)
            return bytes(out)
        if b" " not in s and b" " in fake and (not has_upper(s) or not has_lower(s) or has_upper(s[1:])):
            fake = fake.replace(b" ", b"-")
            if not has_upper(s):
                fake = alower(fake)
        if c.get("normalize") == "lower":
            return upper_rule(s, fake)
        return fake

    def run(self):
        core = self.core
        terms, _ = self.ws.terms()
        for entry in terms:
            cat = entry.get("category")
            if cat not in core.categories:
                raise TadahError("terms.json uses unknown category %r" % cat)
            ek = alower((entry.get("id") or entry["values"][0]).encode("utf-8"))
            for v in entry.get("values", []):
                self.term_index.setdefault((cat, alower(v.encode("utf-8"))), ek)
            if entry.get("fake"):
                self.pins.append((cat, ek, entry["fake"].encode("utf-8")))
        recs = []
        fdir = self.ws.p("features")
        if os.path.isdir(fdir):
            for fn in sorted(os.listdir(fdir)):
                if not fn.endswith(".txt"):
                    continue
                cat = fn[:-4]
                if cat not in core.categories or not core.enabled(cat):
                    warn("skipping features for unknown or disabled category %s" % cat)
                    continue
                for line in read_bytes(os.path.join(fdir, fn)).split(b"\n"):
                    if not line or line.startswith(b"#"):
                        continue
                    f = line.split(b"\t")
                    if len(f) < 4:
                        warn("skipping malformed feature line in %s" % fn)
                        continue
                    value = unescape(f[3])
                    if not value or not is_safe_value(value):
                        warn("skipping a feature value that is not printable UTF-8 in %s" % fn)
                        continue
                    recs.append((cat, unescape(f[0]), unescape(f[1]), value))
        recs.sort(key=lambda r: (r[1], leading_int(r[2]), r[2], r[0].encode(), r[3]))
        for r in recs:
            cat, value = r[0], r[3]
            key = self.term_index.get((cat, alower(value)))
            if key is None:
                key = normalize(self.cat(cat).get("normalize", "none"), value)
            self.all_keys.setdefault(cat, set()).add(key)
        for cat, key, fake in self.pins:
            ent = self.entities.get((cat, key))
            if ent is None:
                self._store({"category": cat, "key": key, "fake": fake, "generator": "pinned", "attempt": 0, "canary": None})
            elif ent["fake"] != fake:
                raise TadahError("pin for %s %r conflicts with the existing mapping %r; edit vault.json to change it"
                                 % (cat, utf8(key), utf8(ent["fake"])))
        added = 0
        for r in recs:
            cat, path, _off, value = r
            key = self.term_index.get((cat, alower(value)))
            if key is None:
                key = normalize(self.cat(cat).get("normalize", "none"), value)
            ent = self.entity(cat, key, r)
            if ent is KEEP:
                continue
            self.last_entity[(path, cat)] = ent
            fake = self.render(cat, ent, value)
            if value not in self.subs and fake != value:
                self.subs[value] = (fake, cat)
                added += 1
        self.save()
        warn("mapped %d record(s): %d new substitution(s), %d total" % (len(recs), added, len(self.subs)))

    def save(self):
        ents = sorted(self.entities.values(), key=lambda e: (e["category"].encode(), e["key"]))
        subs = sorted(self.subs.items(), key=lambda kv: (kv[0], kv[1][1].encode()))
        write_json(self.ws.p("vault.json"), {
            "version": 1,
            "entities": [{"category": e["category"], "key": utf8(e["key"]), "fake": utf8(e["fake"]),
                          "generator": e["generator"], "attempt": e["attempt"],
                          "canary": {"id": e["canary"][0], "field": e["canary"][1]} if e["canary"] else None}
                         for e in ents],
            "substitutions": [{"real": utf8(r), "fake": utf8(f), "category": c} for r, (f, c) in subs],
        })


def cmd_map(core, ws):
    ws.require()
    Mapper(core, ws).run()


# --------------------------------------------------------------------------
# apply / restore (SPEC §7)

class Substituter:
    def __init__(self, core, ws, reverse=False):
        subs = ws.vault().get("substitutions", [])
        table = {}
        for s in sorted(subs, key=lambda s: s["real"].encode("utf-8")):
            real, fake = s["real"].encode("utf-8"), s["fake"].encode("utf-8")
            frm, to = (fake, real) if reverse else (real, fake)
            if not frm or frm in table:
                continue
            table[frm] = (to, core.boundary(s.get("category")))
        self.table = table
        entries = sorted(table, key=lambda k: (-len(k), k))
        alts = []
        for frm in entries:
            b = table[frm][1]
            cls = b"[" + b"".join(re.escape(bytes([c])) for c in sorted(b)) + b"]" if b else None
            pre = b"(?<!" + cls + b")" if cls and frm[0] in b else b""
            post = b"(?!" + cls + b")" if cls and frm[-1] in b else b""
            alts.append(pre + re.escape(frm) + post)
        self.rx = re.compile(b"|".join(alts)) if alts else None

    def __call__(self, data):
        if self.rx is None:
            return data
        return self.rx.sub(lambda m: self.table[m.group(0)][0], data)


def inside(a, b):
    a, b = os.path.realpath(a), os.path.realpath(b)
    return a == b or a.startswith(b.rstrip(os.sep) + os.sep)


def transform_tree(core, ws, input_path, output_path, reverse):
    ws.require()
    if not os.path.exists(input_path):
        raise TadahError("input not found: %s" % input_path)
    if os.path.exists(output_path) and not (os.path.isdir(output_path) and not os.listdir(output_path)):
        raise TadahError("output %s already exists (choose a new path)" % output_path)
    if inside(output_path, input_path) or inside(input_path, output_path):
        raise TadahError("input and output must not contain each other")
    sub = Substituter(core, ws, reverse)
    single = os.path.isfile(input_path)
    written = {}
    n = skipped = 0
    for rel, full in walk(core, input_path):
        data = read_bytes(full)
        if is_binary(core, data):
            warn("skipping binary file %s (not copied)" % os.fsdecode(rel))
            skipped += 1
            continue
        if single:
            dest = output_path
        else:
            orel = sub(rel)
            if orel in written:
                raise TadahError("paths %s and %s collide after substitution" % (os.fsdecode(written[orel]), os.fsdecode(rel)))
            written[orel] = rel
            dest = os.path.join(output_path, *os.fsdecode(orel).split("/"))
        os.makedirs(os.path.dirname(os.path.abspath(dest)), exist_ok=True)
        with open(dest, "wb") as f:
            f.write(sub(data))
        n += 1
    warn("%s %d file(s) to %s (%d binary skipped)" % ("restored" if reverse else "anonymised", n, output_path, skipped))


def cmd_verify(core, ws, path, show=False):
    ws.require()
    reals = []
    for s in ws.vault().get("substitutions", []):
        r = s["real"].encode("utf-8")
        if len(r) >= 4:
            reals.append((alower(r), s["category"], s["real"]))
    found = set()
    for rel, full in walk(core, path):
        data = read_bytes(full)
        if is_binary(core, data):
            continue
        low, lrel = alower(data), alower(rel)
        for r, cat, raw in reals:
            if r in low or r in lrel:
                found.add((os.fsdecode(rel), cat, raw))
    lines = sorted(set((p, c, raw if show else "") for p, c, raw in found))
    for p, c, raw in lines:
        sys.stdout.write(p + "\t" + c + ("\t" + raw if show else "") + "\n")
    if lines:
        warn("verify: %d possible leak(s) in %s" % (len(lines), path))
        return 1
    warn("verify: no real values found in %s" % path)
    return 0


# --------------------------------------------------------------------------
# mint (SPEC §9)

def cmd_mint(ws, kind, count, email, webhook, memo, server):
    ws.require()
    if kind not in ("aws_keys", "dns", "web", "smtp"):
        raise TadahError("unsupported canary kind %r (aws_keys, dns, web, smtp)" % kind)
    if bool(email) == bool(webhook):
        raise UsageError("mint needs exactly one of --email or --webhook")
    server = (server or "https://canarytokens.org").rstrip("/")
    memo = memo or "ta-dah canary (%s)" % kind
    pool = ws.canaries()
    pool.setdefault("tokens", [])
    for _ in range(count):
        body = {"token_type": kind, "memo": memo}
        body["email" if email else "webhook_url"] = email or webhook
        req = urllib.request.Request(server + API_GENERATE, data=json.dumps(body).encode("utf-8"),
                                     headers={"Content-Type": "application/json", "Accept": "application/json",
                                              "User-Agent": "ta-dah/" + VERSION}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                r = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            raise TadahError("canarytokens returned HTTP %d: %s" % (e.code, e.read()[:300].decode("utf-8", "replace")))
        except (urllib.error.URLError, ValueError) as e:
            raise TadahError("canarytokens request failed: %s" % e)
        if r.get("error") not in (None, "", 0):
            raise TadahError("canarytokens error: %s %s" % (r.get("error"), r.get("error_message") or ""))
        token, auth = r.get("token"), r.get("auth_token")
        if not token:
            raise TadahError("canarytokens response has no token")
        if kind == "aws_keys":
            values = {"aws_access_key_id": r["aws_access_key_id"], "aws_secret_access_key": r["aws_secret_access_key"],
                      "region": r.get("region", "")}
        elif kind == "dns":
            values = {"hostname": r["hostname"]}
        elif kind == "web":
            values = {"token_url": r["token_url"]}
        else:
            ue = r.get("unique_email")
            if not ue:
                ue = token + "@" + ".".join(r["hostname"].split(".")[-2:])
            values = {"unique_email": ue}
        pool["tokens"].append({
            "id": token, "kind": kind, "memo": memo,
            "created": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "server": server, "auth_token": auth or "",
            "manage_url": "%s/nest/manage/%s/%s" % (server, auth or "", token),
            "values": values})
        write_json(ws.p("canaries.json"), pool)
        warn("minted %s canary %s" % (kind, token))


# --------------------------------------------------------------------------
# init + CLI

def cmd_init(ws):
    os.makedirs(ws.path, exist_ok=True)
    os.makedirs(ws.p("features"), exist_ok=True)
    files = {
        ".gitignore": "*\n",
        "key": secrets.token_hex(32) + "\n",
        "config.json": json.dumps({"context": None, "categories": {}}, indent=2) + "\n",
        "terms.json": json.dumps({"terms": [], "keep": []}, indent=2) + "\n",
        "canaries.json": json.dumps({"version": 1, "tokens": []}, indent=2) + "\n",
        "vault.json": json.dumps({"version": 1, "entities": [], "substitutions": []}, indent=2) + "\n",
    }
    for name, content in files.items():
        p = ws.p(name)
        if not os.path.exists(p):
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                f.write(content)
            if name == "key":
                os.chmod(p, 0o600)
    warn("workspace ready at %s (keep it private: it holds the real values)" % ws.path)


VALUE_OPTS = {"--workspace", "--core", "--from-bulk-extractor", "--kind", "--count", "--email", "--webhook",
              "--memo", "--server"}
FLAG_OPTS = {"--bulk-extractor", "--show"}


def parse(argv):
    """Options may appear anywhere; the first positional argument is the command."""
    if not argv or any(a in ("-h", "--help") for a in argv) or argv[0] == "help":
        return None, {}, []
    opts, pos = {}, []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a.startswith("--"):
            name, eq, val = a.partition("=")
            if name in FLAG_OPTS and not eq:
                opts[name] = True
            elif name in VALUE_OPTS:
                if not eq:
                    i += 1
                    if i >= len(argv):
                        raise UsageError("%s needs a value" % name)
                    val = argv[i]
                opts[name] = val
            else:
                raise UsageError("unknown option %s" % a)
        else:
            pos.append(a)
        i += 1
    if not pos:
        raise UsageError("no command given")
    return pos[0], opts, pos[1:]


def main(argv):
    try:
        cmd, opts, pos = parse(argv)
        if cmd is None:
            sys.stdout.write(USAGE)
            return 0
        if cmd == "version":
            sys.stdout.write("ta-dah python executor " + VERSION + "\n")
            return 0
        ws = Workspace(opts.get("--workspace") or os.environ.get("TADAH_WORKSPACE") or ".tadah")

        def need(n):
            if len(pos) != n:
                raise UsageError("%s takes %d positional argument(s)" % (cmd, n))
        if cmd == "init":
            need(0)
            cmd_init(ws)
            return 0
        if cmd == "mint":
            need(0)
            if "--kind" not in opts:
                raise UsageError("mint needs --kind")
            cmd_mint(ws, opts["--kind"], int(opts.get("--count", "1")), opts.get("--email"), opts.get("--webhook"),
                     opts.get("--memo"), opts.get("--server"))
            return 0
        core = Core(find_core(opts.get("--core")), ws)
        if cmd == "scan":
            if len(pos) > 1:
                raise UsageError("scan takes at most one INPUT")
            cmd_scan(core, ws, pos[0] if pos else None, bool(opts.get("--bulk-extractor")),
                     opts.get("--from-bulk-extractor"))
        elif cmd == "map":
            need(0)
            cmd_map(core, ws)
        elif cmd == "apply":
            need(2)
            transform_tree(core, ws, pos[0], pos[1], reverse=False)
        elif cmd == "restore":
            need(2)
            transform_tree(core, ws, pos[0], pos[1], reverse=True)
        elif cmd == "run":
            need(2)
            cmd_scan(core, ws, pos[0], bool(opts.get("--bulk-extractor")), opts.get("--from-bulk-extractor"))
            cmd_map(core, Workspace(ws.path))
            transform_tree(core, Workspace(ws.path), pos[0], pos[1], reverse=False)
        elif cmd == "verify":
            need(1)
            return cmd_verify(core, ws, pos[0], bool(opts.get("--show")))
        else:
            raise UsageError("unknown command %s" % cmd)
        return 0
    except UsageError as e:
        sys.stderr.write("tadah: %s\n\n%s" % (e, USAGE))
        return 2
    except TadahError as e:
        sys.stderr.write("tadah: error: %s\n" % e)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
