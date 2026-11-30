#!/usr/bin/env python3
"""Check core/ruleset.json against the portable regex dialect (core/SPEC.md §3.1)
and basic structural rules, so that one ruleset behaves the same in Go RE2,
Python re, .NET and POSIX ERE (awk).

usage: python3 core/tools/lint_ruleset.py [core/ruleset.json]
"""
import json
import os
import re
import sys

PUNCT = set(".+*?()[]{}|^$\\/-")
GENERATORS = {"template", "person", "email", "domain", "ipv4", "shape", "canary"}


def lint_regex(rx, where, ignore_case, allow_dollar_end):
    errs = []
    if any((ord(c) < 0x20 and c != "\t") or ord(c) > 0x7E for c in rx):
        errs.append("%s: non-printable or non-ASCII character" % where)
    if "\t" in rx and (allow_dollar_end or re.search(r"\t(?![^\[]*\])", rx)):
        errs.append("%s: a literal TAB is only allowed inside a [...] class of a pattern" % where)
    i, depth, n = 0, 0, len(rx)
    groups = [[[]]]  # stack of alternatives, each a list of atoms (str or None for non-literal)
    while i < n:
        c = rx[i]
        if c == "\\":
            if i + 1 >= n or rx[i + 1] not in PUNCT:
                errs.append("%s: escape \\%s is not portable (only punctuation may be escaped)" % (where, rx[i + 1:i + 2]))
            groups[-1][-1].append(rx[i + 1:i + 2])
            i += 2
            continue
        if c == "[":
            j = rx.find("]", i + 1)
            if j < 0:
                errs.append("%s: unterminated bracket" % where)
                break
            body = rx[i + 1:j]
            if body.startswith("^"):
                errs.append("%s: negated class [%s] is not allowed" % (where, body))
            if "\\" in body or "[:" in body:
                errs.append("%s: escapes/POSIX classes inside [%s] are not portable" % (where, body))
            for k, ch in enumerate(body):
                if ch == "-" and 0 < k < len(body) - 1:
                    a, b = body[k - 1], body[k + 1]
                    if not (a.isalnum() and b.isalnum() and a <= b):
                        errs.append("%s: '-' inside [%s] must be first, last or an alnum range" % (where, body))
            if ignore_case and re.search("[A-Z]", body):
                errs.append("%s: ignore_case pattern must not contain A-Z" % where)
            groups[-1][-1].append(None)
            i = j + 1
            continue
        if c == "(":
            if rx[i + 1:i + 2] == "?":
                errs.append("%s: (?...) groups are not portable" % where)
            depth += 1
            groups.append([[]])
        elif c == ")":
            depth -= 1
            if depth < 0:
                errs.append("%s: unbalanced ')'" % where)
                break
            alts = groups.pop()
            check_alts(alts, where, errs)
            groups[-1][-1].append(None)
        elif c == "|":
            groups[-1].append([])
        elif c == ".":
            errs.append("%s: unescaped '.' matches tabs/newlines/high bytes; use a class" % where)
        elif c == "^":
            errs.append("%s: '^' is not allowed in detectors" % where)
        elif c == "$":
            if not (allow_dollar_end and i == n - 1):
                errs.append("%s: '$' is only allowed as the last character of a value regex" % where)
        elif c in "*+?{":
            groups[-1][-1].append(None)
            if c == "{":
                j = rx.find("}", i)
                if j < 0 or not re.fullmatch(r"\d+(,\d*)?", rx[i + 1:j]):
                    errs.append("%s: malformed {n,m}" % where)
                i = j
            if rx[i + 1:i + 2] in ("?", "+"):
                errs.append("%s: lazy/possessive quantifiers are not portable" % where)
        else:
            if ignore_case and "A" <= c <= "Z":
                errs.append("%s: ignore_case pattern must not contain A-Z" % where)
            groups[-1][-1].append(c)
        i += 1
    if re.search(r"\)\{", rx):
        errs.append("%s: {n,m} on a group crashes mawk; expand it into optional groups" % where)
    if depth != 0:
        errs.append("%s: unbalanced parentheses" % where)
    else:
        check_alts(groups[0], where, errs)
    try:
        re.compile(rx)
    except re.error as e:
        errs.append("%s: does not compile: %s" % (where, e))
    return errs


def check_alts(alts, where, errs):
    """Alternatives must be ordered so that none is a prefix of a later one."""
    if len(alts) < 2:
        return
    lits = []
    for a in alts:
        if all(isinstance(x, str) for x in a):
            lits.append("".join(a))
        else:
            lits.append(None)
    for i, a in enumerate(lits):
        for b in lits[i + 1:]:
            if a is not None and b is not None and b.startswith(a) and b != a:
                errs.append("%s: alternative %r precedes %r, which it is a prefix of (order longest first)" % (where, a, b))


def main(path):
    rs = json.load(open(path, encoding="utf-8"))
    core = os.path.dirname(os.path.abspath(path))
    ctx = json.load(open(os.path.join(core, rs["context"]), encoding="utf-8"))
    lists = ctx["lists"]
    errs = []
    cats = rs["categories"]
    for name, c in cats.items():
        if c.get("boundary", "alnum") not in rs["charsets"]:
            errs.append("category %s: unknown boundary charset" % name)
        if c.get("normalize", "none") not in ("lower", "digits", "none"):
            errs.append("category %s: unknown normalize" % name)
        g = c.get("generator", {})
        stack = [g]
        while stack:
            g = stack.pop()
            if g.get("type") not in GENERATORS:
                errs.append("category %s: unknown generator %r" % (name, g.get("type")))
            for k in ("templates", "local_templates", "root_templates", "networks", "first", "last"):
                if k in g and g[k] not in lists:
                    errs.append("category %s: generator references missing context list %r" % (name, g[k]))
            for k in ("domain_category", "mail_domain_category", "label_category", "tenant_label_category", "pair_with"):
                if g.get(k) and g[k] not in cats:
                    errs.append("category %s: generator references unknown category %r" % (name, g[k]))
            if g.get("fallback"):
                stack.append(g["fallback"])
        for rx in (c.get("keep") or {}).get("regex", []):
            try:
                re.compile(rx)
            except re.error as e:
                errs.append("category %s keep regex %r: %s" % (name, rx, e))
    for t in lists:
        for tmpl in lists[t]:
            for ref in re.findall(r"\{([^}]*)\}", tmpl):
                if ref not in lists:
                    errs.append("context list %s: template %r references missing list %r" % (t, tmpl, ref))
    seen = set()
    for d in rs["detectors"]:
        where = "detector " + d.get("id", "?")
        if d["id"] in seen:
            errs.append(where + ": duplicate id")
        seen.add(d["id"])
        if d.get("category") not in cats:
            errs.append(where + ": unknown category")
        ic = bool(d.get("ignore_case"))
        errs += lint_regex(d["pattern"], where + " pattern", ic, False)
        if d.get("value"):
            if not d["value"].endswith("$"):
                errs.append(where + ": value regex must end with $")
            errs += lint_regex(d["value"], where + " value", ic, True)
        for k in ("not_preceded_by", "not_followed_by"):
            if d.get(k):
                errs += lint_regex(d[k], where + " " + k, ic, False)
    for e in errs:
        print("lint: " + e)
    print("lint: %d detectors, %d categories, %d problem(s)" % (len(rs["detectors"]), len(cats), len(errs)))
    return 1 if errs else 0


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "..", "ruleset.json")))
