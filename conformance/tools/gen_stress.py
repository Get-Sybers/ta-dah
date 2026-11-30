#!/usr/bin/env python3
"""Generate conformance/cases/stress/input/corpus.txt: a deterministic corpus of
adjacent, overlapping and near-miss values that exercises every detector,
boundary rule and keep rule. Differences between executors' regex engines show
up here as feature-file diffs.

usage: python3 conformance/tools/gen_stress.py OUT_FILE
"""
import random
import sys

R = random.Random(20261130)
LO = "abcdefghijklmnopqrstuvwxyz"
AL = LO + LO.upper() + "0123456789"
TLDS_IN = ["com", "net", "org", "io", "co", "ai", "au", "uk", "de", "corp", "local", "internal", "consulting", "com.au", "co.uk"]
TLDS_OUT = ["py", "md", "zip", "app", "dev", "example", "test", "community", "comx", "c", "info"]
SEPS = [" ", ", ", "; ", "\t", " (", ") ", "=", ":", "/", " -- ", "'", "\"", " | ", "_", "-", ".", "@", "..", " é ", " "]
TERMS = ["Acme Widgets", "ACME", "acme", "AcmeWidgets", "John Smith", "Smith, John", "JOHN", "jsmith", "Falcon",
         "Project Falcon", "PRDSQL01", "prdsql01", "Globex", "Payroll", "José Álvarez", "Springfield"]


def word(n=None, alphabet=LO):
    return "".join(R.choice(alphabet) for _ in range(n or R.randint(1, 9)))


def label():
    w = word(R.randint(1, 10), LO + "0123456789")
    if R.random() < 0.2:
        w += "-" + word(R.randint(1, 5))
    return w


def domain():
    parts = [label() for _ in range(R.randint(1, 3))]
    if R.random() < 0.15:
        parts.insert(0, "acmewidgets")
    tld = R.choice(TLDS_IN) if R.random() < 0.75 else R.choice(TLDS_OUT)
    d = ".".join(parts) + "." + tld
    if R.random() < 0.15:
        d = d.upper()
    if R.random() < 0.1:
        d = R.choice(["github.com", "s3.amazonaws.com", "mail.google.com", "acme.sharepoint.com", "x.example.com"])
    return d


def email():
    local = word(R.randint(1, 8), LO + "0123456789") + R.choice(["", ".", "_", "+", "-"]) + word(R.randint(0, 6))
    local = local.strip(".") or "x"
    if R.random() < 0.1:
        local = R.choice(["support", "noreply", "john.smith", "jsmith", "moneil", "admin"])
    e = local + "@" + domain()
    return e.upper() if R.random() < 0.1 else e


def octet(valid=True):
    if valid:
        return str(R.choice([R.randint(0, 255), R.randint(0, 9), R.randint(10, 99)]))
    return R.choice([str(R.randint(256, 999)), "0" + str(R.randint(1, 99))])


def ipv4():
    if R.random() < 0.15:
        return ".".join(octet(R.random() < 0.7) for _ in range(R.choice([3, 5])))
    return ".".join(octet(R.random() < 0.95) for _ in range(4))


def luhn_digit(p):
    t = 0
    for i, c in enumerate(reversed(p)):
        d = int(c)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        t += d
    return str((10 - t % 10) % 10)


def card():
    if R.random() < 0.3:
        p = "3" + R.choice("47") + "".join(R.choice("0123456789") for _ in range(12))
        n = p + luhn_digit(p)
        return n if R.random() < 0.5 else n[:4] + " " + n[4:10] + " " + n[10:]
    p = R.choice("456") + "".join(R.choice("0123456789") for _ in range(14))
    n = p + (luhn_digit(p) if R.random() < 0.7 else str(R.randint(0, 9)))
    sep = R.choice(["", " ", "-"])
    return sep.join(n[i:i + 4] for i in range(0, 16, 4))


def phone():
    d = lambda k: "".join(R.choice("0123456789") for _ in range(k))
    return R.choice([
        "+61 4%s %s %s" % (d(2), d(3), d(3)), "+1 %s %s %s" % (d(3), d(3), d(4)), "+44-%s-%s" % (d(2), d(6)),
        "+%s" % d(11), "(%s) %s-%s" % ("2" + d(2), d(3), d(4)), "%s-%s-%s" % ("4" + d(2), d(3), d(4)),
        "%s.%s.%s" % ("9" + d(2), d(3), d(4)), "(0%s) %s %s" % (R.choice("2378"), d(4), d(4)),
        "04%s %s %s" % (d(2), d(3), d(3)), "04%s%s%s" % (d(2), d(3), d(3)), "(202) 555-01%s" % d(2),
        "+44 20 7946 0%s" % d(3), "%s-%s" % (d(3), d(4))])


def mac():
    sep = R.choice([":", "-"])
    m = sep.join("".join(R.choice("0123456789abcdef") for _ in range(2)) for _ in range(R.choice([6, 6, 6, 5, 7])))
    return m.upper() if R.random() < 0.5 else m


def secretish():
    k = R.choice(["password", "PASSWORD", "pwd", "Passwd", "secret", "client_secret", "api_key", "apikey",
                  "access_token", "auth-token", "secret_access_key", "SecretAccessKey", "account_id", "AWS_ACCOUNT_ID"])
    q = R.choice(["", "\"", "'"])
    if "account" in k.lower():
        v = "".join(R.choice("0123456789") for _ in range(R.choice([12, 12, 11, 13])))
    elif "access_key" in k.lower() or "AccessKey" in k:
        v = "".join(R.choice(AL + "/+") for _ in range(R.choice([40, 40, 39, 41])))
    else:
        v = R.choice(["${DB_PASS}", "{{ vault }}", "changeme", "****", "<secret>", word(R.randint(2, 14), AL + "!#$%&*-_.")])
    return "%s%s%s%s%s%s" % (k, q if R.random() < 0.5 else "", R.choice(["=", " = ", ": ", ":", "\t=\t"]), q, v, q)


def token():
    return R.choice([
        "ghp_" + word(36, AL), "gho_" + word(R.choice([35, 36, 37]), AL), "github_pat_" + word(82, AL + "_"),
        "xoxp-" + word(R.randint(8, 30), AL + "-"), "pk_test_" + word(R.randint(14, 30), AL),
        "eyJ" + word(12, AL + "_-") + ".eyJ" + word(20, AL + "_-") + "." + word(16, AL + "_-"),
        "Bearer " + word(R.randint(18, 40), AL + "._~+/-") + R.choice(["", "=", "=="]),
        "arn:aws:iam::" + "".join(R.choice("0123456789") for _ in range(12)) + ":role/" + word(),
    ])


def url():
    return R.choice(["http", "https"]) + "://" + domain() + R.choice(["", ":8443", ":80"]) + R.choice(
        ["", "/", "/" + word() + "/" + word() + R.choice(["", "?q=" + word(), "#top", ").", "."])])


GENS = [email, domain, ipv4, card, phone, mac, secretish, token, url, lambda: R.choice(TERMS), lambda: word(),
        lambda: word(R.randint(1, 4), "0123456789"), lambda: "v" + ipv4()]


def line():
    out = []
    for _ in range(R.randint(1, 7)):
        out.append(R.choice(GENS)())
        out.append(R.choice(SEPS))
    s = "".join(out).rstrip()
    return s + ("\r" if R.random() < 0.05 else "")


def main(path):
    lines = [line() for _ in range(600)]
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines))  # deliberately no trailing newline


if __name__ == "__main__":
    main(sys.argv[1])
