#!/usr/bin/env python3
"""Print a JSON file in a canonical form so executors' JSON can be compared
semantically (key order, whitespace and escaping differ between languages).

usage: jsonnorm.py FILE [--canaries]
  --canaries  drop the volatile "created" timestamp and replace the mock server
              address with SERVER, for comparing canaries.json written by mint.
"""
import json
import re
import sys


def main(argv):
    path = argv[0]
    data = json.load(open(path, encoding="utf-8"))
    if "--canaries" in argv:
        for t in data.get("tokens", []):
            t.pop("created", None)
            for k in ("server", "manage_url"):
                if k in t:
                    t[k] = re.sub(r"^https?://[^/]+", "SERVER", t[k])
    sys.stdout.write(json.dumps(data, indent=1, sort_keys=True, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main(sys.argv[1:])
