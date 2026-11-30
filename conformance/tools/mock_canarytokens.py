#!/usr/bin/env python3
"""A tiny local stand-in for the canarytokens /generate API, so `tadah mint`
can be tested without creating real tokens. Responses follow the shapes in
thinkst/canarytokens (canarytokens/models/*.py); values are deterministic and
deliberately do not look like real credentials.

usage: mock_canarytokens.py --port-file FILE [--log FILE]
Writes the chosen port to FILE once listening. Serves until killed.
"""
import argparse
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

PATH = "/d3aece8093b71007b5ccfedad91ebb11/generate"
STATE = {"n": 0, "log": None}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path != PATH:
            return self.reply(404, {"detail": "Not Found"})
        if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
            return self.reply(422, {"detail": "expected application/json"})
        req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")
        if STATE["log"]:
            with open(STATE["log"], "a") as f:
                f.write(json.dumps(req, sort_keys=True) + "\n")
        kind = req.get("token_type")
        if not req.get("memo"):
            return self.reply(400, {"error": "2", "error_message": "No memo supplied"})
        if not (req.get("email") or req.get("webhook_url")):
            return self.reply(400, {"error": "1", "error_message": "Malformed request, invalid data supplied."})
        STATE["n"] += 1
        n = STATE["n"]
        token = "mocktoken%04d" % n
        resp = {"token": token, "hostname": token + ".canarytokens.invalid",
                "token_url": "http://canarytokens.invalid/static/%s/index.html" % token,
                "auth_token": "mockauth%04d" % n, "email": req.get("email", ""), "webhook_url": "",
                "url_components": None, "error": None, "error_message": None, "token_type": kind}
        if kind == "aws_keys":
            resp.update({"aws_access_key_id": "AKIA-MOCK-%06d" % n, "aws_secret_access_key": "mock-canary-secret-%06d" % n,
                         "region": "us-east-2", "output": "json"})
        elif kind == "smtp":
            resp["unique_email"] = token + "@canarytokens.invalid"
        elif kind not in ("dns", "web"):
            return self.reply(400, {"error": "1", "error_message": "Malformed request, invalid data supplied."})
        self.reply(200, resp)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port-file", required=True)
    ap.add_argument("--log")
    a = ap.parse_args()
    STATE["log"] = a.log
    srv = HTTPServer(("127.0.0.1", 0), Handler)
    with open(a.port_file + ".tmp", "w") as f:
        f.write(str(srv.server_address[1]))
    import os
    os.replace(a.port_file + ".tmp", a.port_file)
    srv.serve_forever()


if __name__ == "__main__":
    main()
