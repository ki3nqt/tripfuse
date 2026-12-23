#!/usr/bin/env python3
"""Runs the official OWASP CRS regression tests against tripfuse or ModSecurity.

    run.py --nginx PREFIX --crs CRS_CHECKOUT [--engine tripfuse|modsecurity] [--rule 942100]

Requests are built the way go-ftw builds them (ftwhttp/request.go). The CRS
nginx overrides apply to both engines, since most describe nginx itself; the
few that describe libmodsecurity instead are left out for tripfuse.
"""
import argparse
import base64
import collections
import json
import re
import socket
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
PORT, BACKEND = 18080, 18081

SETUP = r'''
SecRuleEngine DetectionOnly
SecRequestBodyAccess On
SecRequestBodyLimit 13107200
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain text/html text/xml application/json
SecResponseBodyLimit 1048576
SecRule REQUEST_HEADERS:Content-Type "@rx ^(?:application(?:/soap\+|/)|text/)xml" "id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQUEST_HEADERS:Content-Type "@rx ^application/(?:[a-z0-9.-]+[+])?json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_HEADERS:X-Ftw-Marker "@rx ^(.*)$" "id:999999,phase:1,pass,log,capture,msg:'ftw-marker %{TX.1}',ctl:ruleRemoveById=1-999998"
Include {crs}/crs-setup.conf.example
SecAction "id:900005,phase:1,nolog,pass,setvar:tx.blocking_paranoia_level=4,setvar:tx.detection_paranoia_level=4,setvar:tx.crs_validate_utf8_encoding=1,setvar:tx.arg_length=400,setvar:tx.total_arg_length=6400,setvar:tx.max_file_size=64100,setvar:tx.combined_file_sizes=65535"
Include {crs}/tests/regression/plugins/crs-test-plugin-before.conf
Include {crs}/rules/*.conf
'''

NGINX = '''
load_module modules/ngx_http_{module}_module.so;
daemon off; master_process off; worker_processes 1;
error_log {logs}/error.log info; pid {logs}/nginx.pid;
events {{ worker_connections 512; }}
http {{
    access_log off; client_max_body_size 20m;
    client_body_temp_path {logs}/body; proxy_temp_path {logs}/proxy; fastcgi_temp_path {logs}/f; uwsgi_temp_path {logs}/u; scgi_temp_path {logs}/s;
    server {{
        listen 127.0.0.1:{port};
        location / {{
            {directives}
            proxy_pass http://127.0.0.1:{backend};
        }}
    }}
}}
'''


# Overrides that lower the expectation because of libmodsecurity, not nginx.
MODSECURITY_ONLY = {"920100-16", "980170-1", "980170-2"}


def template(text):
    """The one template function the tests use: {{ "x" | repeat 3 }}."""
    return re.sub(r'\{\{\s*"((?:[^"\\]|\\.)*)"\s*\|\s*repeat\s+(\d+)\s*\}\}',
                  lambda m: json.loads(f'"{m[1]}"') * int(m[2]), text)


def encode_form(data):
    """go-ftw escapes form data that unescaping would not change."""
    try:
        if urllib.parse.unquote_to_bytes(data.replace(b"+", b" ")) != data or re.search(rb"%(?![0-9a-fA-F]{2})", data):
            return data
    except ValueError:
        return data
    quote = lambda b: urllib.parse.quote_plus(b, safe="-_.~").encode()
    out = []
    for token in data.split(b"&"):
        key, eq, value = token.partition(b"=")
        out.append(quote(key) + eq + quote(value))
    return b"&".join(out)


def build(i):
    if i.get("encoded_request"):
        return base64.b64decode(i["encoded_request"])
    auto = i.get("autocomplete_headers", True)
    headers = [(k, str(v)) for k, v in (i.get("headers") or {}).items()]
    has = lambda n: any(k.lower() == n for k, _ in headers)
    value = lambda n: next((v for k, v in headers if k.lower() == n), "")
    data = template(str(i.get("data") or "")).encode("utf-8", "surrogateescape")
    method = i.get("method", "GET")
    if data and auto:
        if not has("content-type"):
            headers.append(("Content-Type", "application/x-www-form-urlencoded"))
        if value("content-type").lower() == "application/x-www-form-urlencoded":
            data = encode_form(data)
    if "multipart/form-data;" in value("content-type"):
        data = data.replace(b"\n", b"\r\n")
    if auto:
        if not has("connection"):
            headers.append(("Connection", "close"))
        if not has("content-length") and (data or method in ("POST", "PUT", "PATCH", "DELETE")):
            headers.append(("Content-Length", str(len(data))))
    head = f"{method} {template(i.get('uri', '/'))} {i.get('version', 'HTTP/1.1')}\r\n"
    head += "".join(f"{k}: {v}\r\n" for k, v in headers) + "\r\n"
    return head.encode("utf-8", "surrogateescape") + data


def send(raw, timeout=3):
    with socket.create_connection(("127.0.0.1", PORT), 5) as s:
        s.settimeout(timeout)
        out = b""
        try:
            s.sendall(raw)
            while True:
                part = s.recv(65536)
                if not part:
                    break
                out += part
                m = re.match(rb"HTTP/1\.\d (\d+).*?\r\n\r\n", out, re.S)
                if m and int(m[1]) >= 200:
                    n = re.search(rb"(?i)\r\ncontent-length: (\d+)", m[0])
                    if n and len(out) >= m.end() + int(n[1]):
                        break
        except (TimeoutError, ConnectionError):
            pass
    m = re.match(rb"HTTP/\d\.\d (\d+)", out)
    return int(m[1]) if m else None


class Log:
    def __init__(self, path):
        self.file, self.n = open(path, "rb"), 0

    def take(self):
        """Everything logged since the last call, using a marker request."""
        self.n += 1
        mark = f"ftw-marker m{self.n}x".encode()
        send(f"GET / HTTP/1.1\r\nHost: localhost\r\nX-Ftw-Marker: m{self.n}x\r\nConnection: close\r\n\r\n".encode())
        text, end = b"", time.time() + 5
        while mark not in text and time.time() < end:
            more = self.file.read()
            text += more
            if not more:
                time.sleep(0.0005)
        return text.split(mark)[0]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--nginx", required=True, type=Path)
    p.add_argument("--crs", required=True, type=Path)
    p.add_argument("--engine", default="tripfuse", choices=("tripfuse", "modsecurity"))
    p.add_argument("--rule")
    p.add_argument("--json", type=Path, help="write results here")
    p.add_argument("--expected", type=Path, help="file with known failures; anything else fails the run")
    p.add_argument("-v", action="store_true")
    a = p.parse_args()

    logs = a.nginx / f"crs-{a.engine}"
    logs.mkdir(exist_ok=True)
    (logs / "error.log").write_text("")
    rules = logs / "rules.conf"
    rules.write_text(SETUP.replace("{crs}", str(a.crs.resolve())))
    directives = (f"tripfuse detect; tripfuse_rules_file {rules};" if a.engine == "tripfuse"
                  else f"modsecurity on; modsecurity_rules_file {rules};")
    conf = logs / "nginx.conf"
    conf.write_text(NGINX.format(module="tripfuse" if a.engine == "tripfuse" else "modsecurity",
                                 logs=logs, port=PORT, backend=BACKEND, directives=directives))
    backend = subprocess.Popen([sys.executable, HERE / "backend.py", str(BACKEND)])
    nginx = subprocess.Popen([a.nginx / "sbin/nginx", "-p", a.nginx, "-c", conf])
    try:
        for _ in range(100):
            time.sleep(0.1)
            try:
                socket.create_connection(("127.0.0.1", PORT), 1).close()
                socket.create_connection(("127.0.0.1", BACKEND), 1).close()
                break
            except OSError:
                if nginx.poll() is not None:
                    sys.exit("nginx did not start: " + (logs / "error.log").read_text()[-2000:])
        return run(a, logs, nginx)
    finally:
        nginx.terminate()
        backend.terminate()


def run(a, logs, nginx):
    overrides = {}
    for o in yaml.safe_load((a.crs / "tests/regression/nginx-overrides.yaml").read_text())["test_overrides"]:
        for t in o["test_ids"]:
            name = f"{o['rule_id']}-{t}"
            if a.engine == "modsecurity" or name not in MODSECURITY_ONLY:
                overrides[name] = o.get("output")
    log, results = Log(logs / "error.log"), {}
    log.take()
    for path in sorted((a.crs / "tests/regression/tests").rglob("*.yaml")):
        for doc in yaml.safe_load_all(path.read_text()):
            if not doc or (a.rule and str(doc["rule_id"]) != a.rule):
                continue
            for t in doc["tests"]:
                name = f"{doc['rule_id']}-{t['test_id']}"
                why = []
                for stage in t["stages"]:
                    out = dict(stage["output"])
                    if name in overrides:
                        out = overrides[name] or {}  # none given: nginx drops the header
                    status = send(build(stage["input"]))
                    text = log.take()
                    ids = {int(x) for x in re.findall(rb'\[id "(\d+)"\]', text)}
                    want = out.get("log") or {}
                    why += [f"missing {i}" for i in want.get("expect_ids", []) if i not in ids]
                    why += [f"unexpected {i}" for i in want.get("no_expect_ids", []) if i in ids]
                    if "match_regex" in want and not re.search(want["match_regex"].encode(), text):
                        why.append("no log match " + want["match_regex"][:60])
                    if "no_match_regex" in want and re.search(want["no_match_regex"].encode(), text):
                        why.append("log match " + want["no_match_regex"][:60])
                    if "status" in out and status != out["status"]:
                        why.append(f"status {status}, not {out['status']}")
                    if out.get("expect_error") and status is not None:
                        why.append("expected an error")
                    if nginx.poll() is not None:
                        sys.exit(f"nginx died during {name}")
                results[name] = why
                if a.v and why:
                    print(name, why, build(t["stages"][0]["input"])[-300:])
    failed = {k: v for k, v in results.items() if v}
    print(f"{a.engine}: {len(results) - len(failed)} of {len(results)} tests pass")
    if a.json:
        a.json.write_text(json.dumps(failed, indent=1))
    groups = collections.Counter(k.split("-")[0] for k in failed)
    if groups:
        print("failures by rule:", dict(groups.most_common(40)))
    if a.expected:
        known = {l.split()[0] for l in a.expected.read_text().splitlines() if l and l[0] != "#"}
        new, fixed = sorted(set(failed) - known), sorted(known & set(results) - set(failed))
        print("new failures:", new, "\nno longer failing:", fixed)
        return 1 if new else 0
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
