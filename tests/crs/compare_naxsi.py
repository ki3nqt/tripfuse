#!/usr/bin/env python3
"""Sends CRS test payloads to real NAXSI and to tripfuse with the same NAXSI
core rules, and compares who blocks.

    compare_naxsi.py --nginx PREFIX --naxsi NAXSI_CHECKOUT --crs CRS_CHECKOUT
"""
import argparse
import collections
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

import yaml

import run as crs

CHECKS = "".join(f'CheckRule "${n} >= {v}" BLOCK;\n' for n, v in (("SQL", 8), ("RFI", 8), ("TRAVERSAL", 5), ("UPLOAD", 5), ("XSS", 8), ("EVADE", 8), ("UWA", 8)))
WHITELIST = 'BasicRule wl:1000,1008,1010,1011 "mz:$ARGS_VAR:q";\nBasicRule wl:0 "mz:$URL:/free|ARGS";\nBasicRule wl:-1015 "mz:$BODY_VAR:note";\nBasicRule wl:1015 "mz:$HEADERS_VAR:cookie";\n'


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--nginx", type=Path, required=True)
    p.add_argument("--naxsi", type=Path, required=True)
    p.add_argument("--crs", type=Path, required=True)
    p.add_argument("--max-different", type=int, default=0)
    a = p.parse_args()
    folder = tempfile.TemporaryDirectory()
    tmp = Path(folder.name)
    tmp.chmod(0o755)
    core = a.naxsi.resolve() / "naxsi_rules/naxsi_core.rules"
    (tmp / "ours.conf").write_text(f"SecRuleEngine On\nSecRequestBodyAccess On\nInclude {core}\n{WHITELIST}{CHECKS}")
    (tmp / "loc.conf").write_text(f'SecRulesEnabled; DeniedUrl "/denied";\n{WHITELIST}{CHECKS}')
    (tmp / "html/denied").mkdir(parents=True)
    (tmp / "n.conf").write_text(f'''load_module {a.nginx}/modules/ngx_http_naxsi_module.so; load_module {a.nginx}/modules/ngx_http_tripfuse_module.so;
worker_processes 1; error_log {tmp}/e.log; pid {tmp}/pid; events {{}}
http {{ access_log off; client_body_temp_path {tmp}/b; proxy_temp_path {tmp}/p; include {core}; client_body_buffer_size 1m; client_max_body_size 1m;
server {{ listen 127.0.0.1:18090; location / {{ include {tmp}/loc.conf; proxy_pass http://127.0.0.1:18092; }} location = /denied {{ return 403; }} }}
server {{ listen 127.0.0.1:18091; location / {{ tripfuse on; tripfuse_rules_file {tmp}/ours.conf; proxy_pass http://127.0.0.1:18092; }} }}
server {{ listen 127.0.0.1:18092; location / {{ return 200; }} }} }}''')
    n = subprocess.Popen([a.nginx / "sbin/nginx", "-p", tmp, "-c", tmp / "n.conf", "-g", "daemon off;"])
    time.sleep(1.5)
    payloads = set("plain hello+world a,b x=1&y=2 it's select 0x41 (a) <b> http://a.example/ ../../etc 100% %00 a;b;c \"\" ''".split())
    for path in (a.crs / "tests/regression/tests").rglob("*.yaml"):
        for doc in yaml.safe_load_all(path.read_text()):
            for t in (doc or {}).get("tests", []):
                i = t["stages"][0]["input"]
                query = str(i.get("uri", "")).partition("?")[2]
                for text in (urllib.parse.unquote_plus(query.partition("=")[2]), str(i.get("data") or "").partition("=")[2]):
                    if text and "{{" not in text and len(text) < 3000:
                        payloads.add(text)
    result = collections.Counter()
    shown = 0
    try:
        for text in sorted(payloads):
            q = urllib.parse.quote(text, safe="")
            head = "Host: x\r\nUser-Agent: t\r\nConnection: close\r\n"
            form = "Content-Type: application/x-www-form-urlencoded\r\n"
            for kind, raw in {
                "query": f"GET /?a={q} HTTP/1.1\r\n{head}\r\n", "query, whitelisted name": f"GET /?q={q} HTTP/1.1\r\n{head}\r\n",
                "query, whitelisted URL": f"GET /free?a={q} HTTP/1.1\r\n{head}\r\n",
                "form": f"POST / HTTP/1.1\r\n{head}{form}Content-Length: {len(q) + 2}\r\n\r\na={q}",
                "form, whitelisted name": f"POST / HTTP/1.1\r\n{head}{form}Content-Length: {len(q) + 5}\r\n\r\nnote={q}",
            }.items():
                status = []
                for crs.PORT in (18090, 18091):
                    status.append(crs.send(raw.encode("utf-8", "surrogateescape")))
                same = (status[0] == 403) == (status[1] == 403)
                result[kind, "same" if same else "differ"] += 1
                result[kind, "blocked"] += status[0] == 403
                if not same and shown < 40:
                    shown += 1
                    print(f"{kind}: naxsi {status[0]}, tripfuse {status[1]}: {text[:150]!r}")
    finally:
        n.terminate()
        n.wait()
    kinds = sorted({k for k, _ in result})
    for k in kinds:
        print(f"{k}: {result[k, 'same']} same, {result[k, 'differ']} differ ({result[k, 'blocked']} blocked by NAXSI)")
    return 1 if sum(result[k, "differ"] for k in kinds) > a.max_different else 0


if __name__ == "__main__":
    sys.exit(main())
