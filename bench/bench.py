#!/usr/bin/env python3
"""Compares request rate and latency: no engine, tripfuse, ModSecurity.

    bench.py --nginx PREFIX --crs CRS_CHECKOUT

One nginx worker serves a small static file. Same CRS, same settings, blocking
on, paranoia level 1, response bodies not inspected.
"""
import argparse
import json
import subprocess
import tempfile
import time
import urllib.parse
from pathlib import Path

HEAD = ("Host: shop.example\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36\r\n"
        "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.9\r\nAccept-Encoding: gzip, deflate, br\r\n"
        "Referer: https://shop.example/catalog\r\nCookie: session=8f14e45fceea167a5a36dedd4bea2543; theme=dark; lang=en; cart=3\r\n")
item = lambda i: {"id": i, "sku": f"AB-{1000 + i}", "name": f"Blue cotton shirt, size {i}", "price": 19.99, "tags": ["summer", "sale"], "note": "Please leave at the door"}
JSON = json.dumps({"customer": "Nguyen Van An", "email": "an@example.com", "items": [item(i) for i in range(16)]})
FORM = urllib.parse.urlencode({f"field{i}": "The quick brown fox jumps over the lazy dog. " * 5 for i in range(40)})


def post(ctype, body):
    return f"POST /f HTTP/1.1\r\n{HEAD}Content-Type: {ctype}\r\nContent-Length: {len(body)}\r\n\r\n{body}"


CASES = {
    "GET": f"GET /f HTTP/1.1\r\n{HEAD}\r\n",
    "GET, 6 parameters": f"GET /f?q=blue+shirt&page=2&sort=price_asc&brand=acme&min=10&max=250 HTTP/1.1\r\n{HEAD}\r\n",
    f"POST JSON, {len(JSON) / 1000:.1f} kB": post("application/json", JSON),
    f"POST form, {len(FORM) / 1000:.1f} kB": post("application/x-www-form-urlencoded", FORM),
    "GET, SQL injection": f"GET /f?id=1%27%20UNION%20SELECT%20password%20FROM%20users--%20 HTTP/1.1\r\n{HEAD}\r\n",
}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--nginx", type=Path, required=True)
    p.add_argument("--crs", type=Path, required=True)
    p.add_argument("-d", default="4s")
    a = p.parse_args()
    here = Path(__file__).resolve().parent
    folder = tempfile.TemporaryDirectory()
    tmp = Path(folder.name)
    tmp.chmod(0o755)
    subprocess.run(["go", "build", "-o", tmp / "load", here / "load.go"], check=True)
    (tmp / "html").mkdir()
    (tmp / "html/f").write_text("hello\n")
    (tmp / "r.conf").write_text(f'''SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 1048576
SecRule REQUEST_HEADERS:Content-Type "@rx ^application/json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
Include {a.crs.resolve()}/crs-setup.conf.example
Include {a.crs.resolve()}/rules/*.conf
''')
    result = {}
    for engine, (module, conf) in {
        "none": (None, ""), "tripfuse": ("tripfuse", f"tripfuse on; tripfuse_rules_file {tmp}/r.conf;"),
        "ModSecurity": ("modsecurity", f"modsecurity on; modsecurity_rules_file {tmp}/r.conf;"),
    }.items():
        load = f"load_module {a.nginx}/modules/ngx_http_{module}_module.so;" if module else ""
        (tmp / "n.conf").write_text(f'''{load} worker_processes 1; error_log {tmp}/e.log error; pid {tmp}/pid; events {{}}
http {{ access_log off; keepalive_requests 1000000; client_body_buffer_size 128k; client_body_temp_path {tmp}/b;
server {{ listen 127.0.0.1:18090; root {tmp}/html; error_page 405 =200 /f; {conf} }} }}''')
        n = subprocess.Popen([a.nginx / "sbin/nginx", "-p", tmp, "-c", tmp / "n.conf", "-g", "daemon off;"], stderr=subprocess.DEVNULL)
        time.sleep(3)
        try:
            for name, raw in CASES.items():
                (tmp / "req").write_bytes(raw.encode())
                run = lambda c, d: subprocess.run([tmp / "load", "-addr", "127.0.0.1:18090", "-c", str(c), "-d", d, tmp / "req"],
                                                  capture_output=True, text=True, check=True).stdout.split(maxsplit=3)
                run(8, "1s")
                busy, alone = run(16, a.d), run(1, "2s")
                result.setdefault(name, {})[engine] = (int(busy[0]), float(alone[1]), float(busy[2]), busy[3].strip())
            pid = subprocess.run(["pgrep", "-P", str(n.pid)], capture_output=True, text=True).stdout.split()[0]
            rss = next(l for l in Path(f"/proc/{pid}/status").read_text().splitlines() if l.startswith("VmRSS"))
            result.setdefault("Worker memory after the run, MB", {})[engine] = int(rss.split()[1]) // 1024
        finally:
            n.terminate()
            n.wait()
    print("| Request | no engine | tripfuse | ModSecurity |\n|---|---|---|---|")
    for name, row in result.items():
        cell = lambda e: str(row[e]) if isinstance(row[e], int) else f"{row[e][0]:,}/s, {row[e][1]:.2f} ms, {row[e][2]:.2f} ms"
        print(f"| {name} | {cell('none')} | {cell('tripfuse')} | {cell('ModSecurity')} |")
    print("\nRequests per second with 16 connections; median latency with one connection; 99th percentile with 16.\nStatus codes:", {k: {e: v[3] for e, v in r.items()} for k, r in result.items() if isinstance(r["none"], tuple)})


if __name__ == "__main__":
    main()
