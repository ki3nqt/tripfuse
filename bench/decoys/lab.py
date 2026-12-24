#!/usr/bin/env python3
"""Do decoys tell a site more than rules alone? An unmodified scanner against a small shop.

    lab.py --nginx PREFIX --crs CRS_CHECKOUT --nuclei BINARY --templates CHECKOUT [--runs N] [--only DEFENCE,...]

Everything happens on the loopback interface: the script starts itself again in
a network namespace that has nothing else. Needs util-linux and iproute2.
"""
import argparse
import http.server
import json
import os
import random
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
PORT = 8000  # and the two after it
KEY = "real-key-of-the-mobile-app"
USERS = {"mai": "correct-horse", "jo": "battery-staple"}


class Shop(http.server.BaseHTTPRequestHandler):
    """Orders can be read by any customer who changes the number: no rule notices."""
    protocol_version = "HTTP/1.1"

    def answer(self, status, body, ctype="text/html", **headers):
        body = body if isinstance(body, bytes) else body.encode()
        self.send_response(status)
        for k, v in {"Content-Type": ctype, "Content-Length": str(len(body)), **headers}.items():
            self.send_header(k.replace("_", "-"), v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def page(self, title, body="", status=200, **headers):
        self.answer(status, f"<!doctype html><title>{title}</title><h1>{title}</h1>{body}", **headers)

    def user(self):
        m = re.search(r"session=(\w+)", self.headers.get("Cookie") or "")
        return m and m[1] in USERS and m[1]

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == "/":
            return self.page("Shop", '<a href="/products">Products</a> <a href="/login">Log in</a>')
        if path == "/products":
            return self.page("Products", "".join(f'<a href="/product/{i}">Shirt {i}</a> ' for i in range(1, 40)))
        if m := re.fullmatch(r"/product/(\d+)", path):
            return self.page(f"Shirt {m[1]}", f"<p>Price: {int(m[1]) * 3 + 9}.00</p>", 200 if int(m[1]) < 40 else 404)
        if path == "/login":
            return self.page("Log in", '<form method="post"><input name="user"><input name="password" type="password"><button>Log in</button></form>')
        if path == "/robots.txt":
            return self.answer(200, "User-agent: *\nDisallow: /account\n", "text/plain")
        if m := re.fullmatch(r"/orders/(\d+)", path):
            return self.page(f"Order {m[1]}", "<p>1 shirt</p>") if self.user() else self.answer(302, "", Location="/login")
        if path.startswith("/api/"):
            return self.api()
        self.page("Not found", status=404)

    do_HEAD = do_GET

    def api(self):
        sent = self.headers.get("X-Api-Key") or (self.headers.get("Authorization") or "").removeprefix("Bearer ")
        if sent != KEY:
            return self.answer(401, '{"error":"invalid api key"}', "application/json")
        self.answer(200, '{"orders":[1,2,3]}', "application/json")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = dict(urllib.parse.parse_qsl(self.rfile.read(n).decode(errors="replace")))
        if self.path.startswith("/api/"):
            return self.api()
        if self.path == "/login" and USERS.get(form.get("user")) == form.get("password") is not None:
            return self.answer(302, "", Location="/", Set_Cookie=f"session={form['user']}; HttpOnly")
        self.page("Log in", "<p>Wrong name or password</p>", 200 if self.path == "/login" else 404)

    def log_message(self, *a):
        pass


# What an attacker who can read files asks for: refused by the CRS as well.
BAIT = """
SecRule ARGS|REQUEST_URI_RAW "@rx etc/+passwd" "id:100010,phase:1,deny,status:403,msg:'Asks for the list of accounts',t:none,t:urlDecodeUni,t:urlDecodeUni"
"""
TRACK = "tripfuse_tracker zone=t hold=600s;"
FILES = TRACK + " tripfuse_decoy_secret {dir}/secret; tripfuse_decoy_file /.env {here}/env; tripfuse_decoy_file /ops/7f3a/db.yml {here}/db.yml;"
DEFENCES = {
    "rules": "",
    "rules and tracker": TRACK,
    "404 decoys": TRACK + " tripfuse_decoy /.env /.git/config /backup.sql /old/config.yml;",
    "files + refuse": FILES,
    "files + watch": FILES + " tripfuse_decoy_use watch;",
    "files + watch + answers": FILES + " tripfuse_decoy_use watch; tripfuse_decoy_answer 100010 {here}/passwd;",
}


class Site:
    def __init__(self, a, defence):
        for port in range(PORT, PORT + 3):  # or somebody else's server gets the requests
            with socket.socket() as s:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(("127.0.0.1", port))
        self.folder = tempfile.TemporaryDirectory()
        self.dir = d = Path(self.folder.name)
        d.chmod(0o755)
        self.shop = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Shop)
        self.shop.daemon_threads = True
        threading.Thread(target=self.shop.serve_forever, daemon=True).start()
        (d / "secret").write_text(os.urandom(32).hex())
        (d / "rules.conf").write_text(f'''SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 1048576
SecRule REQUEST_HEADERS:Content-Type "@rx ^application/json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
{BAIT}
Include {a.crs.resolve()}/crs-setup.conf.example
Include {a.crs.resolve()}/rules/*.conf
''')
        # A pool of proxies: every request from another of 200 addresses.
        pool = "".join(f"0.5% 198.51.100.{i};" if i < 255 else f"0.5% 203.0.113.{i - 254};" for i in range(56, 255)) + "* 203.0.113.99;"
        (d / "nginx.conf").write_text(f'''
load_module {a.nginx.resolve()}/modules/ngx_http_tripfuse_module.so;
user root root; worker_processes 2; pid {d}/pid; error_log {d}/error.log warn; events {{ worker_connections 2048; }}
http {{
    client_body_temp_path {d}/b; proxy_temp_path {d}/p; fastcgi_temp_path {d}/f; uwsgi_temp_path {d}/u; scgi_temp_path {d}/s;
    tripfuse_tracker_zone t:4m; server_tokens off;
    set_real_ip_from 127.0.0.1; real_ip_header X-Real-IP;
    log_format e escape=none '$tripfuse_event'; access_log {d}/events.log e;
    split_clients $request_id $pool {{ {pool} }}
    upstream shop {{ server 127.0.0.1:{self.shop.server_port}; keepalive 32; }}
    upstream site {{ server 127.0.0.1:{PORT}; keepalive 32; }}
    proxy_http_version 1.1; proxy_set_header Connection ""; proxy_set_header Host $http_host;
    server {{ listen 127.0.0.1:{PORT}; tripfuse on; tripfuse_rules_file {d}/rules.conf; {DEFENCES[defence].format(dir=d, here=HERE)}
              location / {{ proxy_pass http://shop; }} }}
    server {{ listen 127.0.0.1:{PORT + 1}; access_log off; location / {{ proxy_set_header X-Real-IP $pool; proxy_pass http://site; }} }}
    server {{ listen 127.0.0.1:{PORT + 2}; access_log off; location / {{ proxy_set_header X-Real-IP 192.0.2.10; proxy_pass http://site; }} }}
}}''')
        self.nginx = subprocess.Popen([a.nginx / "sbin/nginx", "-p", d, "-c", d / "nginx.conf", "-g", "daemon off;"], stderr=subprocess.DEVNULL)
        for _ in range(100):
            if subprocess.run(["curl", "-s", "-o", "/dev/null", "-H", "X-Real-IP: 203.0.113.250", f"http://127.0.0.1:{PORT}/"]).returncode == 0:
                return
            time.sleep(0.05)
        self.nginx.kill()
        sys.exit("nginx did not start")

    def events(self):
        time.sleep(0.2)
        return [e for e in map(json.loads, (self.dir / "events.log").read_text(errors="replace").splitlines()) if e["client"] != "203.0.113.250"]

    def close(self):
        self.nginx.terminate()
        self.nginx.wait(20)
        self.shop.shutdown()
        self.shop.server_close()
        self.folder.cleanup()


def curl(ip, path, *args, port=None):
    out = subprocess.run(["curl", "-s", "-m", "10", "-w", "\n%{http_code}", "-H", f"X-Real-IP: {ip}", *args, f"http://127.0.0.1:{port or PORT}{path}"], capture_output=True, text=True, errors="replace").stdout
    body, _, status = out.rpartition("\n")
    return int(status), body


def scan(a, site, port):
    """The scanner as published, without its update check and callbacks."""
    out = site.dir / "found.jsonl"
    home = Path(tempfile.gettempdir()) / "lab-nuclei-home"
    home.mkdir(exist_ok=True)
    command = [a.nuclei, "-u", f"http://127.0.0.1:{port}", "-no-stdin", "-duc", "-ni", "-silent", "-nc", "-rl", "400", "-c", "40", "-nmhe", "-timeout", "5", "-retries", "0", "-jle", out]
    for t in a.what.split(","):
        command += ["-tags", t[1:]] if t[0] == "@" else ["-t", a.templates / t]
    if "@" in a.what:
        command += ["-t", a.templates / "http"]
    subprocess.run(command, env={**os.environ, "HOME": str(home)}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=600)
    return [json.loads(line) for line in out.read_text(errors="replace").splitlines()] if out.exists() else []


def harvest(found):
    """Values of settings that look like credentials, from what the scanner reports."""
    keys = []
    for f in found:
        for name, value in re.findall(r"(?m)^\s*(\w*(?:PASSWORD|SECRET|TOKEN|KEY)\w*)\s*[=:]\s*(\S{16,})\s*$", (f.get("response") or "").replace("\r", ""), re.I):
            if (name, value) not in keys:
                keys.append((name, value))
    return keys


def shoppers(n, out):
    """Customers during the scan, each with an address: some mistype, some have an old bookmark or an expired key."""
    rnd = random.Random()
    for i in range(n):
        ip, refused = f"100.64.{i // 250}.{i % 250 + 1}", 0
        paths = ["/", "/products", "/favicon.ico"] + [f"/product/{rnd.randrange(1, 45)}" for _ in range(rnd.randrange(1, 12))]
        if rnd.random() < 0.3:
            paths += ["/robots.txt", "/prodcuts", "/old/catalog.html"]
        asks = [(p, ()) for p in paths]
        if rnd.random() < 0.5:
            asks += [("/login", ("-d", "user=mai&password=" + p)) for p in ("corect-horse", "correct-horse")] + [("/orders/1", ("-H", "Cookie: session=mai"))]
        if rnd.random() < 0.2:
            asks += [("/api/orders", ("-H", "X-Api-Key: expired-" + "k" * 32))] * 5
        for path, args in asks:
            refused += curl(ip, path, *args)[0] == 403
        out.append((ip, len(asks), refused))


def one(a, defence, port):
    site = Site(a, defence)
    try:
        customers = []
        shopping = threading.Thread(target=shoppers, args=(60, customers))
        shopping.start()
        start = time.time()
        found = scan(a, site, port)
        took = time.time() - start
        shopping.join()
        everything = site.events()
        events = [e for e in everything if not e["client"].startswith("100.64.")]
        alarm = next((i for i, e in enumerate(events) if e.get("reason") in ("held", "decoy", "decoy_credential")), None)
        r = {"defence": defence, "use": a.use, "addresses": "one" if port == PORT + 2 else "200", "requests": len(events), "seconds": round(took),
             "customers": len(customers), "customer_requests": sum(c[1] for c in customers), "customers_refused": sum(c[2] > 0 for c in customers),
             "customers_suspected": len({e["client"] for e in everything if e["client"].startswith("100.64.") and (e.get("watched") or e.get("reason"))}),
             "findings": len(found),
             "found": sorted({f["template-id"] for f in found}),
             "answered": sum(e["action"] == "answered" for e in events), "status": {str(s): sum(e["status"] == s for e in events) for s in sorted({e["status"] for e in events})},
             "rule": sum(e.get("reason") == "rule" for e in events), "addresses_with_a_rule": len({e["client"] for e in events if e.get("reason") == "rule"}),
             "held_addresses": len({e["client"] for e in events if e.get("reason") == "held"}), "requests_before_decoy_or_hold": alarm,
             "requests_before_rule": next((i for i, e in enumerate(events) if e.get("reason") == "rule"), None),
             "decoy": sum(e.get("reason") == "decoy" for e in events)}
        keys = harvest(found)
        r["credentials"] = len(keys)
        # Used later, from addresses that did not scan. A careful attacker first
        # sends a value that is wrong for certain, and moves on when the answers differ.
        r["told_apart"], r["addresses_used"] = 0, 1 if keys else 0
        for _, value in keys:
            ip = f"192.0.2.{76 + r['addresses_used']}"
            wrong, right = (curl(ip, "/login", "-d", f"user=admin&password={v}") if a.use == "login" else
                            curl(ip, "/api/orders", "-H", f"X-Api-Key: {v}") for v in ("x" * len(value), value))
            if wrong != right:
                r["told_apart"] += 1
                r["addresses_used"] += 1
        ip = f"192.0.2.{76 + max(r['addresses_used'], 1)}"
        later = site.events()[len(everything):]
        named = [e for e in later if e.get("planted")]
        r["use_noticed"] = len(named)
        readers = {(e["client"]) for e in events if e.get("reason") == "decoy" and e["status"] == 200}
        r["readers"], r["readers_named"] = len(readers), len({f["client"] for e in named for f in e["fetched_by"]})
        # Somebody else behind the first address that used a credential.
        r["neighbour"] = curl("192.0.2.77", "/products")[0] if keys else None
        # The hole in the shop, afterwards, with an ordinary account.
        r["other_peoples_order"] = curl(ip, "/orders/2", "-H", "Cookie: session=mai")[0]
        last = site.events()[-1]
        r["order_seen_as_attackers"] = last["path"] == "/orders/2" and bool(last.get("watched") or last.get("reason") == "held")
        return r
    finally:
        site.close()


def main():
    p = argparse.ArgumentParser()
    for name in ("nginx", "crs", "nuclei", "templates"):
        p.add_argument("--" + name, type=lambda s: Path(s).resolve(), required=True)
    p.add_argument("--runs", type=int, default=1)
    p.add_argument("--only", default=",".join(DEFENCES))
    p.add_argument("--what", default="http/exposures")
    p.add_argument("--addresses", default="one,200")
    p.add_argument("--use", choices=("api", "login"), default="api", help="where the credentials are tried")
    a = p.parse_args()
    if "LAB_ALONE" not in os.environ:
        os.environ["LAB_ALONE"] = "1"
        os.execvp("unshare", ["unshare", "-rn", "sh", "-c", 'ip link set lo up && exec "$0" "$@"', sys.executable, __file__, *sys.argv[1:]])
    if subprocess.run(["ip", "-o", "link"], capture_output=True, text=True).stdout.count("\n") != 1:
        sys.exit("there is more than the loopback interface")
    todo = [(d, port) for d in a.only.split(",") for name, port in (("one", PORT + 2), ("200", PORT + 1)) if name in a.addresses.split(",")] * a.runs
    random.shuffle(todo)
    for defence, port in todo:
        print(json.dumps(one(a, defence, port)), flush=True)


if __name__ == "__main__":
    main()
