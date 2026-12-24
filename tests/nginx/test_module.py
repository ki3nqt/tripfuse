#!/usr/bin/env python3
"""End-to-end tests of the module inside a real nginx.

    NGINX_PREFIX=/path/to/nginx python3 -m unittest -v tests/nginx/test_module.py

Needs `openssl` on PATH or in OPENSSL. The post-quantum test is skipped if it
is older than 3.5.
"""
import base64
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PREFIX = Path(os.environ["NGINX_PREFIX"])
OPENSSL = os.environ.get("OPENSSL", "openssl")
BASE = '''SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 100000
SecRule REQUEST_HEADERS:Content-Type "@rx ^application/json" "id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQBODY_ERROR "!@eq 0" "id:2,phase:2,deny,status:400,msg:'bad body'"
SecRule ARGS "@contains attack" "id:10,phase:2,deny,status:403,msg:'attack'"
SecRule REQUEST_URI "@contains goaway" "id:11,phase:1,drop"
SecRule REQUEST_URI "@contains moved" "id:12,phase:1,redirect:https://example.com/x"
'''


class Backend(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen = []

    def do_GET(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        Backend.seen.append((self.path, body))
        out = b"ok"
        if self.path.startswith("/leak"):
            out = b"x" * 5000 + b"SECRET-TOKEN" + b"y" * 5000
        elif self.path.startswith("/big"):
            out = b"z" * 3_000_000
        elif self.path.startswith("/len"):
            out = str(len(body)).encode() + b" " + hashlib.sha256(body).hexdigest().encode()
        self.send_response(404 if self.path.startswith("/missing") else 200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(out)

    do_POST = do_HEAD = do_PUT = do_GET

    def log_message(self, *_):
        pass


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.backend = ThreadingHTTPServer(("127.0.0.1", 0), Backend)
        threading.Thread(target=cls.backend.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.backend.shutdown()
        cls.backend.server_close()

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.dir.chmod(0o755)
        self.addCleanup(shutil.rmtree, self.dir, True)
        Backend.seen.clear()

    def start(self, server="", http="", rules=BASE, location="tripfuse on; tripfuse_rules_file rules.conf;", listen="", workers=2, check=True):
        self.port, self.tls = free_port(), free_port()
        (self.dir / "rules.conf").write_text(rules)
        (self.dir / "html").mkdir(exist_ok=True)
        (self.dir / "nginx.conf").write_text(f'''
load_module {PREFIX}/modules/ngx_http_tripfuse_module.so;
worker_processes {workers}; pid {self.dir}/pid; error_log {self.dir}/error.log info;
events {{ worker_connections 256; }}
http {{
    log_format w '$status $tripfuse_action $tripfuse_rule $tripfuse_agent $tripfuse_pqc';
    access_log {self.dir}/access.log w;
    client_max_body_size 50m;
    client_body_temp_path {self.dir}/b; proxy_temp_path {self.dir}/p; fastcgi_temp_path {self.dir}/f; uwsgi_temp_path {self.dir}/u; scgi_temp_path {self.dir}/s;
    {http}
    server {{
        listen 127.0.0.1:{self.port};
        {listen.replace("TLS", f"127.0.0.1:{self.tls}")}
        {server}
        location / {{ {location} proxy_pass http://127.0.0.1:{self.backend.server_port}; }}
    }}
}}''')
        command = [str(PREFIX / "sbin/nginx"), "-p", str(self.dir), "-c", str(self.dir / "nginx.conf")]
        if not check:
            return subprocess.run([*command, "-t"], capture_output=True, text=True)
        self.nginx = subprocess.Popen([*command, "-g", "daemon off;"], stderr=subprocess.PIPE, text=True)
        self.addCleanup(self.stop)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", self.port), 1).close()
                return
            except OSError:
                if self.nginx.poll() is not None:
                    self.fail(self.nginx.stderr.read())
                time.sleep(0.05)
        self.fail("nginx did not start")

    def stop(self):
        self.nginx.terminate()
        self.nginx.wait(20)
        self.nginx.stderr.close()
        log = self.log()
        for bad in ("exited on signal", "[alert]", "[emerg]", "internal error"):
            if bad in log:
                self.fail(f"{bad} in the log: " + "\n".join(l for l in log.splitlines() if bad in l)[:2000])

    def log(self, name="error.log"):
        # Log lines follow the response, so give the worker a moment.
        time.sleep(float(os.environ.get("LOG_DELAY", "0.1")))
        return (self.dir / name).read_text(errors="replace")

    def curl(self, path="/", *args, code=True):
        out = subprocess.run(["curl", "-s", "-m", "20", "-g", "--path-as-is", *(["-o", str(self.dir / "out"), "-w", "%{http_code}"] if code else []),
                              *args, path if "://" in path else f"http://127.0.0.1:{self.port}{path}"], capture_output=True)
        return out.stdout.decode(errors="replace")

    def body(self):
        return (self.dir / "out").read_bytes()


class Requests(Base):
    def test_actions(self):
        self.start()
        self.assertEqual(self.curl("/?a=fine"), "200")
        self.assertEqual(self.curl("/?a=attack"), "403")
        self.assertEqual(self.curl("/goaway"), "000")
        self.assertIn("location: https://example.com/x", self.curl("/moved", "-i", code=False).lower())
        self.assertEqual([s[0] for s in Backend.seen], ["/?a=fine"])
        self.assertIn("403 blocked 10", self.log("access.log"))
        self.assertIn('Access denied. [phase "2"] [id "10"]', self.log())

    def test_detect_only_never_blocks(self):
        self.start(location="tripfuse detect; tripfuse_rules_file rules.conf;")
        self.assertEqual(self.curl("/?a=attack"), "200")
        self.assertEqual(self.curl("/goaway"), "200")
        self.assertIn("200 detected 10", self.log("access.log"))

    def raw(self, data):
        with socket.create_connection(("127.0.0.1", self.port), 10) as s:
            s.sendall(data)
            out = b""
            while part := s.recv(65536):
                out += part
        return out

    def test_absolute_uri_without_a_path(self):
        """nginx passes `?a=1` on for `GET http://host?a=1`."""
        self.start()
        for uri in ("http://x?a=attack", "http://x?a=://attack/", "http://x?://&a=attack", "http://x/?a=://attack/", "/?a=://attack/"):
            out = self.raw(f"GET {uri} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
            self.assertIn(b" 403 ", out[:20], uri)
        self.assertEqual(Backend.seen, [])

    def test_multipart_that_applications_read_differently(self):
        self.start(rules=BASE + 'SecRule MULTIPART_STRICT_ERROR "!@eq 0" "id:3,phase:2,deny,status:400"\n')
        file = b'--x\r\nContent-Disposition: form-data; name="f"; filename="a"\r\n\r\n'
        field = b'\r\nContent-Disposition: form-data; name="q"\r\n\r\nattack\r\n--x--\r\n'
        for kind, body, want in [
            ("x", file + b"attack\r\n--x--\r\n", b"200"),
            ("x", file + b"z\r--x" + field, b"400"),
            ("x", file + b"z\r\n--xzz" + field, b"400"),
            ("x", file.replace(b'"a"', b'""') + b"attack\r\n--x--\r\n", b"403"),
            (' "x"', b"--x" + field, b"400"),
            ("x,y", b"--x,y" + field.replace(b"--x", b"--x,y"), b"400"),
        ]:
            out = self.raw(b"POST / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Type: multipart/form-data; boundary=%s\r\nContent-Length: %d\r\n\r\n" % (kind.encode(), len(body)) + body)
            self.assertEqual(out[9:12], want, body)

    def test_variables_about_the_connection(self):
        self.start(rules=BASE + 'SecRule REQUEST_URI "@streq /port" "id:20,phase:1,deny,status:418,chain"\nSecRule SERVER_PORT "@streq %{REQUEST_HEADERS.X-Port}" "chain"\nSecRule REMOTE_PORT "@gt 0"\n')
        self.assertEqual(self.curl("/port", "-H", f"X-Port: {self.port}"), "418")
        self.assertEqual(self.curl("/port", "-H", "X-Port: 1"), "200")

    def test_two_content_types(self):
        self.start()
        self.assertEqual(self.curl("/", "-H", "Content-Type: application/x-www-form-urlencoded", "-H", "Content-Type: text/plain", "-d", "a=attack"), "400")

    def test_bodies(self):
        self.start()
        self.assertEqual(self.curl("/", "-d", "a=1&b=att%61ck"), "403")
        self.assertEqual(self.curl("/", "-F", "a=attack"), "403")
        self.assertEqual(self.curl("/", "-H", "Content-Type: application/json", "-d", '{"a":["att\\u0061ck"]}'), "403")
        self.assertEqual(self.curl("/", "-H", "Content-Type: application/json", "-d", '{"a":'), "400")
        self.assertEqual(self.curl("/", "-H", "Transfer-Encoding: chunked", "-d", "a=attack"), "403")
        (self.dir / "data").write_text("a=" + "b" * 200_000)
        self.assertEqual(self.curl("/", "-d", f"@{self.dir}/data"), "413")
        self.assertEqual(Backend.seen, [])

    def test_body_reaches_the_application_unchanged(self):
        self.start(rules=BASE.replace("100000", "9000000"))
        for size in (0, 1, 1000, 16_384, 70_000, 5_000_000):
            data = os.urandom(size).hex()[:size].encode()
            (self.dir / "data").write_bytes(data)
            for extra in ([], ["-H", "Transfer-Encoding: chunked"]):
                self.assertEqual(self.curl("/len", "--data-binary", f"@{self.dir}/data", "-H", "Content-Type: text/plain", *extra), "200")
                self.assertEqual(self.body().decode(), f"{size} {hashlib.sha256(data).hexdigest()}")

    def test_body_sent_slowly_in_pieces(self):
        self.start()
        for body, want in ((b"a=12345678", b"200"), (b"a=attack!!", b"403")):
            with socket.create_connection(("127.0.0.1", self.port)) as s:
                s.sendall(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nConnection: close\r\nContent-Length: 10\r\n\r\n")
                for i in range(len(body)):
                    time.sleep(0.01)
                    s.sendall(body[i:i + 1])
                self.assertIn(want, s.recv(4096).split(b"\r\n")[0])

    def test_client_leaves_in_the_middle_of_a_body(self):
        self.start()
        for _ in range(30):
            s = socket.create_connection(("127.0.0.1", self.port))
            s.sendall(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\nabc")
            s.close()
        self.assertEqual(self.curl("/"), "200")

    def test_bodies_nginx_itself_refuses(self):
        """nginx fails while the module reads the body: at once, and later on."""
        self.start(rules=BASE.replace("100000", "90000000"), server="client_max_body_size 1000;")
        head = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n"
        for body, want in ((b"zz\r\n", b"400"), (b"7d0\r\n" + b"a" * 2000 + b"\r\n0\r\n\r\n", b"413")):
            for pause in (0, 0.1):
                for _ in range(10):
                    with socket.create_connection(("127.0.0.1", self.port)) as s:
                        s.sendall(head if pause else head + body)
                        if pause:
                            time.sleep(pause)
                            s.sendall(body)
                        s.settimeout(5)
                        self.assertIn(want, s.recv(4096).split(b"\r\n")[0])
        self.assertEqual(self.curl("/"), "200")

    def test_no_connection_is_left_behind(self):
        """nginx refuses the rest of a body that the module is waiting for."""
        self.start(rules=BASE.replace("100000", "90000000"), server="client_max_body_size 1000;", workers=1)
        worker = subprocess.run(["pgrep", "-P", str(self.nginx.pid)], capture_output=True, text=True).stdout.split()[0]
        count = lambda: sum(os.readlink(f).startswith("socket:") for f in Path(f"/proc/{worker}/fd").iterdir())
        self.assertEqual(self.curl("/"), "200")
        time.sleep(0.2)
        before = count()
        head = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n3\r\na=1\r\n"
        for rest in (b"zz\r\n", b"7d0\r\n" + b"a" * 2000 + b"\r\n0\r\n\r\n", b""):
            for _ in range(5):
                with socket.create_connection(("127.0.0.1", self.port)) as s:
                    s.sendall(head)
                    time.sleep(0.05)
                    s.sendall(rest)
                    if rest:
                        s.settimeout(5)
                        self.assertIn(s.recv(4096).split()[1], (b"400", b"413"))
        time.sleep(0.5)
        self.assertLessEqual(count(), before)

    def test_keepalive_mixes_blocked_and_passed(self):
        self.start()
        u = f"http://127.0.0.1:{self.port}"
        out = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code},", u + "/?a=1", "-o", "/dev/null", u + "/?a=attack",
                              "-o", "/dev/null", u + "/?a=2"], capture_output=True, text=True).stdout
        self.assertEqual(out, "200,403,200,")

    def test_error_page_and_internal_redirect(self):
        self.start(server="error_page 403 /denied.html; location = /denied.html { return 200 'custom'; } location /try { tripfuse on; tripfuse_rules_file rules.conf; try_files /nope /missing-too @app; } location @app { return 201; }")
        self.assertEqual((self.curl("/?a=attack"), self.body()), ("403", b"custom"))
        self.assertEqual(self.curl("/try?a=attack"), "403")
        self.assertEqual(self.curl("/try?a=b"), "201")

    LOCAL = "tripfuse on; tripfuse_rules_file rules.conf;"

    def test_satisfy_any_does_not_overrule_a_refusal(self):
        rules = BASE + 'SecRule ARGS "@contains login" "id:21,phase:1,deny,status:401"\nSecRule ARGS "@contains early" "id:22,phase:1,deny,status:403"\n'
        track = "tripfuse_decoy /.env; tripfuse_tracker zone=t hold=60s;"
        self.start(rules=rules, http="tripfuse_tracker_zone t:1m;", location=self.LOCAL + track + "satisfy any; allow all;",
                   server=f"location /pq/ {{ {self.LOCAL} tripfuse_pqc require; satisfy any; allow all; proxy_pass http://127.0.0.1:1; }}")
        self.assertEqual(self.curl("/?a=ok"), "200")
        Backend.seen.clear()
        self.assertEqual(self.curl("/?a=early"), "403")
        self.assertEqual(self.curl("/?a=login"), "401")
        self.assertEqual(self.curl("/?a=attack"), "403")
        self.assertEqual(self.curl("/pq/"), "403")
        with socket.create_connection(("127.0.0.1", self.port)) as s:
            s.sendall(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 8\r\n\r\na=at")
            time.sleep(0.2)
            s.sendall(b"tack")
            s.settimeout(5)
            self.assertIn(b"403", s.recv(4096).split(b"\r\n")[0])
        self.assertEqual(self.curl("/.env"), "404")
        self.assertEqual(self.curl("/?a=ok"), "403")
        self.assertEqual(Backend.seen, [])

    def test_too_large_a_body_is_refused_before_it_is_sent(self):
        self.start(rules=BASE + 'SecRule REQUEST_URI "@streq /upload" "id:24,phase:1,pass,nolog,ctl:requestBodyAccess=Off"\n')
        head = "POST %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n"
        for size in (100_001, 40_000_000):
            with socket.create_connection(("127.0.0.1", self.port)) as s:
                s.sendall((head % ("/", size)).encode())
                s.settimeout(3)
                self.assertIn(b" 413 ", s.recv(4096)[:20])
        self.assertIn(b" 200 ", self.raw((head % ("/", 100_000)).encode() + b"a" * 100_000)[:20])
        self.assertIn(b" 200 ", self.raw((head % ("/upload", 200_000)).encode() + b"a" * 200_000)[:20])

    def test_satisfy_any_still_asks_for_a_password(self):
        self.start(location=self.LOCAL + "satisfy any; deny all; auth_basic x; auth_basic_user_file users;", check=True)
        (self.dir / "users").write_text("u:{PLAIN}p\n")
        self.assertEqual(self.curl("/"), "401")
        self.assertEqual(self.curl("/", "-u", "u:p"), "200")
        self.assertEqual(self.curl("/?a=attack", "-u", "u:p"), "403")

    def test_refused_request_is_not_passed_on_by_an_error_page(self):
        proxy = f"proxy_pass http://127.0.0.1:{self.backend.server_port};"
        rules = Responses.RULES.replace("status:502", "status:403")
        for own in ("", self.LOCAL):  # the error location may or may not have the engine on
            for more in ("", "recursive_error_pages on;"):
                with self.subTest(own=own, more=more):
                    self.start(rules=rules, location=self.LOCAL, server=f"{more} error_page 403 @err; location @err {{ {own} {proxy} }}")
                    Backend.seen.clear()
                    self.assertIn(self.curl("/?a=attack"), ("403", "500"))
                    self.assertIn(self.curl("/?b=1", "-d", "a=attack"), ("403", "500"))
                    self.assertEqual(Backend.seen, [])
                    self.assertNotEqual(self.curl("/leak"), "200")
                    self.assertEqual([p for p, _ in Backend.seen], ["/leak"])
                    self.assertEqual(self.curl("/?a=ok"), "200")
                    self.stop()

    def test_named_location_can_still_serve_an_error_page(self):
        (self.dir / "html").mkdir()
        (self.dir / "html/no.html").write_text("sorry")
        self.start(location=self.LOCAL, server="error_page 403 @err; location @err { root html; try_files /no.html =403; }")
        self.assertEqual((self.curl("/?a=attack"), self.body()), ("403", b"sorry"))

    def test_redirect_into_a_stricter_location(self):
        (self.dir / "strict.conf").write_text(BASE + 'SecRule ARGS "@contains special" "id:23,phase:2,deny,status:403"\n')
        proxy = f"proxy_pass http://127.0.0.1:{self.backend.server_port};"
        detect = self.LOCAL.replace("on;", "detect;", 1)
        self.start(location=self.LOCAL, server=f"""
            location /strict/ {{ tripfuse on; tripfuse_rules_file strict.conf; {proxy} }}
            location /same/ {{ {self.LOCAL} {proxy} }}
            location /pq/ {{ {self.LOCAL} tripfuse_pqc require; {proxy} }}
            location /a {{ {self.LOCAL} try_files /nope /strict/x?$args; }}
            location /b {{ {detect} try_files /nope /same/x?$args; }}
            location /c {{ {self.LOCAL} try_files /nope /pq/x?$args; }}
            location /d {{ {detect} try_files /nope /off/x?$args; }}
            location /off/ {{ {proxy} }}""")
        self.assertEqual(self.curl("/a?a=ok"), "200")
        self.assertEqual(self.curl("/a", "-d", "a=ok"), "200")
        self.assertEqual(Backend.seen[-1][1], b"a=ok")
        self.assertEqual(self.curl("/d?a=attack"), "200")
        Backend.seen.clear()
        self.assertEqual(self.curl("/a?a=special"), "403")
        self.assertEqual(self.curl("/a", "-d", "a=special"), "403")
        self.assertEqual(self.curl("/b?a=attack"), "403")
        self.assertEqual(self.curl("/c?a=ok"), "403")
        self.assertEqual(Backend.seen, [])

    def test_match_before_a_redirect_is_still_reported(self):
        (self.dir / "other.conf").write_text("SecRuleEngine On\n")
        self.start(location=self.LOCAL, server=f"""
            location /other/ {{ tripfuse on; tripfuse_rules_file other.conf; proxy_pass http://127.0.0.1:{self.backend.server_port}; }}
            location /a {{ {self.LOCAL.replace("on;", "detect;", 1)} try_files /nope /other/x?$args; }}""")
        self.assertEqual(self.curl("/a?a=attack"), "200")
        self.assertIn("200 detected 10", self.log("access.log"))
        self.assertEqual(self.log().count('[id "10"]'), 1)

    def test_log_lines_cannot_be_forged(self):
        self.start(rules=BASE + '''SecRule ARGS "@contains zz" "id:20,phase:2,pass,log,logdata:'%{MATCHED_VAR}'"\n''')
        self.curl('/?a=zz%0A2026/01/01+[id+"999"]')
        lines = [l for l in self.log().splitlines() if '[id "20"]' in l]
        self.assertEqual(len(lines), 1)
        self.assertIn(r'zz\x0a2026/01/01 [id \"999\"]', lines[0])


class Responses(Base):
    RULES = BASE + '''SecResponseBodyAccess On
SecResponseBodyLimit 100000
SecRule RESPONSE_BODY "@contains SECRET-TOKEN" "id:30,phase:4,deny,status:502,msg:'leak'"
SecRule RESPONSE_STATUS "@eq 404" "id:31,phase:3,deny,status:410"
'''

    def test_leak_is_replaced_not_truncated(self):
        for extra in ("", "gzip on; gzip_min_length 1; gzip_types *;"):
            with self.subTest(extra):
                self.start(rules=self.RULES, http=extra)
                self.assertEqual(self.curl("/leak", "--compressed"), "502")
                self.assertNotIn(b"SECRET", self.body())
                self.assertEqual(self.curl("/ok", "--compressed"), "200")
                self.assertEqual(self.body(), b"ok")
                self.assertEqual(self.curl("/missing"), "410")
                self.assertEqual(self.curl("/leak", "-I"), "200")
                self.stop()

    def test_a_redirect_carries_one_location_in_every_phase(self):
        rules = self.RULES + '''SecRule REQUEST_URI "@streq /early" "id:32,phase:1,redirect:https://example.com/1"
SecRule ARGS:p "@streq 2" "id:33,phase:2,redirect:https://example.com/2"
SecRule ARGS:p "@streq 3" "id:34,phase:3,redirect:https://example.com/3"
SecRule ARGS:p "@streq 4" "id:35,phase:4,redirect:https://example.com/4"
'''
        self.start(rules=rules)
        for path, n in (("/early", 1), ("/?p=2", 2), ("/?p=3", 3), ("/leaf?p=4", 4)):
            head = self.curl(path, "-i", code=False).lower()
            self.assertIn(" 302 ", head[:16], path)
            self.assertEqual(re.findall(r"\nlocation: (\S+)", head), [f"https://example.com/{n}"], path)

    def test_switching_protocols_is_not_held_back(self):
        """A 101 has no body to wait for, even with a Content-Type."""
        with socket.create_server(("127.0.0.1", 0)) as server:
            def serve():
                c, _ = server.accept()
                with c:
                    c.recv(65536)
                    c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\nContent-Type: text/html\r\n\r\nhello")
                    c.recv(10)
            threading.Thread(target=serve, daemon=True).start()
            self.start(rules=self.RULES, server=f'''location /ws {{ tripfuse on; tripfuse_rules_file rules.conf; proxy_http_version 1.1;
                proxy_set_header Upgrade x; proxy_set_header Connection Upgrade; proxy_pass http://127.0.0.1:{server.getsockname()[1]}; }}''')
            with socket.create_connection(("127.0.0.1", self.port)) as s:
                s.sendall(b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n")
                s.settimeout(3)
                out = b""
                while b"hello" not in out:
                    part = s.recv(4096)
                    if not part:
                        break
                    out += part
            self.assertTrue(out.startswith(b"HTTP/1.1 101 "), out)

    def test_response_over_the_limit_passes_whole(self):
        self.start(rules=self.RULES)
        self.assertEqual(self.curl("/big"), "200")
        self.assertEqual(self.body(), b"z" * 3_000_000)

    def test_static_file_and_range(self):
        (self.dir / "html").mkdir()
        (self.dir / "html/a.html").write_bytes(b"q" * 50_000)
        (self.dir / "html/s.html").write_bytes(b"q" * 50_000 + b"SECRET-TOKEN")
        self.start(rules=self.RULES, server="location /f/ { tripfuse on; tripfuse_rules_file rules.conf; alias html/; }")
        self.assertEqual((self.curl("/f/a.html"), self.body()), ("200", b"q" * 50_000))
        self.assertEqual(self.curl("/f/s.html"), "502")
        self.curl("/f/s.html", "-r", "50000-50011")
        self.assertNotIn(b"SECRET", self.body())


class Redirects(Base):
    """What a second set of rules sees after an internal redirect."""

    def begin(self, second, location=""):
        (self.dir / "second.conf").write_text(second)
        self.start(location=f"tripfuse on; tripfuse_rules_file rules.conf; {location} try_files /nope /second$uri;",
                   server="location /second { tripfuse on; tripfuse_rules_file second.conf; rewrite ^/second(.*) $1 break; proxy_pass http://127.0.0.1:%d; }" % self.backend.server_port)

    def test_body_is_not_forced_on_rules_that_do_not_read_it(self):
        self.begin('SecRuleEngine On\nSecRequestBodyLimit 1000\nSecRule REQUEST_BODY|ARGS "@contains bbb" "id:1,phase:2,deny"\n')
        self.assertEqual(self.curl("/x", "-d", "a=" + "b" * 5000), "200")
        self.assertEqual(len(Backend.seen[-1][1]), 5002)

    def test_body_is_read_for_the_second(self):
        self.begin('SecRuleEngine On\nSecRequestBodyAccess On\nSecRule ARGS:a "@contains bbb" "id:1,phase:2,deny,status:402"\n')
        self.assertEqual([self.curl("/x", "-d", f"a={v}") for v in ("bbb", "attack", "c")], ["402", "403", "200"])

    def test_response_is_inspected_by_the_second(self):
        self.begin('SecRuleEngine On\nSecResponseBodyAccess On\nSecRule RESPONSE_BODY "@contains SECRET" "id:1,phase:4,deny,status:402"\nSecRule RESPONSE_STATUS "@streq 404" "id:2,phase:3,deny,status:410"\n')
        self.assertEqual([self.curl(p) for p in ("/leak", "/missing", "/x")], ["402", "410", "200"])


class Agents(Base):
    def setUp(self):
        super().setUp()
        key = subprocess.run([OPENSSL, "genpkey", "-algorithm", "ed25519"], capture_output=True, check=True).stdout
        (self.dir / "key.pem").write_bytes(key)
        der = subprocess.run([OPENSSL, "pkey", "-in", self.dir / "key.pem", "-pubout", "-outform", "DER"], capture_output=True, check=True).stdout
        b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
        x = b64(der[-32:])
        self.keyid = b64(hashlib.sha256(f'{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}'.encode()).digest())
        (self.dir / "agents.json").write_text(json.dumps({"agents": [{"url": "https://agent.test", "keys": [{"kty": "OKP", "crv": "Ed25519", "x": x}]}]}))

    def signed(self, host="shop.test", path=None):
        now = int(time.time())
        covered, line = ('"@path" ', f'"@path": {path}\n') if path else ("", "")
        params = f'({covered}"@authority" "signature-agent";key="s");created={now};expires={now + 60};keyid="{self.keyid}";alg="ed25519";tag="web-bot-auth"'
        base = line + f'"@authority": {host}\n"signature-agent";key="s": "https://agent.test"\n"@signature-params": {params}'
        (self.dir / "m").write_text(base)
        sig = subprocess.run([OPENSSL, "pkeyutl", "-sign", "-rawin", "-inkey", self.dir / "key.pem", "-in", self.dir / "m"], capture_output=True, check=True).stdout
        return ["-H", f"Host: {host}", "-H", 'Signature-Agent: s="https://agent.test"', "-H", f"Signature-Input: s={params}",
                "-H", f"Signature: s=:{base64.b64encode(sig).decode()}:"]

    def test_identity_is_proved_not_claimed(self):
        self.start(location="tripfuse on; tripfuse_rules_file rules.conf; tripfuse_agents agents.json;",
                   rules=BASE + '''SecRule TX:agent "@streq invalid" "id:40,phase:1,deny,status:401,msg:'%{tx.agent_id}'"
SecRule TX:agent_id "@streq https://agent.test" "id:41,phase:1,pass,nolog,setvar:tx.good=1"\n''')
        good = self.signed()
        self.assertEqual(self.curl("/", *good), "200")
        self.assertIn("passed - https://agent.test", self.log("access.log"))
        self.assertEqual(self.curl("/", *["Host: other.test" if a.startswith("Host:") else a for a in good]), "401")
        self.assertEqual(self.curl("/", "-A", "GPTBot/1.0"), "200")
        # Being verified does not exempt anyone from the rules.
        self.assertEqual(self.curl("/?a=attack", *good), "403")

    TRACK = "tripfuse on; tripfuse_rules_file rules.conf; tripfuse_agents agents.json; tripfuse_decoy /backup.sql /.env; tripfuse_tracker zone=t paths=20 errors=10 hits=3 window=60s hold=2s;"

    def test_decoy_holds_the_client_for_a_limited_time(self):
        self.start(http="tripfuse_tracker_zone t:1m;", location=self.TRACK)
        self.assertEqual(self.curl("/"), "200")
        self.assertEqual(self.curl("/.env"), "404")
        self.assertEqual(self.curl("/"), "403")
        self.assertIn("decoy touched", self.log())
        time.sleep(3.1)
        self.assertEqual(self.curl("/"), "200")

    def test_probing_is_held_but_one_signal_alone_is_not(self):
        self.start(http="tripfuse_tracker_zone t:1m;", location=self.TRACK)
        for i in range(60):  # a browser or crawler: many pages, no errors
            self.assertEqual(self.curl(f"/page{i}"), "200")
        for i in range(12):  # now errors as well
            last = self.curl(f"/missing{i}")
        self.assertEqual(last, "403")
        self.assertIn("machine-like probing", self.log())

    def test_same_errors_on_one_path_are_not_probing(self):
        self.start(http="tripfuse_tracker_zone t:1m;", location=self.TRACK)
        for _ in range(40):
            self.assertEqual(self.curl("/missing"), "404")
        self.assertEqual(self.curl("/"), "200")

    def test_verified_agent_may_crawl_widely(self):
        self.start(http="tripfuse_tracker_zone t:1m;", location=self.TRACK)
        good = self.signed()
        for i in range(40):
            self.assertIn(self.curl(f"/missing{i}", *good), ("404",))
        self.assertEqual(self.curl("/", *good), "200")

    def test_signature_that_covers_the_path_of_a_decoy_file(self):
        (self.dir / "secret").write_text("s" * 40)
        (self.dir / "env").write_text("K={{K:20}}")
        self.start(http="tripfuse_decoy_secret secret; tripfuse_decoy_file /.env env;", location="tripfuse on; tripfuse_rules_file rules.conf; tripfuse_agents agents.json;",
                   rules=BASE + 'SecRule TX:agent "@streq invalid" "id:41,phase:1,deny,status:401"\nSecRule REQUEST_LINE|REQUEST_URI|REQUEST_FILENAME "@contains .env" "id:42,phase:1,deny,status:402"\n')
        self.assertEqual(self.curl("/.env", *self.signed(path="/.env")), "200")
        self.assertEqual(self.curl("/.env", *self.signed(path="/")), "401")
        self.assertEqual(self.curl("/a?f=.env"), "402")

    KINDS = [{"kind": "training", "names": ["TrainBot"], "networks": ["192.0.2.0/24"]}, {"kind": "assistant", "names": ["HelpBot"], "networks": ["198.51.100.0/24"]}]

    def test_kinds_are_proved_or_claimed(self):
        agents = json.loads((self.dir / "agents.json").read_text())["agents"]
        agents[0]["kind"] = "partner"
        (self.dir / "agents.json").write_text(json.dumps({"agents": agents + self.KINDS}))
        self.start(http=Events.HTTP.format(dir=self.dir) + ' log_format k "$tripfuse_agent|$tripfuse_agent_kind|$tripfuse_agent_claim"; access_log %s/kinds.log k;' % self.dir,
                   location="tripfuse on; tripfuse_rules_file rules.conf; tripfuse_agents agents.json;",
                   rules=BASE + 'SecRule TX:agent_claim "@streq training" "id:43,phase:1,deny,status:402"\nSecRule TX:agent "@streq claimed" "id:44,phase:1,deny,status:401"\n')
        as_client = lambda ip, ua, *args: self.curl("/", "-H", f"X-Real-IP: {ip}", "-A", ua, *args)
        self.assertEqual([as_client("192.0.2.1", "Mozilla/5.0 (compatible; TrainBot/1.0)"), as_client("203.0.113.1", "TrainBot"), as_client("198.51.100.1", "HelpBot"),
                          as_client("203.0.113.1", "HelpBot"), as_client("203.0.113.1", "Firefox"), as_client("203.0.113.1", "Firefox", *self.signed())],
                         ["402", "402", "200", "200", "200", "200"])
        self.assertEqual(self.log("kinds.log").splitlines(), ["TrainBot|training|training", "invalid|-|training", "HelpBot|assistant|assistant",
                                                              "invalid|-|assistant", "-|-|-", "https://agent.test|partner|partner"])
        self.assertEqual([(e.get("agent"), e.get("agent_kind"), e["agent_claim"]) for e in Events.events(self)], [("TrainBot", "training", "training"), ("invalid", None, "training")])

    def test_kind_is_known_to_limits_that_come_before_inspection(self):
        (self.dir / "agents.json").write_text(json.dumps({"agents": self.KINDS}))
        self.start(http="set_real_ip_from 127.0.0.1; real_ip_header X-Real-IP; map $tripfuse_agent_kind $slow { default ''; assistant $binary_remote_addr; } limit_req_zone $slow zone=s:1m rate=1r/m;",
                   location="tripfuse on; tripfuse_rules_file rules.conf; tripfuse_agents agents.json; limit_req zone=s;",
                   server="set $early $tripfuse_agent_kind; location /other { rewrite ^ /x; }")
        as_client = lambda ip, ua, path="/", *args: self.curl(path, "-H", f"X-Real-IP: {ip}", "-A", ua, *args)
        self.assertEqual([as_client("198.51.100.1", "HelpBot") for _ in range(3)], ["200", "503", "503"])
        self.assertEqual([as_client("203.0.113.1", "HelpBot") for _ in range(3)], ["200"] * 3)
        # What was begun early is inspected all the same.
        self.assertEqual(as_client("203.0.113.1", "HelpBot", "/?a=attack"), "403")
        self.assertEqual(as_client("203.0.113.1", "HelpBot", "/other?a=attack"), "403")
        self.assertEqual(as_client("203.0.113.1", "HelpBot", "/other", "-d", "a=attack"), "403")
        self.assertEqual(self.log("access.log").splitlines()[1].split()[1], "-")

    def test_early_look_does_not_decide_for_another_location_or_address(self):
        (self.dir / "agents.json").write_text(json.dumps({"agents": self.KINDS}))
        (self.dir / "server.conf").write_text("SecRuleEngine On\n")
        self.start(rules=BASE + 'SecRule TX:agent_kind "@streq assistant" "id:45,phase:1,deny,status:402"\n',
                   server="tripfuse on; tripfuse_rules_file server.conf; tripfuse_agents agents.json; set $early $tripfuse_agent;",
                   location="set_real_ip_from 127.0.0.1; real_ip_header X-Real-IP; tripfuse_rules_file rules.conf; add_header X-Early $early always;")
        out = self.curl("/", "-i", "-H", "X-Real-IP: 198.51.100.1", "-A", "HelpBot", code=False)
        self.assertIn(" 402 ", out[:20])
        self.assertIn("X-Early: invalid", out)
        self.assertEqual(self.curl("/?a=attack", "-A", "HelpBot"), "403")

    def test_early_look_does_not_hide_the_path_of_a_decoy_that_is_rewritten(self):
        (self.dir / "secret").write_text("s" * 40)
        (self.dir / "env").write_text("K={{K:20}}")
        for early in ("", "set $early $tripfuse_agent;"):
            with self.subTest(early):
                self.start(http="tripfuse_decoy_secret secret; tripfuse_decoy_file /.env env;",
                           rules=BASE + 'SecRule REQUEST_URI "@contains .env" "id:46,phase:1,deny,status:402"\n',
                           server=f"tripfuse on; tripfuse_rules_file rules.conf; tripfuse_agents agents.json; {early} rewrite ^/.env$ /x;", location="")
                self.assertEqual(self.curl("/.env"), "402")
                self.stop()

    REAL_IP = "set_real_ip_from 127.0.0.1; real_ip_header X-Real-IP;"
    LOCAL = [{"kind": "assistant", "names": ["HelpBot"], "networks": ["127.0.0.0/8"]}]

    def test_early_look_is_taken_again_when_the_address_changes(self):
        """Seen by limit_req, which comes before inspection."""
        (self.dir / "agents.json").write_text(json.dumps({"agents": self.LOCAL}))
        self.start(http="map $tripfuse_agent_kind $slow { default ''; assistant all; } limit_req_zone $slow zone=s:1m rate=1r/m;",
                   server="tripfuse on; tripfuse_rules_file rules.conf; tripfuse_agents agents.json; set $early $tripfuse_agent_claim;",
                   location=self.REAL_IP + "limit_req zone=s; add_header X-Kind $tripfuse_agent_kind;")
        self.assertEqual([self.curl("/", "-A", "HelpBot", "-H", "X-Real-IP: 198.51.100.9") for _ in range(3)], ["200"] * 3)
        self.assertEqual([self.curl("/", "-A", "HelpBot") for _ in range(2)], ["200", "503"])

    def test_redirect_does_not_lend_a_kind(self):
        for name, net in (("a", "127.0.0.0/8"), ("b", "192.0.2.0/24")):
            (self.dir / f"{name}.json").write_text(json.dumps({"agents": [dict(self.LOCAL[0], networks=[net])]}))
        proxy = "proxy_pass http://127.0.0.1:%d;" % self.backend.server_port
        show = "add_header X-Kind '$tripfuse_agent/$tripfuse_agent_kind' always;"
        self.start(rules=BASE + 'SecRule TX:agent_kind "@streq assistant" "id:47,phase:2,deny,status:402,chain"\nSecRule ARGS:deny "@streq 1"\n',
                   server=f"""tripfuse on; tripfuse_rules_file rules.conf;
                       location /own {{ tripfuse_agents a.json; try_files /nope /strict; }} location /strict {{ tripfuse_agents b.json; {show} {proxy} }}
                       location /same {{ tripfuse_agents a.json; try_files /nope /same/real;
                                        location /same/real {{ {self.REAL_IP} {show} {proxy} }} }}""", location="")
        out = self.curl("/own", "-i", "-A", "HelpBot", code=False)
        self.assertIn("X-Kind: invalid/", out)
        self.assertIn("X-Kind: HelpBot/assistant", self.curl("/same", "-i", "-A", "HelpBot", code=False))
        self.assertEqual(self.curl("/same?deny=1", "-A", "HelpBot"), "402")
        away = ["-A", "HelpBot", "-H", "X-Real-IP: 198.51.100.9"]
        self.assertIn("X-Kind: invalid/", self.curl("/same", "-i", *away, code=False))

    def test_verified_agent_stays_verified_on_an_error_page(self):
        """The error page has rules without agents, so it starts anew."""
        (self.dir / "html").mkdir()
        (self.dir / "html/e.html").write_text("none")
        self.start(http="tripfuse_tracker_zone t:1m;", location=self.TRACK + "proxy_intercept_errors on;",
                   server="error_page 404 /e.html; location = /e.html { tripfuse on; tripfuse_rules_file rules.conf; root html; }")
        good = self.signed()
        for i in range(40):
            self.assertEqual(self.curl(f"/missing{i}", *good), "404")
        self.assertEqual(self.curl("/", *good), "200")

    def test_detect_mode_only_reports(self):
        self.start(http="tripfuse_tracker_zone t:1m;", location=self.TRACK.replace("tripfuse on", "tripfuse detect"))
        self.assertEqual(self.curl("/.env"), "200")
        self.assertEqual(self.curl("/"), "200")
        self.assertIn("would be held", self.log())

    def test_a_trial_location_cannot_hold_a_client_for_real(self):
        self.start(http="tripfuse_tracker_zone t:1m;", location=self.TRACK,
                   server="location /trial/ { %s proxy_pass http://127.0.0.1:%d; }" % (
                       self.TRACK.replace("tripfuse on", "tripfuse detect").replace("/.env", "/trial/.env"), self.backend.server_port))
        self.assertEqual(self.curl("/trial/.env"), "200")
        self.assertIn("would be held", self.log())
        self.assertEqual(self.curl("/"), "200")
        self.assertEqual(self.curl("/.env"), "404")
        self.assertEqual(self.curl("/"), "403")
        self.assertEqual(self.curl("/trial/"), "200")

    def test_error_page_does_not_hide_a_probe(self):
        """The error page has a location, and a path, of its own."""
        self.start(http="tripfuse_tracker_zone t:1m;", location=self.TRACK + "proxy_intercept_errors on;",
                   server="error_page 404 /e.html; location = /e.html { return 200 'none'; }")
        for i in range(25):
            last = self.curl(f"/missing{i}")
        self.assertEqual(last, "403")

    def test_error_page_with_an_engine_of_its_own_does_not_hide_a_probe(self):
        # A file, because `return` ends the request before the engine runs.
        (self.dir / "html").mkdir()
        (self.dir / "html/e.html").write_text("none")
        # The same transaction, a new one, and one that counts for the trial.
        for own in ("", "tripfuse detect;", "tripfuse detect; tripfuse_tracker zone=t;"):
            with self.subTest(own):
                self.start(http="tripfuse_tracker_zone t:1m; tripfuse on; tripfuse_rules_file rules.conf;",
                           location="tripfuse_tracker zone=t paths=20 errors=10 hits=3; proxy_intercept_errors on;",
                           server=f"error_page 404 /e.html; location = /e.html {{ {own} root html; }}")
                for i in range(25):
                    last = self.curl(f"/missing{i}")
                self.assertEqual(last, "403")
                self.stop()

    def test_redirect_into_a_location_with_a_tracker(self):
        """Same rules and mode, so the transaction goes on; holds still count."""
        same = "tripfuse on; tripfuse_rules_file rules.conf;"
        proxy = f"proxy_pass http://127.0.0.1:{self.backend.server_port};"
        self.start(http=f"tripfuse_tracker_zone t:1m; {same}", location="tripfuse_decoy /.env; tripfuse_tracker zone=t hold=60s;",
                   server=f"""location /in/ {{ tripfuse_decoy /in/trap; tripfuse_tracker zone=t hold=60s; {proxy} }}
                              location /a {{ try_files /nope /in/x; }} location /t {{ try_files /nope /in/trap; }}""")
        self.assertEqual(self.curl("/a", "-d", "a=1"), "200")
        self.assertEqual(self.curl("/t"), "404")
        self.assertEqual(self.curl("/a"), "403")

    def test_new_address_after_a_redirect_is_inspected_with_the_body(self):
        proxy = "proxy_pass http://127.0.0.1:%d;" % self.backend.server_port
        self.start(http="tripfuse_tracker_zone t:1m;", rules=BASE + 'SecRule REMOTE_ADDR "@streq 198.51.100.9" "id:48,phase:2,deny,status:402,chain"\nSecRule ARGS:n "@streq 1"\n',
                   server=f"""tripfuse on; tripfuse_rules_file rules.conf; tripfuse_tracker zone=t hold=60s; tripfuse_decoy /in/trap;
                       location /a {{ try_files /nope /in/x; }} location /t {{ try_files /nope /in/trap; }}
                       location /in/ {{ {self.REAL_IP} tripfuse_deny 203.0.113.0/24; {proxy} }}""", location="")
        away = lambda ip, path, *args: self.curl(path, "-H", f"X-Real-IP: {ip}", *args)
        self.assertEqual(away("198.51.100.9", "/a", "-d", "n=1"), "402")
        self.assertEqual(away("198.51.100.8", "/a", "-d", "n=1"), "200")
        self.assertEqual(Backend.seen[-1][1], b"n=1")
        self.assertEqual(away("203.0.113.5", "/a", "-d", "n=2"), "403")
        # The hold is for the client, not for the proxy that everybody comes through.
        self.assertEqual(away("198.51.100.8", "/t"), "404")
        self.assertEqual([away(ip, "/a", "-d", "n=2") for ip in ("198.51.100.8", "198.51.100.7")], ["403", "200"])

    def test_lists_are_asked_again_for_a_new_address(self):
        """Back in the same location, by way of one that is off."""
        (self.dir / "html/a").mkdir(parents=True)
        (self.dir / "html/a/2").write_text("two")
        self.start(server=f"""tripfuse on; tripfuse_rules_file rules.conf; tripfuse_deny 198.51.100.0/24; root html;
                       location /a {{ try_files $uri /b; }} location /b {{ tripfuse off; {self.REAL_IP} try_files /nope /a/2; }}""", location="")
        self.assertEqual([self.curl("/a/1", "-H", f"X-Real-IP: {ip}") for ip in ("192.0.2.1", "198.51.100.9")], ["200", "403"])

    def test_refused_address_does_not_inherit_from_the_proxy(self):
        (self.dir / "agents.json").write_text(json.dumps({"agents": self.LOCAL + [{"kind": "tool", "names": ["SomeTool"]}]}))
        self.start(http=Events.HTTP.format(dir=self.dir).replace(self.REAL_IP, ""), location="",
                   server=f"""tripfuse on; tripfuse_rules_file rules.conf; tripfuse_agents agents.json; tripfuse_tracker zone=t paths=2 errors=2 hits=9 hold=60s;
                       location /a {{ tripfuse_allow 127.0.0.1; try_files /nope /in/x; }}
                       location /in/ {{ {self.REAL_IP} tripfuse_deny 203.0.113.0/24; proxy_pass http://127.0.0.1:{self.backend.server_port}; }}""")
        for i in range(3):
            self.assertEqual(self.curl(f"/a{i}", "-A", "HelpBot", "-H", "X-Real-IP: 203.0.113.5"), "403")
        event = Events.events(self)[0]
        self.assertEqual((event["client"], event.get("agent"), event.get("agent_kind"), event["agent_claim"]), ("203.0.113.5", None, None, "assistant"))
        self.curl("/a", "-A", "SomeTool", "-H", "X-Real-IP: 203.0.113.6")
        event = Events.events(self)[-1]
        self.assertEqual((event["client"], event.get("agent"), event["agent_claim"]), ("203.0.113.6", None, "tool"))
        self.assertIn("machine-like probing", self.log())

    def test_early_look_does_not_show_up_in_the_log_of_another_address(self):
        (self.dir / "agents.json").write_text(json.dumps({"agents": self.LOCAL}))
        self.start(http=f"log_format k '$remote_addr $tripfuse_agent_kind'; access_log {self.dir}/kinds.log k;", location="",
                   server=f"""tripfuse on; tripfuse_rules_file rules.conf; tripfuse_agents agents.json; set $early $tripfuse_agent_kind;
                       location /off {{ tripfuse off; {self.REAL_IP} proxy_pass http://127.0.0.1:{self.backend.server_port}; }}""")
        self.assertEqual(self.curl("/off", "-A", "HelpBot", "-H", "X-Real-IP: 198.51.100.9"), "200")
        self.assertEqual(self.log("kinds.log"), "198.51.100.9 -\n")

    def test_reasons_that_concern_an_address_stay_with_it(self):
        self.start(http=Events.HTTP.format(dir=self.dir).replace(self.REAL_IP, ""), location="",
                   server=f"""tripfuse on; tripfuse_rules_file rules.conf;
                       location /a {{ tripfuse detect; tripfuse_deny 127.0.0.1; try_files /nope /in/x; }}
                       location /in/ {{ {self.REAL_IP} proxy_pass http://127.0.0.1:{self.backend.server_port}; }}""")
        self.assertEqual(self.curl("/a", "-H", "X-Real-IP: 198.51.100.7"), "200")
        self.assertEqual(Events.events(self), [])
        self.assertEqual(self.curl("/a"), "200")
        self.assertEqual([e["reason"] for e in Events.events(self)], ["denied"])

    def test_kind_is_kept_where_there_is_no_list_of_agents(self):
        (self.dir / "agents.json").write_text(json.dumps({"agents": self.LOCAL}))
        (self.dir / "other.conf").write_text('SecRuleEngine On\nSecRule TX:agent_kind|TX:agent_claim "@streq assistant" "id:1,phase:1,pass,setvar:tx.n=+1"\n'
                                             'SecRule TX:n "@eq 2" "id:2,phase:1,deny,status:402"\n')
        self.start(location="tripfuse on; tripfuse_rules_file rules.conf; tripfuse_agents agents.json; try_files /nope /other;",
                   server="location /other { tripfuse on; tripfuse_rules_file other.conf; proxy_pass http://127.0.0.1:%d; }" % self.backend.server_port)
        self.assertEqual([self.curl("/", "-A", ua) for ua in ("HelpBot", "Firefox")], ["402", "200"])

    def test_result_is_kept_where_there_is_no_list_of_agents(self):
        agents = [dict(self.LOCAL[0], networks=["192.0.2.0/24"]), {"kind": "tool", "names": ["SomeTool"]}]
        (self.dir / "agents.json").write_text(json.dumps({"agents": agents}))
        (self.dir / "other.conf").write_text('SecRuleEngine On\nSecRule TX:agent "@streq invalid" "id:1,phase:1,deny,status:401"\nSecRule TX:agent "@streq claimed" "id:2,phase:1,deny,status:402"\n')
        self.start(http=f"log_format k '$tripfuse_agent $tripfuse_agent_kind $tripfuse_agent_claim'; access_log {self.dir}/kinds.log k;",
                   location="tripfuse on; tripfuse_rules_file rules.conf; tripfuse_agents agents.json; try_files /nope /other;",
                   server=Metrics.SHOW + "location /other { tripfuse on; tripfuse_rules_file other.conf; proxy_pass http://127.0.0.1:%d; }" % self.backend.server_port)
        self.assertEqual([self.curl("/", "-A", ua) for ua in ("HelpBot", "SomeTool", "Firefox")], ["401", "402", "200"])
        self.assertEqual(self.log("kinds.log").splitlines(), ["invalid - assistant", "claimed - tool", "- - -"])
        self.assertEqual([v for k, v in Metrics.metrics(self).items() if "agents_total" in k], [0, 1, 1])

    def test_logged_subrequests_do_not_count_as_requests(self):
        self.start(http="tripfuse_tracker_zone t:1m; log_subrequest on;", location=self.TRACK.replace("paths=20", "paths=4") + "mirror /copy;",
                   server="location = /copy { internal; return 403; }")
        for i in range(8):  # ten errors are too many
            self.assertEqual(self.curl(f"/missing{i}"), "404")
        self.assertNotIn("machine-like probing", self.log())
        for i in range(4):
            self.curl(f"/missing{i}")
        self.assertIn("machine-like probing", self.log())

    def test_full_zone_keeps_working(self):
        self.start(http="tripfuse_tracker_zone t:64k; set_real_ip_from 127.0.0.1; real_ip_header X-Real-IP;", location=self.TRACK, workers=1)
        out = subprocess.run(["bash", "-c", f'for i in $(seq 0 1500); do echo "url=http://127.0.0.1:{self.port}/"; echo "header=\\"X-Real-IP: 10.1.$((i/250)).$((i%250+1))\\""; echo next; echo "output=/dev/null"; echo "write-out=%{{http_code}}\\n"; done | sed \'$!b\' | curl -s -K -'], capture_output=True, text=True).stdout
        self.assertGreater(out.count("200"), 1400)
        self.assertEqual(self.curl("/.env", "-H", "X-Real-IP: 10.9.9.9"), "404")
        self.assertEqual(self.curl("/", "-H", "X-Real-IP: 10.9.9.9"), "403")
        self.assertEqual(self.curl("/", "-H", "X-Real-IP: 10.9.9.8"), "200")


class Lists(Base):
    REAL_IP = "set_real_ip_from 127.0.0.1; real_ip_header X-Real-IP;"
    ON = "tripfuse on; tripfuse_rules_file rules.conf;"

    def as_client(self, ip, path="/", *args):
        return self.curl(path, "-H", f"X-Real-IP: {ip}", *args)

    def test_listed_clients_are_refused_and_exceptions_let_in(self):
        (self.dir / "deny.txt").write_text("# examples\n198.51.100.0/24\n2001:db8:1::/48 # one site\n")
        self.start(http=self.REAL_IP, location=self.ON + "tripfuse_deny deny.txt 203.0.113.9; tripfuse_allow 198.51.100.7;")
        for ip, want in (("198.51.100.8", "403"), ("203.0.113.9", "403"), ("2001:db8:1::5", "403"), ("198.51.100.7", "200"), ("203.0.113.8", "200"), ("2001:db8:2::5", "200")):
            self.assertEqual(self.as_client(ip), want, ip)
        # An exception from the list is none from the rules.
        self.assertEqual(self.as_client("198.51.100.7", "/?a=attack"), "403")
        self.assertNotIn(b"attack", b"".join(p.encode() for p, _ in Backend.seen))

    def test_detection_mode_only_reports_a_listed_client(self):
        self.start(http=self.REAL_IP, location=self.ON.replace("on", "detect", 1) + "tripfuse_deny 198.51.100.0/24;")
        self.assertEqual(self.as_client("198.51.100.8"), "200")
        self.assertIn("200 detected", self.log("access.log"))

    def test_lists_follow_an_internal_redirect(self):
        proxy = f"proxy_pass http://127.0.0.1:{self.backend.server_port};"
        self.start(http=self.REAL_IP + self.ON, location="tripfuse_deny 203.0.113.0/24;", server=f"""
            location /open/ {{ tripfuse_deny off; {proxy} }}
            location /a {{ tripfuse_deny off; try_files /nope /closed/x; }}
            location /closed/ {{ tripfuse_deny 198.51.100.0/24; {proxy} }}""")
        self.assertEqual(self.as_client("203.0.113.1"), "403")
        self.assertEqual(self.as_client("203.0.113.1", "/open/"), "200")
        self.assertEqual(self.as_client("198.51.100.1", "/a"), "403")
        self.assertEqual(self.as_client("203.0.113.1", "/a"), "200")

    def test_allowed_client_is_never_held(self):
        self.start(http="tripfuse_tracker_zone t:1m;" + self.REAL_IP, location=Agents.TRACK.replace("tripfuse_agents agents.json;", "") + "tripfuse_allow 198.51.100.7;")
        for ip, after in (("198.51.100.7", "200"), ("198.51.100.8", "403")):
            self.assertEqual(self.as_client(ip, "/.env"), "404")
            self.assertEqual(self.as_client(ip), after)
        for i in range(30):
            self.assertEqual(self.as_client("198.51.100.7", f"/missing{i}"), "404")

    def test_mistakes_in_a_list_stop_the_start(self):
        (self.dir / "bad.txt").write_text("192.0.2.1\n192.0.2.0/40\n")
        for text, why in (("bad.txt", "line 2"), ("nosuch.txt", "nosuch.txt"), ("192.0.2.300", "192.0.2.300"), ("off; tripfuse_deny 192.0.2.1", "off already")):
            r = self.start(location=self.ON + f"tripfuse_deny {text};", check=False)
            self.assertNotEqual(r.returncode, 0, text)
            self.assertIn(why, r.stderr)


class Events(Base):
    HTTP = "tripfuse_tracker_zone t:1m; set_real_ip_from 127.0.0.1; real_ip_header X-Real-IP; log_format e escape=none '$tripfuse_event'; access_log {dir}/events.log e if=$tripfuse_log; access_log {dir}/all.log e;"
    WHERE = "tripfuse on; tripfuse_rules_file rules.conf; tripfuse_decoy /.env; tripfuse_tracker zone=t; tripfuse_deny 198.51.100.8;"

    def events(self, name="events.log"):
        return [json.loads(line) for line in self.log(name).splitlines()]

    def test_one_object_for_each_decision(self):
        self.start(http=self.HTTP.format(dir=self.dir), location=self.WHERE)
        self.curl("/fine?secret=1")
        self.curl("/a?q=attack&secret=1", "-H", "Host: shop.test")
        self.curl("/", "-H", "X-Real-IP: 198.51.100.8")
        self.curl("/.env")
        self.curl("/")
        seen = self.events()
        self.assertEqual([(e["action"], e["reason"], e["status"]) for e in seen],
                         [("blocked", "rule", 403), ("blocked", "denied", 403), ("blocked", "decoy", 404), ("blocked", "held", 403)])
        first = seen[0]
        self.assertEqual((first["path"], first["host"], first["method"], first["client"], first["rules"]),
                         ("/a", "shop.test", "GET", "127.0.0.1", [{"id": 10, "in": "ARGS:q"}]))
        self.assertEqual(seen[1]["client"], "198.51.100.8")
        self.assertEqual(self.events("all.log")[0]["action"], "passed")
        self.assertNotIn("secret", self.log("all.log"))

    def test_detection_mode_reports_the_same_reasons(self):
        self.start(http=self.HTTP.format(dir=self.dir), location=self.WHERE.replace("on", "detect", 1))
        for path in ("/a?q=attack", "/.env", "/"):
            self.assertEqual(self.curl(path), "200")
        self.assertEqual([(e["action"], e["reason"]) for e in self.events()], [("detected", "rule"), ("detected", "decoy"), ("detected", "held")])

    def test_time_for_one_request_is_limited(self):
        slow = BASE.replace("100000", "5000000") + "".join(f'SecRule REQUEST_BODY "@rx (?i)x[a-m]+{i}[^n-z]+y" "id:{100 + i},phase:2,deny,t:none,t:lowercase"\n' for i in range(60))
        where = "tripfuse MODE; tripfuse_rules_file rules.conf; tripfuse_time_limit LIMIT; proxy_pass http://127.0.0.1:%d;" % self.backend.server_port
        self.start(http=self.HTTP.format(dir=self.dir), rules=slow, server="".join(
            f"location /{mode}{limit} {{ {where.replace('MODE', mode).replace('LIMIT', limit)} }}\n" for mode in ("on", "detect") for limit in ("5ms", "0")))
        (self.dir / "big").write_bytes(b"xabcdefg" * 250_000)
        big = ["-H", "Content-Type: text/plain", "-H", "Expect:", "--data-binary", f"@{self.dir}/big"]
        self.assertEqual(self.curl("/on5ms", "-d", "a=1"), "200")
        self.assertEqual([self.curl(p, *big) for p in ("/on5ms", "/on0", "/detect5ms", "/detect0")], ["403", "200", "200", "200"])
        self.assertEqual([(e["action"], e["reason"], e["path"]) for e in self.events()], [("blocked", "time", "/on5ms"), ("detected", "time", "/detect5ms")])
        self.assertEqual(sorted(p for p, _ in Backend.seen), ["/detect0", "/detect5ms", "/on0", "/on5ms"])

    def test_time_limit_across_phases_and_redirects(self):
        slow = BASE.replace("100000", "5000000") + "SecResponseBodyAccess On\n" + "".join(
            f'SecRule REQUEST_BODY "@rx (?i)x[a-m]+{i}[^n-z]+y" "id:{100 + i},phase:2,deny,t:none,t:lowercase"\n' for i in range(60)) + 'SecRule RESPONSE_BODY "@contains ok" "id:90,phase:4,deny"\n'
        (self.dir / "quick.conf").write_text(BASE.replace("100000", "5000000"))
        # Everything these need is in the body, so no shortcut spares them the reading.
        (self.dir / "heavy.conf").write_text(BASE.replace("100000", "5000000") + "".join(
            f'SecRule REQUEST_BODY "@rx x[a-f]{{1,6}}x|x[a-e]{{{i}}}x" "id:{100 + i},phase:2,deny,t:none,t:lowercase"\n' for i in range(1, 31)))
        proxy = "proxy_pass http://127.0.0.1:%d;" % self.backend.server_port
        self.start(http=self.HTTP.format(dir=self.dir), rules=slow, server=f"""
            location /detect {{ tripfuse detect; tripfuse_rules_file rules.conf; tripfuse_time_limit 5ms; {proxy} }}
            location /quick {{ tripfuse on; tripfuse_rules_file quick.conf; tripfuse_time_limit 20ms; {proxy} }}
            location /first {{ tripfuse detect; tripfuse_rules_file heavy.conf; tripfuse_time_limit 0; try_files /nope /quick; }}""")
        (self.dir / "big").write_bytes(b"y" + b"xabcdefg" * 500_000)
        big = ["-H", "Content-Type: text/plain", "-H", "Expect:", "--data-binary", f"@{self.dir}/big"]
        # Reported once, although phases 3 to 5 have no time left either.
        self.assertEqual(self.curl("/detect", *big), "200")
        self.assertEqual(self.log().count("inspection took longer"), 1)
        # The second set of rules does not get a fresh start.
        self.assertEqual([self.curl(p, *big) for p in ("/quick", "/first")], ["200", "403"])
        self.assertEqual(self.events()[-1]["reason"], "time")

    def test_events_cannot_be_forged_or_broken(self):
        self.start(http=self.HTTP.format(dir=self.dir), location=self.WHERE,
                   rules="".join(f'SecRule ARGS "@contains zz" "id:{100 + i},phase:1,pass,log"\n' for i in range(30)) + BASE)
        name = '%22%7D%0A%7B%22action%22:%22passed%ff%e2%80%a8%5c'
        self.curl(f'/%22,%22action%22:%22passed?{name}=attack')
        with socket.create_connection(("127.0.0.1", self.port)) as s:
            s.sendall(b'GET /x"\\\xff\xc3,"action":"passed"?a=attack HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n')
            s.recv(1000)
        # Longer than anything that is reported.
        self.curl("/" + "%22" * 900 + "?" + "%01" * 150 + "=zz&a=attack")
        seen = self.events()
        self.assertEqual([e["action"] for e in seen], ["blocked"] * 3)
        self.assertEqual((seen[2]["rules_total"], len(seen[2]["rules"])), (31, 16))


class DecoyFiles(Base):
    """Decoys that answer with content, and what happens when it is used."""
    HTTP = Events.HTTP + " tripfuse_decoy_secret secret; tripfuse_decoy_file /.env env; tripfuse_decoy_file /old/config.yml yml;"
    WHERE = "tripfuse on; tripfuse_rules_file rules.conf; tripfuse_tracker zone=t hold=2s;"
    events = Events.events

    def begin(self, where=WHERE, rules=BASE, **more):
        (self.dir / "secret").write_text("s" * 40 + "\n")
        (self.dir / "env").write_text("DB_PASSWORD={{DB_PASSWORD:24}}\nAPI_KEY={{API_KEY:40}}\n")
        (self.dir / "yml").write_text("key: {{OTHER:32:hex}}\n")
        return self.start(http=self.HTTP.format(dir=self.dir), location=where, rules=rules, **more)

    def as_client(self, ip, path="/", *args):
        return self.curl(path, "-H", f"X-Real-IP: {ip}", *args)

    def fetch(self, ip="192.0.2.1", path="/.env", *args):
        self.assertEqual(self.as_client(ip, path, *args), "200")
        return dict(re.findall(r"(\w+)[=:] ?(\w+)", self.body().decode()))

    def test_content_is_the_same_for_everyone_and_nobody_is_held_for_reading(self):
        self.begin(rules=BASE + 'SecRule REQUEST_URI "@contains .env" "id:50,phase:1,deny"\n')
        first = self.fetch("192.0.2.1")
        self.assertEqual((len(first["DB_PASSWORD"]), len(first["API_KEY"])), (24, 40))
        self.assertEqual(self.fetch("192.0.2.2"), first)
        self.assertEqual(self.as_client("192.0.2.1"), "200")
        self.assertEqual([p for p, _ in Backend.seen], ["/"])
        self.assertEqual([(e["action"], e["reason"], e["status"]) for e in self.events()], [("answered", "decoy", 200)] * 2)

    def test_answer_looks_like_a_static_file(self):
        (self.dir / "html").mkdir()
        (self.dir / "html" / "real").write_text("x" * 20)
        self.begin(server="location = /real { }")
        def heads(path, *args):
            out = subprocess.run(["curl", "-s", "-o", "/dev/null", "-D", "-", *args, f"http://127.0.0.1:{self.port}{path}"], capture_output=True, text=True).stdout
            return [line.split(":")[0] if ":" in line else line for line in out.splitlines()]
        for args in ([], ["-I"], ["-r", "0-3"], ["-d", "a=1"], ["-H", "If-Modified-Since: Fri, 01 Jan 2100 00:00:00 GMT"], ["-H", "If-None-Match: x"]):
            self.assertEqual(heads("/.env", *args), heads("/real", *args), args)

    def test_use_is_refused_and_names_who_read_the_file(self):
        self.begin()
        key = self.fetch("192.0.2.1")["API_KEY"]
        self.fetch("2001:db8::7")
        self.fetch("192.0.2.3", "/old/config.yml")
        self.assertEqual(self.as_client("192.0.2.9", "/api", "-H", f"Authorization: Bearer {key}"), "403")
        self.assertEqual(self.as_client("192.0.2.9"), "403")
        # Only reported: anyone could have been made to download it.
        self.assertEqual(self.as_client("192.0.2.1"), "200")
        used = self.events()[3]
        self.assertEqual((used["reason"], used["planted"]), ("decoy_credential", ["API_KEY"]))
        self.assertEqual(sorted((f["client"], f["path"]) for f in used["fetched_by"]), [("192.0.2.1", "/.env"), ("2001:db8::7", "/.env")])
        self.assertLess(used["fetched_by"][0]["seconds_ago"], 30)
        self.assertNotIn(key, self.log("events.log") + self.log())
        self.assertEqual([p for p, _ in Backend.seen], ["/"])
        time.sleep(3.1)
        self.assertEqual(self.as_client("192.0.2.9"), "200")

    def test_a_credential_reported_in_detection_mode_is_refused_after_a_redirect(self):
        proxy = "proxy_pass http://127.0.0.1:%d;" % self.backend.server_port
        own = "tripfuse_rules_file rules.conf;"
        self.begin(server=f"location /a {{ tripfuse detect; {own} try_files /nope /b; }} location /b {{ tripfuse on; {own} {proxy} }}")
        key = self.fetch()["API_KEY"]
        self.assertEqual(self.as_client("192.0.2.9", f"/a?k={key}"), "403")
        self.assertEqual((self.events()[-1]["action"], self.events()[-1]["reason"]), ("blocked", "decoy_credential"))

    def test_error_page_for_a_part_that_does_not_exist(self):
        (self.dir / "html").mkdir()
        (self.dir / "html/part").write_text("no such part")
        own = "tripfuse_rules_file rules.conf; "
        for where in ("recursive_error_pages on; error_page 416 @range; location @range { tripfuse on; %s try_files /part =500; }" % own,
                      "error_page 416 /part; location = /part { tripfuse detect; %s }" % own):
            with self.subTest(where):
                (self.dir / "error.log").write_text("")
                self.begin(server="root html; " + where)
                self.assertEqual(self.as_client("192.0.2.1", "/.env", "-r", "9999-"), "416")
                self.assertEqual(self.body(), b"no such part")
                self.assertEqual([(e["action"], e["reason"], e["status"]) for e in self.events()[-1:]], [("answered", "decoy", 416)])
                self.assertEqual(self.log().count("decoy file sent"), 1)
                self.stop()

    def test_one_file_can_lead_to_the_next(self):
        (self.dir / "next").write_text("password: {{DB_PASSWORD:24}}\ntoken: {{NEXT:32}}\n")
        (self.dir / "secret").write_text("s" * 40)
        (self.dir / "yml").write_text("key: {{OTHER:32:hex}}\n")
        (self.dir / "env").write_text("DB_PASSWORD={{DB_PASSWORD:24}}\n# moved to /ops/7f3a/db.yml\n")
        self.start(http=self.HTTP.format(dir=self.dir) + " tripfuse_decoy_file /ops/7f3a/db.yml next;", location=self.WHERE)
        first, second = self.fetch("192.0.2.1"), self.fetch("192.0.2.1", "/ops/7f3a/db.yml")
        # A contradiction between files would give them away.
        self.assertEqual(first["DB_PASSWORD"], second["password"])
        self.fetch("192.0.2.2")
        used = lambda value: (self.as_client("192.0.2.9", f"/?k={value}"), sorted((f["client"], f["path"]) for f in self.events()[-1]["fetched_by"]))[1]
        self.assertEqual(used(second["token"]), [("192.0.2.1", "/ops/7f3a/db.yml")])
        self.assertEqual(used(second["password"]), [("192.0.2.1", "/.env"), ("192.0.2.1", "/ops/7f3a/db.yml"), ("192.0.2.2", "/.env")])

    def test_a_held_client_can_still_take_the_bait(self):
        self.begin(where=self.WHERE.replace("zone=t hold=2s", "zone=t paths=3 errors=3 hold=60s"))
        for i in range(4):
            self.as_client("192.0.2.1", f"/missing/{i}")
        self.assertEqual(self.as_client("192.0.2.1"), "403")
        key = self.fetch("192.0.2.1")["API_KEY"]
        self.assertEqual([(e["action"], e["reason"]) for e in self.events()[-2:]], [("blocked", "held"), ("answered", "decoy")])
        self.assertEqual(self.as_client("192.0.2.1", "/.env?a=attack"), "403")
        self.assertEqual(self.as_client("192.0.2.1"), "403")
        self.as_client("192.0.2.9", "/", "-H", f"X-Api-Key: {key}")
        self.assertEqual([f["client"] for f in self.events()[-1]["fetched_by"]], ["192.0.2.1"])

    WATCH = WHERE + " tripfuse_decoy_use watch;"

    def test_watched_use_looks_like_any_wrong_credential(self):
        self.begin(where=self.WATCH, rules=BASE + 'SecRule TX:client_watched "@eq 1" "id:54,phase:1,pass,log"\n',
                   server="location /routed { %s add_header X-Key $tripfuse_decoy_key always; add_header X-Watched $tripfuse_watched always; proxy_pass http://127.0.0.1:%d; }" % (self.WATCH, self.backend.server_port))
        key = self.fetch("192.0.2.1")["API_KEY"]
        def answer(ip, path, value):
            out = self.curl(path, "-i", "-H", f"X-Real-IP: {ip}", "-H", f"X-Api-Key: {value}", code=False)
            return "".join(l for l in out.splitlines(True) if not l.startswith("Date:"))
        for path in ("/", "/missing"):
            self.assertEqual(answer("192.0.2.9", path, key), answer("192.0.2.8", path, "x" * 40))
        used, after = self.events()[1], (self.as_client("192.0.2.9"), self.events()[-1])
        self.assertEqual((used["action"], used["reason"], used["deliberate"], used["watched"], used["planted"]), ("detected", "decoy_credential", True, True, ["API_KEY"]))
        self.assertEqual([f["client"] for f in used["fetched_by"]], ["192.0.2.1"])
        self.assertEqual((after[0], after[1]["action"], after[1]["watched"], after[1]["rules"]), ("200", "passed", True, [{"id": 54, "in": "TX:client_watched"}]))
        self.assertNotIn("held", self.log())
        self.assertRegex(answer("192.0.2.9", "/routed", key), "X-Key: API_KEY\r?\n?.*\n?X-Watched: 1")
        self.assertNotIn("X-Key", answer("192.0.2.7", "/routed", "x"))
        # Rules hold for it as for everyone.
        self.assertEqual(self.as_client("192.0.2.9", "/?a=attack"), "403")
        time.sleep(3.1)
        n = len(self.events())
        self.as_client("192.0.2.9")
        self.assertEqual(len(self.events()), n)

    def use(self, ip, path, *args):
        """Sends a request and a harmless one after it. Returns the event of the first and whether the second was watched."""
        status = self.as_client(ip, path, *args)
        self.as_client(ip, "/after")
        events = [e for e in self.events() if e["client"] == ip]
        self.assertEqual((events[0]["reason"], events[0]["status"]), ("decoy_credential", int(status)))
        return events[0], len(events) > 1 and events[1].get("watched", False)

    def test_whoever_tries_a_planted_password_is_watched(self):
        self.begin(where=self.WATCH)
        env = self.fetch()
        v, other = env["DB_PASSWORD"], env["API_KEY"]
        basic = base64.b64encode(f"admin:{v}".encode()).decode()
        form, json_type = f"user=admin&password={v}", ("-H", "Content-Type: application/json")
        browser = ("-A", "Mozilla/5.0 (X11; Linux x86_64)")
        here = f"http://127.0.0.1:{self.port}"
        for n, (args, places, watched) in enumerate([
            (("/login", "-d", form), ["body"], True),
            (("/login", *browser, "-H", f"Origin: {here}", "-H", "Sec-Fetch-Site: same-origin", "-e", here + "/login", "-d", form), ["body"], True),
            (("/login", *json_type, "-d", '{"password":"%s"}' % v), ["body"], True),
            (("/login", *json_type, "-d", '{"password":"\\u%04x%s"}' % (ord(v[0]), v[1:])), ["body"], True),
            (("/login", "-F", f"password={v}"), ["body"], True),
            (("/", "-H", f"X-Shop-Token: v1/{v}"), ["header"], True),
            (("/", "-H", f"Authorization: Basic {basic}"), ["basic"], True),
            # Known from the URL already, and then again where it counts.
            (("/login?k=" + v, "-d", form), ["url", "body"], True),
            (("/login?k=" + other, "-d", form), ["url", "body"], True),
            (("/login", "-H", f"Cookie: c={v}", "-d", form), ["cookie", "body"], True),
            # A link, or a page of somebody else, can do all of this to an innocent visitor.
            (("/?k=" + v,), ["url"], False),
            (("/" + v,), ["url"], False),
            (("/", "-e", f"{here}/?k={v}"), ["url"], False),
            (("/", "-H", f"X-Original-Args: k={v}"), ["url"], False),
            (("/", "-H", f"Host: {v}.evil.test"), ["url"], False),
            (("/", "-H", f"HX-Current-URL: {here}/?k={v}"), ["url"], False),
            (("/", "-H", f"Cookie: c={v}"), ["cookie"], False),
            (("/", "-H", f"Cookie: c=%{ord(v[0]):02x}{v[1:]}"), ["cookie"], False),
            (("/", *browser, "-H", f"Authorization: Basic {basic}"), ["basic"], False),
            (("/", "-H", "Sec-Fetch-Site: none", "-H", f"Authorization: Basic\t{basic}"), ["basic"], False),
            (("/login", "-H", "Sec-Fetch-Site: cross-site", "-d", form), ["body"], False),
            (("/login", "-H", "Origin: https://evil.test", "-d", form), ["body"], False),
            (("/login", "-H", "Origin: null", "-d", form), ["body"], False),
            (("/login", "-e", "http://evil.test/", "-d", form), ["body"], False),
            (("/login", "-e", f"{here}@evil.test/", "-d", form), ["body"], False),
        ]):
            with self.subTest(args):
                event, after = self.use(f"192.0.2.{n + 10}", *args)
                self.assertEqual((event["places"], event.get("watched", False), after, event["deliberate"]), (places, watched, watched, False))

    def test_a_planted_password_is_no_reason_to_hold(self):
        self.begin()
        v = self.fetch()["DB_PASSWORD"]
        for n, args in enumerate([("-d", f"password={v}"), ("-H", f"X-Shop-Token: {v}"), ("-u", f"admin:{v}")]):
            ip = f"192.0.2.{n + 10}"
            self.assertEqual([self.as_client(ip, "/login", *args), self.as_client(ip)], ["403", "200"], args)

    def test_event_says_how_many_downloads_the_list_of_readers_leaves_out(self):
        self.begin()
        for n in range(20):
            key = self.fetch(f"198.51.100.{n}")["API_KEY"]
        self.fetch("198.51.100.1", "/old/config.yml")
        self.as_client("192.0.2.9", "/", "-H", f"X-Api-Key: {key}")
        self.assertEqual((self.events()[-1]["downloads"], len(self.events()[-1]["fetched_by"])), (20, 8))

    def test_warning_when_nobody_would_look_into_a_login_form(self):
        for value, warned in ("Off", True), ("On", False):
            out = self.begin(rules=BASE.replace("SecRequestBodyAccess On", "SecRequestBodyAccess " + value), check=False)
            self.assertEqual((out.returncode, out.stderr.count('without "SecRequestBodyAccess On"')), (0, int(warned)))

    def test_location_that_refuses_after_one_that_watches(self):
        rules = "tripfuse_rules_file rules.conf;"
        self.begin(server=f"location /a {{ {self.WATCH} try_files /none /b; }} location /b {{ {self.WHERE} proxy_pass http://127.0.0.1:{self.backend.server_port}; }}"
                          f"location /c {{ {self.WATCH} try_files /none /d; }} location /d {{ tripfuse on; {rules} tripfuse_decoy_use watch; proxy_pass http://127.0.0.1:{self.backend.server_port}; }}")
        key = self.fetch()["API_KEY"]
        self.assertEqual([self.as_client("192.0.2.9", "/a", "-H", f"X-Api-Key: {key}"), self.as_client("192.0.2.9")], ["403", "403"])
        self.assertEqual(self.as_client("192.0.2.8", "/c", "-H", f"X-Api-Key: {key}"), "200")
        self.assertEqual((self.events()[-1]["downloads"], self.events()[-1]["watched"]), (1, True))

    def test_somebody_elses_page_does_not_get_a_visitor_watched(self):
        self.begin(where=self.WATCH.replace("zone=t", "zone=t paths=5 errors=5"))
        key = self.fetch()["API_KEY"]
        self.assertEqual(self.as_client("192.0.2.9", f"/?k={key}"), "200")
        self.assertEqual((self.events()[-1]["deliberate"], self.events()[-1].get("watched")), (False, None))
        n = len(self.events())
        self.as_client("192.0.2.9")
        self.assertEqual(len(self.events()), n)
        # But the value does not buy the right to probe.
        for i in range(6):
            self.as_client("192.0.2.9", f"/missing/{i}?k={key}")
        self.assertEqual(self.as_client("192.0.2.9"), "403")

    def test_an_attack_that_seems_to_succeed(self):
        (self.dir / "passwd").write_text("root:x:0:0:root:/root:/bin/bash\napp:x:1000:1000::/srv/{{HOME:16:hex}}/shop:/bin/sh\n")
        agents = {"agents": [{"kind": "assistant", "names": ["HelpBot"], "networks": ["192.0.2.50/32"]}]}
        (self.dir / "agents.json").write_text(json.dumps(agents))
        self.HTTP = self.HTTP + " tripfuse_decoy_answer 60 passwd; tripfuse_decoy_answer 62 env;"
        # 60 only counts, as in the CRS, and 63 refuses.
        rules = BASE + ('SecRule ARGS "@contains etc/passwd" "id:60,phase:2,pass,log,setvar:tx.n=+5"\n'
                        'SecRule ARGS|REQUEST_HEADERS:X-File "@rx /shop/\\.env$" "id:62,phase:1,deny,nolog,status:410"\nSecRule TX:n "@ge 5" "id:63,phase:2,deny"\n')
        self.begin(where=self.WATCH + " tripfuse_agents agents.json; tripfuse_allow 192.0.2.60;", rules=rules)
        attack = "/view?file=../../../etc/passwd"
        self.assertEqual(self.as_client("192.0.2.1", attack), "200")
        home = re.search(r"/srv/(\w{16})/shop", self.body().decode())[1]
        out = self.curl(attack, "-i", "-H", "X-Real-IP: 192.0.2.2", code=False)
        self.assertRegex(out, r"(?s)^HTTP/1.1 200 .*Content-Type: text/plain\r?\n.*Cache-Control: no-store")
        self.assertNotRegex(out, "ETag|Last-Modified|Accept-Ranges")
        self.assertEqual([(e["action"], e["reason"], e["status"]) for e in self.events()], [("answered", "rule", 200)] * 2)
        # The next step of the same attack says who read the first answer.
        self.assertEqual(self.as_client("192.0.2.9", f"/view?file=../../srv/{home}/shop/.env"), "200")
        key = dict(re.findall(r"(\w+)=(\w+)", self.body().decode()))["API_KEY"]
        used = self.events()[-1]
        self.assertEqual((used["action"], used["planted"], sorted(f["client"] for f in used["fetched_by"])), ("answered", ["HOME"], ["192.0.2.1", "192.0.2.2"]))
        self.assertEqual({f["path"] for f in used["fetched_by"]}, {"rule 60"})
        self.as_client("192.0.2.10", "/", "-H", f"X-Api-Key: {key}")
        self.assertEqual([(f["client"], f["path"]) for f in self.events()[-1]["fetched_by"]], [("192.0.2.9", "rule 62")])
        # Everything else is refused as before.
        for args in ((attack, "-d", "a=1"), ("/view?file=attack",), (attack, "-H", "Sec-Fetch-Site: cross-site"), (attack, "-H", "Origin: https://elsewhere.test"),
                     (attack, "-H", "Referer: https://elsewhere.test/"), (attack, "-H", "Host: x.test", "-H", "Referer: http://x.test.elsewhere.test/"), (attack, "-H", "Referer: 1")):
            self.assertEqual(self.as_client("192.0.2.3", *args), "403", args)
        for own in ("http://x.test/a", "https://X.test:8443", "http://x.test"):
            self.assertEqual(self.as_client("192.0.2.3", attack, "-H", "Host: x.test", "-H", "Referer: " + own), "200", own)
        self.assertEqual(self.as_client("192.0.2.50", attack, "-A", "HelpBot"), "403")
        self.assertEqual(self.as_client("192.0.2.60", attack), "403")
        self.assertEqual(self.as_client("192.0.2.4", "/rule%2060"), "200")
        self.assertNotIn(b"root", self.body())
        self.assertFalse([p for p, _ in Backend.seen if "etc" in p])

    def test_answers_that_fail_or_do_not_arrive(self):
        self.HTTP = self.HTTP + " tripfuse_decoy_answer 60 env;"
        proxy = f"proxy_pass http://127.0.0.1:{self.backend.server_port};"
        self.begin(where=self.WHERE.replace("hold=2s", "hold=60s") + " error_page 400 @err;", server=f"location @err {{ tripfuse on; tripfuse_rules_file rules.conf; {proxy} }}",
                   rules=BASE.replace("SecRequestBodyAccess On", "SecRequestBodyAccess Off") + 'SecRule ARGS "@contains passwd" "id:60,phase:1,deny"\n')
        # A body that nginx rejects must not take the attack to the application.
        for path in ("/?f=passwd", "/.env"):
            with socket.create_connection(("127.0.0.1", self.port)) as c:
                c.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\nX-Real-IP: 192.0.2.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n".encode())
                self.assertIn(b" 400 ", c.makefile("rb").readline())
        self.assertEqual(Backend.seen, [])
        # Without the body nobody has read it.
        self.assertEqual(self.as_client("192.0.2.2", "/?f=passwd", "-I"), "200")
        key = self.fetch("192.0.2.3", "/?f=passwd")["API_KEY"]
        self.as_client("192.0.2.9", "/", "-H", f"X-Api-Key: {key}")
        self.assertEqual([f["client"] for f in self.events()[-1]["fetched_by"]], ["192.0.2.3"])
        self.assertEqual(self.as_client("192.0.2.9", "/.env?f=passwd"), "403")

    def test_the_key_is_the_one_in_the_header(self):
        self.begin(where=self.WATCH + " add_header X-Key $tripfuse_decoy_key always;")
        keys = self.fetch()
        out = self.curl(f"/?x={keys['DB_PASSWORD']}", "-i", "-H", "X-Real-IP: 192.0.2.9", "-H", f"X-Api-Key: {keys['API_KEY']}", code=False)
        self.assertIn("X-Key: API_KEY", out)

    def test_an_image_on_another_page_does_not_get_its_reader_held(self):
        self.begin(where=self.WHERE + " tripfuse_decoy /backup.sql;")
        self.assertEqual(self.as_client("192.0.2.9", "/backup.sql", "-H", "Sec-Fetch-Site: cross-site"), "404")
        self.assertEqual(self.as_client("192.0.2.9"), "200")
        self.assertEqual(self.as_client("192.0.2.9", "/backup.sql"), "404")
        self.assertEqual(self.as_client("192.0.2.9"), "403")

    def test_no_answers_to_attacks_in_detection_mode(self):
        self.HTTP = self.HTTP + " tripfuse_decoy_answer 10 env;"
        self.begin(where=self.WHERE.replace("on", "detect", 1))
        self.assertEqual((self.as_client("192.0.2.1", "/?a=attack"), self.body()), ("200", b"ok"))

    def test_every_way_to_send_it_is_noticed(self):
        self.begin()
        key = self.fetch()["DB_PASSWORD"]
        hidden = "%%%02x" % ord(key[0]) + key[1:]
        basic = lambda s: base64.b64encode(s.encode()).decode().rstrip("=")
        ways = [["/?k=" + key], ["/?k=" + hidden], ["/" + key], ["/", "-H", f"Cookie: s={key}"], ["/", "-H", f"X-Anything: a{key}b"],
                ["/", "-H", f"authorization: basic {basic('admin:' + key)}"], ["/", "-d", "user=a&p=" + hidden], ["/", "-F", "p=" + key],
                ["/", "-H", "Content-Type: application/json", "-d", '{"p":"\\u%04x%s"}' % (ord(key[0]), key[1:])], ["/", "-H", "Content-Type: text/plain", "-d", key]]
        for way in ways:
            self.assertEqual(self.as_client("192.0.2.9", *way), "403", way)
            # A link or form can do all of this, so the sender is not held.
            self.assertEqual(self.as_client("192.0.2.9"), "200", way)
        self.assertEqual({p for p, _ in Backend.seen}, {"/"})
        self.assertEqual([e["reason"] for e in self.events()[1:]], ["decoy_credential"] * len(ways))

    def test_other_pages_cannot_get_their_visitors_held(self):
        self.begin()
        key = self.fetch()["API_KEY"]
        for args in (["-H", f"Accept-Language: {key}"], ["-H", f"Authorization: Bearer {key}", "-H", "Sec-Fetch-Site: cross-site"],
                     ["-H", f"Authorization: Bearer {key}", "-H", "Origin: https://elsewhere.test"], ["-H", f"X-Original-URL: /?{key}"]):
            self.assertEqual(self.as_client("192.0.2.9", "/", *args), "403", args)
            self.assertEqual(self.as_client("192.0.2.9"), "200", args)
        # Nor named as readers.
        self.fetch("192.0.2.8", "/.env", "-H", "Sec-Fetch-Site: cross-site")
        self.as_client("192.0.2.9", "/", "-H", f"X-Api-Key: {key}")
        self.assertEqual([f["client"] for f in self.events()[-1]["fetched_by"]], ["192.0.2.1"])
        self.assertEqual(self.as_client("192.0.2.9"), "403")

    def test_links_on_other_pages_do_not_count_as_probing(self):
        self.begin(where=self.WHERE.replace("zone=t", "zone=t paths=5 errors=5"))
        key = self.fetch()["API_KEY"]
        for i in range(12):
            self.assertEqual(self.as_client("192.0.2.9", f"/p{i}?k={key}"), "403")
        self.assertEqual(self.as_client("192.0.2.9"), "200")

    def test_only_the_path_of_a_decoy_file_is_hidden_from_rules(self):
        self.begin(rules=BASE + 'SecRule REQUEST_URI_RAW|REQUEST_LINE "@rx zzz|\\.\\." "id:52,phase:1,deny,status:401"\nSecRule REQUEST_URI_RAW|REQUEST_LINE "@contains .env" "id:53,phase:1,deny,status:402"\n')
        key = self.fetch()["API_KEY"]
        def raw(target):
            with socket.create_connection(("127.0.0.1", self.port)) as c:
                c.sendall(f"GET {target} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
                return int(c.makefile("rb").readline().split()[1])
        for target, status in (("/.env", 200), ("/.env?a=b", 200), ("/.env#top", 200), ("http://x/.env", 200), ("/.env#zzz", 401), ("http://zzz/.env", 401),
                               ("/a/../.env", 401), ("/%2eenv", 200), (f"/.env#{key}", 403)):
            self.assertEqual(raw(target), status, target)

    def test_a_redirect_does_not_forget_that_somebody_else_sent_it(self):
        (self.dir / "nobody.conf").write_text("SecRuleEngine On\nSecRequestBodyAccess Off\n")
        detect = "tripfuse detect; tripfuse_tracker zone=t paths=5 errors=5 hold=60s;"
        self.begin(server=f"""
            location /trial {{ {detect} tripfuse_rules_file rules.conf; rewrite ^/trial(.*)$ /missing$1 break; proxy_pass http://127.0.0.1:{self.backend.server_port}; proxy_intercept_errors on; error_page 404 /e.html; }}
            location = /e.html {{ {detect} tripfuse_rules_file nobody.conf; root html; }}""")
        (self.dir / "html/e.html").write_text("none")
        key = self.fetch("192.0.2.1")["API_KEY"]
        for i in range(12):
            self.assertEqual(self.as_client("192.0.2.9", f"/trial/{i}", "-d", "p=" + key), "404")
        self.assertNotIn("machine-like probing", self.log())
        used = self.events()[-1]
        self.assertEqual((used["reason"], [f["client"] for f in used["fetched_by"]]), ("decoy_credential", ["192.0.2.1"]))

    def test_attacks_and_held_clients_get_the_same_answer_as_elsewhere(self):
        proxy = f"proxy_pass http://127.0.0.1:{self.backend.server_port};"
        self.begin(server=f"error_page 403 @err; location @err {{ {proxy} }}")
        self.assertEqual(self.as_client("192.0.2.1", "/.env?a=attack"), "403")
        key = self.fetch()["API_KEY"]
        self.assertEqual(self.as_client("192.0.2.9", "/", "-H", f"X-Api-Key: {key}"), "403")
        self.assertEqual(self.as_client("192.0.2.9"), "403")
        self.assertEqual(Backend.seen, [])
        self.assertEqual([(e["action"], e["reason"]) for e in self.events()],
                         [("blocked", "rule"), ("answered", "decoy"), ("blocked", "decoy_credential"), ("blocked", "held")])

    def test_value_that_a_rule_decoded_before(self):
        self.begin(rules=BASE + 'SecRule REQUEST_HEADERS "@contains zzz" "id:51,phase:1,pass,nolog,t:urlDecodeUni"\n')
        key = self.fetch()["API_KEY"]
        hidden = "%%%02x" % ord(key[0]) + key[1:]
        self.assertEqual(self.as_client("192.0.2.9", "/", "-H", f"X-A: {hidden}", "-H", "X-B: %7a", "-H", "Content-Type: application/json", "-d", json.dumps({"k": key})), "403")

    def test_many_readers_of_one_file_do_not_push_out_those_of_another(self):
        self.begin()
        other = self.fetch("192.0.2.200", "/old/config.yml")["key"]
        for i in range(40):
            key = self.fetch(f"198.51.100.{i}")["API_KEY"]
        self.as_client("192.0.2.9", "/?k=" + other)
        self.as_client("192.0.2.9", "/?k=" + key)
        first, second = self.events()[-2:]
        self.assertEqual(([f["client"] for f in first["fetched_by"]], len(second["fetched_by"])), (["192.0.2.200"], 8))

    def test_detection_mode_sends_nothing_but_reports_use(self):
        self.begin()
        key = self.fetch()["API_KEY"]
        self.stop()
        self.begin(where=self.WHERE.replace("on", "detect", 1))
        self.assertEqual(self.as_client("192.0.2.1", "/.env"), "200")
        self.assertEqual(self.body(), b"ok")
        self.assertEqual(self.as_client("192.0.2.1", "/?k=" + key), "200")
        self.assertEqual([(e["action"], e["reason"]) for e in self.events()][-2:], [("detected", "decoy"), ("detected", "decoy_credential")])

    def test_readers_are_still_named_after_an_error_page_without_tracker(self):
        (self.dir / "other.conf").write_text(BASE)
        self.begin(server=f"""
            location = /app {{ {self.WHERE.replace("on", "detect", 1)} proxy_pass http://127.0.0.1:{self.backend.server_port}/missing; proxy_intercept_errors on; error_page 404 /e.html; }}
            location = /e.html {{ tripfuse detect; tripfuse_rules_file other.conf; root html; }}""")
        (self.dir / "html/e.html").write_text("none")
        key = self.fetch("192.0.2.1")["API_KEY"]
        self.assertEqual((self.as_client("192.0.2.9", "/app", "-H", f"X-Api-Key: {key}"), self.body()), ("404", b"none"))
        used = self.events()[-1]
        self.assertEqual((used["reason"], [f["client"] for f in used["fetched_by"]]), ("decoy_credential", ["192.0.2.1"]))

    def test_redirect_from_a_trial_location_into_a_strict_one(self):
        self.begin(server="location /trial { tripfuse detect; tripfuse_rules_file rules.conf; try_files /nope /strict; }\n"
                          f"location /strict {{ tripfuse on; tripfuse_rules_file rules.conf; proxy_pass http://127.0.0.1:{self.backend.server_port}; }}")
        key = self.fetch()["API_KEY"]
        self.assertEqual(self.as_client("192.0.2.1", "/trial"), "200")
        self.assertEqual(self.as_client("192.0.2.1", "/trial?k=" + key), "403")

    def test_mistakes_stop_the_start(self):
        (self.dir / "s").write_text("s" * 40)
        (self.dir / "weak").write_text("s")
        (self.dir / "plain").write_text("nothing planted")
        (self.dir / "good").write_text("{{A:20}}")
        for text, why in (("tripfuse_decoy_file /a good;", "need tripfuse_decoy_secret"), ("tripfuse_decoy_secret weak; tripfuse_decoy_file /a good;", "at least 32"),
                          ("tripfuse_decoy_secret s; tripfuse_decoy_file /a plain;", "NAME:LENGTH"), ("tripfuse_decoy_secret s; tripfuse_decoy_file /a nosuch;", "nosuch"),
                          ("tripfuse_decoy_secret s; tripfuse_decoy_file /a good; tripfuse_decoy_file /a good;", "twice"),
                          ("tripfuse_decoy_secret s; tripfuse_decoy_file /a good; tripfuse_decoy /a;", "tripfuse_decoy and"),
                          ("tripfuse_decoy_secret s; tripfuse_decoy_answer x good;", "number of a rule"), ("tripfuse_decoy_secret s; tripfuse_decoy_answer 1 good; tripfuse_decoy_answer 1 good;", "twice")):
            r = self.start(server=text, check=False)
            self.assertNotEqual(r.returncode, 0, text)
            self.assertIn(why, r.stderr)


class Metrics(Base):
    ON = "tripfuse on; tripfuse_rules_file rules.conf; "
    SHOW = "location = /metrics { tripfuse_metrics; access_log off; } "
    RULES = BASE + 'SecRule ARGS "@contains note" "id:13,phase:2,pass,log"\n'

    def metrics(self):
        text = subprocess.run(["curl", "-s", f"http://127.0.0.1:{self.port}/metrics"], capture_output=True, text=True).stdout
        out = {}
        for line in text.splitlines():
            if line.startswith("#"):
                continue
            name, value = line.rsplit(" ", 1)
            self.assertNotIn(name, out)
            self.assertRegex(line, r'^[a-z_]+(\{[a-z]+="[^"]*"(,[a-z]+="[^"]*")*\})? [0-9.]+$')
            out[name] = float(value)
        return out

    def requests(self):
        return {tuple(re.findall('"(.*?)"', k)): v for k, v in self.metrics().items() if k.startswith("tripfuse_requests") and v}

    def test_counts_what_happened(self):
        self.start(http="tripfuse_tracker_zone t:1m;", rules=self.RULES, location=self.ON + "tripfuse_tracker zone=t hold=60s; tripfuse_decoy /.env;",
                   server=self.SHOW + "location /no { %s tripfuse_deny 127.0.0.1; } location /try { %s proxy_pass http://127.0.0.1:%d; }" % (self.ON, self.ON.replace("on", "detect", 1), self.backend.server_port))
        for path in ("/", "/", "/no", "/?a=attack", "/try?a=attack", "/?a=note", "/?a=note&b=attack", "/.env", "/"):
            self.curl(path)
        self.assertEqual(self.requests(), {("passed", ""): 3, ("blocked", "denied"): 1, ("blocked", "rule"): 2, ("detected", "rule"): 1, ("blocked", "decoy"): 1, ("blocked", "held"): 1})
        m = self.metrics()
        self.assertEqual((m['tripfuse_rule_hits_total{rule="10"}'], m['tripfuse_rule_hits_total{rule="13"}']), (3, 1))
        self.assertEqual((m['tripfuse_tracker_clients{zone="t"}'], m['tripfuse_tracker_holds_total{zone="t",mode="on"}'], m['tripfuse_tracker_holds_total{zone="t",mode="detect"}']), (1, 1, 0))
        self.assertEqual((self.curl("/metrics", "-I"), self.curl("/metrics", "-d", "a=1")), ("200", "405"))

    def test_nothing_is_lost_with_many_workers_and_a_reload(self):
        self.start(rules=self.RULES, server=self.SHOW, workers=4)
        load = [subprocess.Popen(["curl", "-s", "-Z", "--parallel-max", "8", "-o", "/dev/null", f"http://127.0.0.1:{self.port}/?a=note&n=[1-400]"], stderr=subprocess.DEVNULL) for _ in range(3)]
        time.sleep(0.1)
        os.kill(self.nginx.pid, signal.SIGHUP)
        self.assertEqual([p.wait() for p in load], [0] * 3)
        time.sleep(0.3)
        self.assertEqual(self.requests(), {("passed", ""): 1200})
        m = self.metrics()
        self.assertEqual(m['tripfuse_rule_hits_total{rule="13"}'], 1200)
        # One in 16, so 75, give or take six standard deviations.
        self.assertTrue(25 <= m["tripfuse_inspection_seconds_count"] <= 125, m["tripfuse_inspection_seconds_count"])
        buckets = [v for k, v in m.items() if "_bucket" in k]
        self.assertEqual(buckets, sorted(buckets))
        self.assertEqual(buckets[-1], m["tripfuse_inspection_seconds_count"])
        self.assertGreater(m["tripfuse_inspection_seconds_sum"], 0)

    def test_a_redirect_counts_one_request_and_the_rules_of_both(self):
        (self.dir / "other.conf").write_text('SecRuleEngine On\nSecRule ARGS "@contains note" "id:14,phase:1,pass,log"\n')
        self.start(rules=self.RULES, location=self.ON + "try_files /nope /other;",
                   server=self.SHOW + "location /other { tripfuse on; tripfuse_rules_file other.conf; proxy_pass http://127.0.0.1:%d; }" % self.backend.server_port)
        self.assertEqual(self.curl("/?a=note"), "200")
        m = self.metrics()
        self.assertEqual((self.requests(), m['tripfuse_rule_hits_total{rule="13"}'], m['tripfuse_rule_hits_total{rule="14"}']), ({("passed", ""): 1}, 1, 1))

    def test_more_rules_than_places(self):
        self.start(rules="SecRuleEngine On\n" + "".join(f'SecAction "id:{i},phase:1,pass,log"\n' for i in range(1, 2301)), server=self.SHOW)
        for _ in range(12):  # a request reports 200 at most
            self.assertEqual(self.curl("/"), "200")
        self.assertEqual(sum(v for k, v in self.metrics().items() if "rule_hits" in k), 2400)

    def test_blind_spots_and_agents(self):
        agents = [{"kind": "assistant", "names": [n], "networks": [net]} for n, net in (("HelpBot", "127.0.0.0/8"), ("FarBot", "192.0.2.0/24"))] + [{"kind": "tool", "names": ["SomeTool"]}]
        (self.dir / "agents.json").write_text(json.dumps({"agents": agents}))
        rules = self.RULES.replace("SecRequestBodyLimit 100000", "SecRequestBodyLimit 1000\nSecRequestBodyLimitAction ProcessPartial\nSecResponseBodyAccess On\nSecResponseBodyLimit 1000\nSecResponseBodyLimitAction ProcessPartial\nSecResponseBodyMimeType text/html")
        self.start(rules=rules + 'SecRule RESPONSE_BODY "@contains zzzy" "id:15,phase:4,deny"\n', location=self.ON + "tripfuse_agents agents.json;", server=self.SHOW)
        for args in (("/", "-A", "HelpBot"), ("/", "-A", "FarBot"), ("/", "-A", "FarBot"), ("/", "-A", "Firefox"), ("/", "-d", "a=" + "b" * 2000), ("/big",)):
            self.assertEqual(self.curl(*args), "200")
        m = self.metrics()
        self.assertEqual([m[f'tripfuse_agents_total{{result="{k}"}}'] for k in ("verified", "claimed", "invalid")], [1, 0, 2])
        self.assertEqual([m[f'tripfuse_not_inspected_total{{what="{k}"}}'] for k in ("request_rest", "response_rest", "response_compressed")], [1, 1, 0])

    def test_what_is_known_of_a_proxy_is_not_said_of_its_client(self):
        """The address changes in a location where nothing is inspected."""
        (self.dir / "agents.json").write_text(json.dumps({"agents": [{"kind": "assistant", "names": ["HelpBot"], "networks": ["127.0.0.0/8"]}]}))
        proxy = f"proxy_pass http://127.0.0.1:{self.backend.server_port}"
        self.start(http="tripfuse_tracker_zone t:1m; log_format e escape=none '$tripfuse_event'; log_format k '[$tripfuse_agent_kind]';",
                   location="tripfuse_allow 127.0.0.1; tripfuse_tracker zone=t paths=3 errors=3 hold=60s; try_files /nope /off$uri;",
                   server=self.SHOW + f"access_log {self.dir}/events.log e; "
                   f"location /off {{ tripfuse off; set_real_ip_from 127.0.0.1; real_ip_header X-Real-IP; {proxy}/missing; }} "
                   "location /early { tripfuse off; set_real_ip_from 127.0.0.1; real_ip_header X-Real-IP; mirror /copy; %s; } "
                   "location = /copy { internal; log_subrequest on; access_log %s/copy.log k; %s/; } "
                   "set $early $tripfuse_agent_kind; tripfuse on; tripfuse_rules_file rules.conf; tripfuse_agents agents.json;" % (proxy, self.dir, proxy))
        args = ("-A", "HelpBot", "-H", "X-Real-IP: 198.51.100.9")
        for i in range(5):
            self.assertEqual(self.curl(f"/{i}", *args), "404")
        last = json.loads(self.log("events.log").splitlines()[-1])
        self.assertEqual((last["client"], last.get("agent"), last.get("agent_kind")), ("198.51.100.9", None, None))
        m = self.metrics()
        self.assertEqual((m['tripfuse_agents_total{result="verified"}'], m['tripfuse_tracker_holds_total{zone="t",mode="on"}']), (0, 1))
        self.assertEqual(self.curl("/early", *args), "200")
        self.assertEqual(self.log("copy.log"), "[-]\n")

    def test_address_that_changes_on_the_way_through_a_location_that_is_off(self):
        rules = BASE + 'SecRule REMOTE_ADDR "@ipMatch 198.51.100.9" "id:20,phase:1,deny,status:402"\n'
        self.start(rules=rules, server="tripfuse on; tripfuse_rules_file rules.conf; recursive_error_pages on; "
                   "location /off { tripfuse off; set_real_ip_from 127.0.0.1; real_ip_header X-Real-IP; root html; error_page 404 /last; } "
                   f"location /last {{ proxy_pass http://127.0.0.1:{self.backend.server_port}; }}",
                   location="try_files /nope /off/x;")
        self.assertEqual([self.curl("/", "-H", f"X-Real-IP: 198.51.100.{n}") for n in (8, 9)], ["404", "402"])

    def test_a_tracker_zone_of_the_same_name_is_refused(self):
        out = self.start(http="tripfuse_tracker_zone tripfuse_metrics:1m;", server=self.SHOW, check=False)
        self.assertIn("already declared for a different use", out.stderr)


class Tls(Base):
    def setUp(self):
        super().setUp()
        subprocess.run([OPENSSL, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", self.dir / "k",
                        "-out", self.dir / "c", "-subj", "/CN=x", "-days", "2"], capture_output=True, check=True)
        self.listen = f"listen TLS ssl; http2 on; ssl_certificate {self.dir}/c; ssl_certificate_key {self.dir}/k;"

    def request(self, group):
        r = subprocess.run([OPENSSL, "s_client", "-connect", f"127.0.0.1:{self.tls}", "-groups", group, "-quiet"],
                           input=b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", capture_output=True, timeout=10)
        m = re.search(rb"HTTP/1.1 (\d+)", r.stdout)
        return m and int(m[1])

    def test_post_quantum_policy(self):
        if b"X25519MLKEM768" not in subprocess.run([OPENSSL, "list", "-kem-algorithms"], capture_output=True).stdout:
            self.skipTest("needs OpenSSL 3.5")
        base = "tripfuse on; tripfuse_rules_file rules.conf;"
        self.start(listen=self.listen, location=base + "tripfuse_pqc require;")
        self.assertEqual(self.request("X25519MLKEM768"), 200)
        self.assertEqual(self.request("X25519"), 403)
        self.assertEqual(self.curl("/"), "403")
        log = self.log("access.log").splitlines()
        self.assertEqual([l.split()[-1] for l in log], ["1", "0", "-"])
        self.stop()
        self.start(listen=self.listen, location=base + "tripfuse_pqc log;",
                   rules=BASE + 'SecRule TX:tls_group "@rx (?i)^x25519$" "id:50,phase:1,pass,log,msg:\'%{tx.tls_group}\'"\n')
        self.assertEqual(self.request("X25519"), 200)
        self.assertIn("not post-quantum", self.log())
        self.assertIn('[id "50"]', self.log())

    def test_http2(self):
        self.start(listen=self.listen, rules=BASE + 'SecRule &REQUEST_HEADERS:Host "@eq 0" "id:60,phase:1,deny,status:400"\n')
        u = f"https://127.0.0.1:{self.tls}"
        self.assertEqual(self.curl(u + "/?a=1", "-k", "--http2"), "200")
        self.assertEqual(self.curl(u + "/?a=attack", "-k", "--http2"), "403")
        self.assertEqual(self.curl(u + "/", "-k", "--http2", "-d", "a=attack"), "403")
        # A body of unknown length: without Content-Length, and HTTP/2 has no chunks.
        (self.dir / "body").write_text("a=attack")
        out = subprocess.run(f"cat {self.dir}/body | curl -s -k --http2 -o /dev/null -w '%{{http_code}}' -X POST -H 'Content-Type: application/x-www-form-urlencoded' -T - {u}/", shell=True, capture_output=True, text=True)
        self.assertEqual(out.stdout, "403")


class Operations(Base):
    def test_bad_configuration_is_refused(self):
        for rules, text in ((BASE + "SecRule ARGS \"@rx (\" \"id:70\"\n", "line 9"), ("SecRule NOPE \"@rx x\" \"id:1\"", "unsupported variable"),
                            ("SecFoo On", "unsupported directive"), ('SecRule ARGS "@fuzzyHash x" "id:1"', "unsupported operator")):
            r = self.start(rules=rules, check=False)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn(text, r.stderr)
        self.assertIn("no rules", self.start(location="tripfuse on;", check=False).stderr)

    def test_rules_add_up_and_can_be_switched_off(self):
        self.start(http="tripfuse on; tripfuse_rules_file rules.conf;", location="",
                   server='''location /more { tripfuse_rules 'SecRule ARGS "@contains extra" "id:80,phase:2,deny"'; return 200; } location /off { tripfuse off; proxy_pass http://127.0.0.1:%d; }''' % self.backend.server_port)
        self.assertEqual(self.curl("/?a=attack"), "403")
        self.assertEqual(self.curl("/?a=extra"), "200")
        self.assertEqual(self.curl("/off?a=attack"), "200")

    def test_reload_under_load(self):
        self.start(http="tripfuse_tracker_zone t:1m;", location="tripfuse on; tripfuse_rules_file rules.conf; tripfuse_tracker zone=t paths=200 errors=100000 hits=100000;")
        stop, codes = threading.Event(), []

        def load():
            while not stop.is_set():
                codes.append((self.curl("/?a=attack"), self.curl("/?a=fine")))
        threads = [threading.Thread(target=load) for _ in range(4)]
        [t.start() for t in threads]
        for _ in range(8):
            time.sleep(0.3)
            self.nginx.send_signal(signal.SIGHUP)
        time.sleep(0.5)
        stop.set()
        [t.join() for t in threads]
        self.assertGreater(len(codes), 10)
        self.assertEqual(set(codes), {("403", "200")})


if __name__ == "__main__":
    unittest.main()
