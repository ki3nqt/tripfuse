#!/usr/bin/env python3
"""seeds.py CRS_DIR: first inputs for the fuzz targets, from the CRS rules and tests."""
import hashlib, re, sys
from pathlib import Path
import yaml

crs, corpus = Path(sys.argv[1]), Path(__file__).parent / "corpus"


def put(target, data):
    data = data if isinstance(data, bytes) else data.encode("utf-8", "surrogateescape")
    d = corpus / target
    d.mkdir(parents=True, exist_ok=True)
    (d / hashlib.sha1(data).hexdigest()).write_bytes(data)


for f in sorted((crs / "tests/regression/tests").rglob("*.yaml")):
    for test in (yaml.safe_load(f.read_text()) or {}).get("tests", []):
        for stage in test["stages"]:
            i = stage.get("input", {})
            headers, body = i.get("headers") or {}, str(i.get("data") or "")
            text = f'{i.get("method", "GET")} {i.get("uri", "/")} {i.get("version", "HTTP/1.1")}\n'
            put("request", text + "".join(f"{k}: {v}\n" for k, v in headers.items()) + "\n" + body)
            put("transforms", "\x02\x05\x06\x10" + (body or str(i.get("uri", "/"))))
            ctype = str(next((v for k, v in headers.items() if k.lower() == "content-type"), ""))
            if body:
                kind = b"\0" if "multipart" in ctype else b"\1" if "json" in ctype else b"\2" if "xml" in ctype else b"\3"
                put("bodies", kind + (ctype.encode() + b"\n" if kind == b"\0" else b"") + body.encode("utf-8", "surrogateescape"))
for f in (crs / "rules").glob("*.conf"):
    text = re.sub(r"(?m)^#.*\n", "", f.read_text()).replace("\\\n", " ")
    for rule in text.split("\n"):
        # Chains are cut apart, so make each link a rule of its own.
        if rule.strip().startswith("SecRule ") and "File" not in rule and "skipAfter" not in rule:
            put("rules", re.sub(r"\bchain\b,?|,\s*chain\b", "", re.sub(r"\s+", " ", rule.strip())) + "\n\nGET /?a=1%27+or+1=1 HTTP/1.1\nHost: a\n\n")
put("rules", 'MainRule "str:select" "msg:sql" "mz:ARGS|BODY|URL|$HEADERS_VAR:Cookie" "s:$SQL:4" id:1000;\nCheckRule "$SQL >= 8" BLOCK;\nBasicRule wl:1000 "mz:$ARGS_VAR:q";\n\nGET /?q=select HTTP/1.1\n\n')
put("agents", '\0{"agents":[{"url":"https://a.example","keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}],"kind":"search","names":["examplebot"],"networks":["192.0.2.0/24"]}]}')
put("agents", '\1Signature-Agent: "https://a.example"\nSignature-Input: sig=("@authority" "signature-agent");created=1735689600;expires=1735693200;keyid="kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";alg="ed25519";tag="web-bot-auth"\nSignature: sig=:AAAA:\nUser-Agent: examplebot')
put("agents", "\2192.0.2.0/24")
put("agents", "\0032001:db8::/32")
put("agents", "\3DB_PASSWORD={{password:16:hex}}\nAPI_KEY={{key:32}}\n")
print({d.name: sum(1 for _ in d.iterdir()) for d in corpus.iterdir()})
