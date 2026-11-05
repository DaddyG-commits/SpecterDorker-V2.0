#!/usr/bin/env python3
import base64, pathlib, sys
here = pathlib.Path(__file__).resolve().parent
parts = sorted(here.glob("p*.b64"))
if not parts:
    print("[-] No p*.b64 chunks — ask Grok to push full dorker.py")
    sys.exit(1)
data = "".join(p.read_text().strip() for p in parts)
code = base64.b64decode(data)
out = here / "dorker.py"
out.write_bytes(code)
print(f"[+] Wrote {out} ({len(code)} bytes)")
compile(code, str(out), "exec")
print("[+] OK — put today's proxy in proxies.txt then: python3 dorker.py")
