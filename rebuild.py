#!/usr/bin/env python3
"""Rebuild dorker.py from base64 part files, then exec optional."""
import base64, pathlib, sys
here = pathlib.Path(__file__).resolve().parent
parts = sorted(here.glob("part_*.b64"))
if not parts:
    print("[-] No part_*.b64 files found"); sys.exit(1)
data = "".join(p.read_text().strip() for p in parts)
code = base64.b64decode(data)
out = here / "dorker.py"
out.write_bytes(code)
print(f"[+] Wrote {out} ({len(code)} bytes)")
compile(code, str(out), "exec")
print("[+] Syntax OK — run: python3 dorker.py")
