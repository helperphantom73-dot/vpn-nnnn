#!/usr/bin/env python3
"""
اعتبارسنجی ساختار هر outbound با `sing-box check` (بدون هیچ اتصال شبکه‌ای).
اگر sing-box نصب نباشد، فهرست بدون تغییر می‌ماند و validated=false ثبت می‌شود.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

SB = os.environ.get("SINGBOX") or shutil.which("sing-box")


def check(cfg):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(cfg, f)
        path = f.name
    try:
        r = subprocess.run([SB, "check", "-c", path], capture_output=True, timeout=30)
        return r.returncode == 0, (r.stderr or r.stdout).decode("utf-8", "ignore").strip()
    except Exception as e:
        return False, str(e)
    finally:
        os.unlink(path)


def save(data, meta):
    with open("out/servers.json", "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, separators=(",", ":"))
    with open("out/meta.json", "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, separators=(",", ":"))


def main():
    data = json.load(open("out/servers.json", encoding="utf-8"))
    meta = json.load(open("out/meta.json", encoding="utf-8"))
    if not SB or not os.path.exists(SB):
        print("sing-box not found: skipping validation")
        meta["validated"] = False
        save(data, meta)
        return
    ok, msg = check({"log": {"level": "error"}, "outbounds": [{"type": "direct", "tag": "d"}]})
    if not ok:
        print("sing-box sanity check failed, skipping validation:", msg)
        meta["validated"] = False
        save(data, meta)
        return

    servers = data["servers"]

    def one(s):
        return check({"log": {"level": "error"}, "outbounds": [s["ob"]]})

    with ThreadPoolExecutor(8) as ex:
        results = list(ex.map(one, servers))
    good = [s for s, (ok, _) in zip(servers, results) if ok]
    bad = [(s, m) for s, (ok, m) in zip(servers, results) if not ok]
    print(f"valid={len(good)} invalid={len(bad)}")
    for s, m in bad[:5]:
        print(f"  invalid sample [{s['proto']}/{s['net']}]: {m[:200]}")
    print("invalid by proto:", dict(Counter(s["proto"] for s, _ in bad)))
    if not good:
        print("all outbounds failed validation: keeping list unvalidated")
        meta["validated"] = False
        save(data, meta)
        return
    data["servers"] = good
    meta["count"] = len(good)
    meta["validated"] = True
    meta["dropped_invalid"] = len(bad)
    meta["by_proto"] = dict(Counter(s["proto"] for s in good))
    save(data, meta)


if __name__ == "__main__":
    main()
