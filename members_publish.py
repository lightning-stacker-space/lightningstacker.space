#!/usr/bin/env python3
"""Publish community wallet balances from LNbits to the members dashboard.

Runs on the Lightning node. Reads each wallet with its invoice/read key and
writes data.json; with --upload it also sends it to members_service.py.

Usage: members_publish.py CONFIG OUTPUT [--upload]

Config: a JSON file (mode 600) like
  {"lnbits": "http://127.0.0.1:5000",
   "wallets": [{"key": "<invoice/read key>"}, ...],
   "upload": {"url": "https://lss.example/data", "token": "<upload token>",
              "connect_ip": "<optional: reach the server at this address, e.g. its Tailscale IP>"}}
With --upload the file is sent to the dashboard server on every run, so a
server that lost its copy gets it back.
Only settled payments are published: time, amount, fee, memo, tag.
No keys, hashes, invoices or preimages are written.
Standard library only.
"""
import http.client
import json
import socket
import ssl
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


def get(base, path, key):
    req = urllib.request.Request(base + path, headers={"X-Api-Key": key})
    # LNbits is on localhost: never send the key through a proxy.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=30) as r:
        return json.load(r)


def iso(value):
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="seconds")
    return str(value)[:19] + "Z" if value else None


def wallet(base, key, page=500):
    info = get(base, "/api/v1/wallet", key)
    rows, offset = [], 0
    while True:
        batch = get(base, f"/api/v1/payments?limit={page}&offset={offset}", key)
        rows += batch
        if len(batch) < page:
            break
        offset += page
    payments = []
    for p in rows:
        status = p.get("status") or ("pending" if p.get("pending") else "success")
        if status != "success":
            continue
        payments.append({
            "time": iso(p.get("time") or p.get("created_at")),
            "sat": p["amount"] / 1000,
            "fee_sat": abs(p.get("fee") or 0) / 1000,
            "memo": (p.get("memo") or "")[:200],
            "tag": p.get("tag") or (p.get("extra") or {}).get("tag") or "",
        })
    payments.sort(key=lambda x: x["time"] or "", reverse=True)
    return {"name": info["name"], "balance_sat": info["balance"] / 1000, "payments": payments}


def upload(cfg, body):
    u = urllib.parse.urlparse(cfg["url"])
    port = u.port or (443 if u.scheme == "https" else 80)
    sock = socket.create_connection((cfg.get("connect_ip") or u.hostname, port), timeout=30)
    if u.scheme == "https":   # certificate is still checked against the URL's name
        sock = ssl.create_default_context().wrap_socket(sock, server_hostname=u.hostname)
    conn = http.client.HTTPConnection(u.hostname, port, timeout=30)
    conn.sock = sock
    conn.request("PUT", u.path, body=body, headers={
        "Authorization": "Bearer " + cfg["token"], "Content-Type": "application/json"})
    resp = conn.getresponse()
    resp.read()
    conn.close()
    if resp.status != 200:
        raise SystemExit(f"upload failed: HTTP {resp.status}")
    print("uploaded")


def main():
    cfg = json.loads(Path(sys.argv[1]).read_text())
    out = Path(sys.argv[2])
    data = {"wallets": [wallet(cfg["lnbits"].rstrip("/"), w["key"]) for w in cfg["wallets"]]}
    old = json.loads(out.read_text()) if out.exists() else {}
    if old.get("wallets") == data["wallets"]:
        print("unchanged")
    else:
        data["updated"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        tmp = out.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n")
        tmp.replace(out)
        print("written", out)
    if "--upload" in sys.argv[3:]:
        upload(cfg["upload"], out.read_bytes())


if __name__ == "__main__":
    main()
