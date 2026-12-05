# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Container health check: exit 0 when the web server answers."""
import os
import ssl
import sys
import urllib.request

port = os.environ.get("NOVASHIELD_PORT", "8443")
scheme = "http" if os.environ.get("NOVASHIELD_TLS", "auto").lower() == "off" else "https"
try:
    ctx = ssl._create_unverified_context()  # noqa: S323 - local self-signed endpoint
    with urllib.request.urlopen(f"{scheme}://127.0.0.1:{port}/healthz", context=ctx, timeout=5) as r:
        sys.exit(0 if r.status == 200 else 1)
except Exception:  # noqa: BLE001
    sys.exit(1)
