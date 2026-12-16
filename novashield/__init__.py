# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""NovaShield - security posture, hardening and health platform for your server fleet."""

import warnings

# asyncssh still imports deprecated DSA types from cryptography; harmless noise for users.
warnings.filterwarnings("ignore", message=".*DSA is deprecated.*")

__version__ = "0.4.10"
SUPPORT_URL = "https://ko-fi.com/crypto90"  # support the project
