# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""NovaShield - security posture, hardening and health platform for your server fleet."""

import warnings

# asyncssh still imports deprecated DSA types from cryptography; harmless noise for users.
warnings.filterwarnings("ignore", message=".*DSA is deprecated.*")

# Version scheme: every part is one digit - 0.4.9 is followed by 0.5.0, 0.9.9 by 1.0.0 (never 0.4.10).
# A published version tag is never moved: a broken build gets the next number.
__version__ = "0.6.2"
SUPPORT_URL = "https://ko-fi.com/crypto90"  # support the project
