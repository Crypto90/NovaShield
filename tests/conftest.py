# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
import os
import tempfile

import pytest

_tmp = tempfile.mkdtemp(prefix="novashield-test-")
os.environ["NOVASHIELD_DATA_DIR"] = _tmp
os.environ["NOVASHIELD_SECRET_KEY"] = "test-secret-key-for-unit-tests-only-0123456789"
os.environ["NOVASHIELD_DATABASE_URL"] = f"sqlite:///{_tmp}/test.db"
os.environ["NOVASHIELD_WATCHDOG_SECONDS"] = "0"  # tests that exercise the watchdog start their own


@pytest.fixture(scope="session", autouse=True)
def database():
    from novashield import engine
    from novashield.db import init_engine

    init_engine(os.environ["NOVASHIELD_DATABASE_URL"])
    engine.REACH_AGAIN_S = 0  # nobody waits for the second attempt
    yield
