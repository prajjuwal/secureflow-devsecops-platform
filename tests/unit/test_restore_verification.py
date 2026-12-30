"""Read-only post-restore verification tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from scripts.verify_database_restore import RestoreVerificationError, verify_database_restore
from sqlalchemy import create_engine, text


def _database_url(path: Path) -> str:
    return f"sqlite:///{path.as_posix()}"


def test_post_restore_verification_checks_connectivity_and_revision(tmp_path: Path) -> None:
    database_url = _database_url(tmp_path / "restored.db")
    engine = create_engine(database_url)
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL)"))
        connection.execute(text("INSERT INTO alembic_version (version_num) VALUES ('20261201_01')"))
    engine.dispose()

    assert verify_database_restore(database_url) == "20261201_01"


@pytest.mark.security
def test_post_restore_verification_rejects_missing_or_unmigrated_database(tmp_path: Path) -> None:
    with pytest.raises(RestoreVerificationError, match="DATABASE_URL"):
        verify_database_restore("")

    with pytest.raises(RestoreVerificationError, match="migration revision"):
        verify_database_restore(_database_url(tmp_path / "unmigrated.db"))
