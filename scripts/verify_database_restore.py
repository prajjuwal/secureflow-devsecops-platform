"""Verify a restored SecureFlow database without exposing its connection details.

This script intentionally performs only read-only checks. It is designed to run
as a manually invoked Kubernetes Job after an operator has completed a managed
database restore; it does not create backups or alter schema/data.
"""

from __future__ import annotations

import os
import sys

from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError


class RestoreVerificationError(RuntimeError):
    """A restored database cannot satisfy the minimum post-restore checks."""


def verify_database_restore(database_url: str) -> str:
    """Return the applied Alembic revision after read-only connectivity checks."""
    if not database_url.strip():
        raise RestoreVerificationError("DATABASE_URL must be configured")

    engine = create_engine(database_url, pool_pre_ping=True)
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
            revision = connection.scalar(text("SELECT version_num FROM alembic_version"))
    except SQLAlchemyError as exc:
        raise RestoreVerificationError(
            "database connectivity or migration revision check failed"
        ) from exc
    finally:
        engine.dispose()

    if not isinstance(revision, str) or not revision.strip():
        raise RestoreVerificationError("database does not contain a usable Alembic revision")
    return revision


def main() -> int:
    try:
        revision = verify_database_restore(os.environ.get("DATABASE_URL", ""))
    except RestoreVerificationError as exc:
        print(f"Post-restore verification failed: {exc}", file=sys.stderr)
        return 1
    print(f"Post-restore verification passed; Alembic revision: {revision}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
