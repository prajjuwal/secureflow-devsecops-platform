"""Generate a development-only local JWT without writing any secret to disk."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from uuid import UUID

ROOT = Path(__file__).resolve().parents[1]
for source_root in [ROOT / "packages" / "domain" / "src", ROOT / "packages" / "security" / "src"]:
    sys.path.insert(0, str(source_root))

from devsecops_domain.enums import Role  # noqa: E402
from devsecops_security.auth import issue_local_development_token  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--subject", required=True)
    parser.add_argument("--tenant-id", required=True, type=UUID)
    parser.add_argument(
        "--role", action="append", required=True, choices=[role.value for role in Role]
    )
    parser.add_argument("--expires-minutes", type=int, default=60)
    parser.add_argument("--issuer", default=os.getenv("LOCAL_AUTH_ISSUER", "secureflow-local"))
    parser.add_argument("--audience", default=os.getenv("LOCAL_AUTH_AUDIENCE", "secureflow-api"))
    args = parser.parse_args()
    secret = os.getenv("LOCAL_AUTH_SECRET")
    if not secret or secret.startswith("replace-with-"):
        parser.error("Set a non-placeholder LOCAL_AUTH_SECRET in the environment.")
    token = issue_local_development_token(
        subject=args.subject,
        tenant_id=args.tenant_id,
        roles=[Role(value) for value in args.role],
        secret=secret,
        issuer=args.issuer,
        audience=args.audience,
        expires_in_minutes=args.expires_minutes,
    )
    print(token)


if __name__ == "__main__":
    main()
