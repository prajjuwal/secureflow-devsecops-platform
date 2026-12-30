"""Write FastAPI's generated OpenAPI document after dependencies are installed."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for source_root in [
    ROOT / "apps" / "api" / "src",
    ROOT / "packages" / "domain" / "src",
    ROOT / "packages" / "risk-engine" / "src",
    ROOT / "packages" / "security" / "src",
]:
    sys.path.insert(0, str(source_root))

from devsecops_api.app import create_app  # noqa: E402
from devsecops_api.settings import Settings  # noqa: E402

output = ROOT / "docs" / "api" / "openapi.json"
app = create_app(Settings(environment="test", database_url="sqlite://", auto_create_schema=False))
output.write_text(json.dumps(app.openapi(), indent=2, sort_keys=True), encoding="utf-8")
print(output)
