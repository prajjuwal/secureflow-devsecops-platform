"""Structured logging must preserve correlation while redacting secret-bearing fields."""

from __future__ import annotations

import json
import logging

from devsecops_observability.logging import JsonRedactingFormatter, correlation_context


def test_json_formatter_redacts_extra_fields_and_propagates_correlation() -> None:
    record = logging.makeLogRecord(
        {
            "name": "secureflow.test",
            "levelno": logging.INFO,
            "levelname": "INFO",
            "msg": "connector received Authorization=Bearer synthetic-token",
            "args": (),
            "connector_id": "safe-identifier",
            "raw_payload": {"token": "must-not-appear"},
        }
    )

    with correlation_context("11111111-1111-1111-1111-111111111111"):
        payload = json.loads(JsonRedactingFormatter().format(record))

    assert payload["correlation_id"] == "11111111-1111-1111-1111-111111111111"
    assert payload["connector_id"] == "safe-identifier"
    assert payload["raw_payload"] == "[REDACTED]"
    assert "synthetic-token" not in payload["message"]
    assert "Bearer [REDACTED]" in payload["message"]
