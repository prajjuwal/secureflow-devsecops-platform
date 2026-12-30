"""Security utility tests for secret redaction and outbound request controls."""

from __future__ import annotations

import pytest
from devsecops_security.redaction import redact_value
from devsecops_security.ssrf import OutboundTargetPolicy, UnsafeOutboundUrl, validate_outbound_url


def test_redaction_recursively_removes_sensitive_keys_and_token_values() -> None:
    payload = {
        "authorization": "Bearer top-secret-token",
        "nested": {
            "api_key": "super-secret-value",
            "note": "password=hunter2 and token:another-secret",
        },
        "items": [{"cookie": "session=secret"}, "safe"],
    }

    redacted = redact_value(payload)

    assert redacted["authorization"] == "[REDACTED]"
    assert redacted["nested"]["api_key"] == "[REDACTED]"
    assert "hunter2" not in redacted["nested"]["note"]
    assert "another-secret" not in redacted["nested"]["note"]
    assert redacted["items"][0]["cookie"] == "[REDACTED]"


@pytest.mark.security
@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("http://api.example.test/v1", "scheme"),
        ("https://127.0.0.1/v1", "loopback"),
        ("https://169.254.169.254/latest/meta-data", "link-local"),
        ("https://api.example.test:8443/v1", "port"),
        ("https://user:password@api.example.test/v1", "userinfo"),
        ("https://untrusted.example.test/v1", "allowlist"),
    ],
)
def test_outbound_connector_validation_fails_closed(url: str, reason: str) -> None:
    del reason
    policy = OutboundTargetPolicy(allowed_hosts=frozenset({"api.example.test"}))

    with pytest.raises(UnsafeOutboundUrl):
        validate_outbound_url(url, policy)


@pytest.mark.security
def test_outbound_connector_accepts_only_allowlisted_https_endpoint() -> None:
    policy = OutboundTargetPolicy(allowed_hosts=frozenset({"api.example.test"}))

    assert validate_outbound_url("https://api.example.test/v1/findings", policy) == (
        "https://api.example.test/v1/findings"
    )
