"""Generic signed-webhook verification for connector adapters.

Vendor adapters must translate their documented signature protocol into this
verified generic callback.  This module intentionally does not infer any
vendor-specific header or signing scheme.
"""

from __future__ import annotations

import hmac
import time
from hashlib import sha256


class WebhookVerificationError(ValueError):
    """Raised for malformed, expired, or incorrectly signed callbacks."""


def verify_hmac_sha256_webhook(
    *,
    body: bytes,
    signature: str | None,
    timestamp: str | None,
    secret: str | None,
    max_age_seconds: int = 300,
    now: float | None = None,
) -> None:
    """Verify ``sha256=<hex>`` over ``<unix timestamp>.<raw body>``.

    A timestamp and constant-time comparison prevent simple callback replay and
    signature-oracle behavior.  Event-level replay protection belongs in the
    tenant-scoped database receipt table.
    """

    if not body or not signature or not timestamp or not secret:
        raise WebhookVerificationError("webhook authentication data is missing")
    if max_age_seconds < 1:
        raise ValueError("max_age_seconds must be positive")
    try:
        observed_at = int(timestamp)
    except ValueError as exc:
        raise WebhookVerificationError("webhook timestamp is malformed") from exc
    current_time = time.time() if now is None else now
    if abs(current_time - observed_at) > max_age_seconds:
        raise WebhookVerificationError("webhook timestamp is outside the allowed window")
    normalized_signature = signature.removeprefix("sha256=")
    if len(normalized_signature) != 64 or any(
        character not in "0123456789abcdefABCDEF" for character in normalized_signature
    ):
        raise WebhookVerificationError("webhook signature is malformed")
    message = timestamp.encode("ascii") + b"." + body
    expected = hmac.new(secret.encode("utf-8"), message, sha256).hexdigest()
    if not hmac.compare_digest(expected, normalized_signature.lower()):
        raise WebhookVerificationError("webhook signature is invalid")
