"""Encrypted local evidence storage for development and isolated deployments.

The API deliberately does not expose this store.  It is a write/read abstraction
for trusted workers only; callers receive metadata and a stable reference.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID, uuid4

from cryptography.fernet import Fernet, InvalidToken


class EvidenceStoreError(RuntimeError):
    """Raised when protected evidence cannot be stored or decrypted."""


@dataclass(frozen=True, slots=True)
class StoredEvidence:
    """Safe metadata returned after trusted evidence persistence."""

    storage_key: str
    content_sha256: str
    encryption_key_version: str
    content_length: int


class EncryptedFileEvidenceStore:
    """Tenant-scoped Fernet-encrypted file store.

    This implementation is intentionally suitable for local development and
    isolated test deployments, not as a substitute for a managed KMS-backed
    object store.  Every storage key is generated server-side so an external
    payload cannot influence a filesystem path.
    """

    scheme = "local-encrypted"

    def __init__(self, root: Path, encryption_key: str | bytes, key_version: str) -> None:
        if not key_version or len(key_version) > 128:
            raise EvidenceStoreError("evidence key version must be a non-empty short identifier")
        try:
            key = (
                encryption_key.encode("ascii")
                if isinstance(encryption_key, str)
                else encryption_key
            )
            self._fernet = Fernet(key)
        except (TypeError, ValueError) as exc:
            raise EvidenceStoreError("evidence encryption key is not a valid Fernet key") from exc
        self._root = root.resolve()
        self._key_version = key_version

    def store(self, tenant_id: UUID, payload: bytes) -> StoredEvidence:
        if not isinstance(payload, bytes) or not payload:
            raise EvidenceStoreError("evidence payload must be non-empty bytes")
        object_id = uuid4().hex
        tenant_directory = self._root / str(tenant_id)
        target = tenant_directory / f"{object_id}.evidence"
        try:
            tenant_directory.mkdir(parents=True, exist_ok=True)
            encrypted = self._fernet.encrypt(payload)
            descriptor = os.open(
                target,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600,
            )
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(encrypted)
        except OSError as exc:
            raise EvidenceStoreError("encrypted evidence could not be stored") from exc
        return StoredEvidence(
            storage_key=f"{self.scheme}://{tenant_id}/{object_id}",
            content_sha256=hashlib.sha256(payload).hexdigest(),
            encryption_key_version=self._key_version,
            content_length=len(payload),
        )

    def read(self, tenant_id: UUID, storage_key: str) -> bytes:
        object_id = self._parse_storage_key(tenant_id, storage_key)
        target = self._root / str(tenant_id) / f"{object_id}.evidence"
        try:
            encrypted = target.read_bytes()
            return self._fernet.decrypt(encrypted)
        except (OSError, InvalidToken) as exc:
            raise EvidenceStoreError("encrypted evidence could not be read") from exc

    def _parse_storage_key(self, tenant_id: UUID, storage_key: str) -> str:
        prefix = f"{self.scheme}://{tenant_id}/"
        object_id = storage_key.removeprefix(prefix)
        if not storage_key.startswith(prefix) or len(object_id) != 32:
            raise EvidenceStoreError("evidence storage key is not valid for this tenant")
        try:
            int(object_id, 16)
        except ValueError as exc:
            raise EvidenceStoreError("evidence storage key is malformed") from exc
        return object_id
