"""Durable, tenant-scoped connector synchronization orchestration.

The module intentionally runs only registered adapters.  Vendor placeholders
remain disabled until their official contracts are implemented; the offline mock
adapter is the executable reference path used by tests and demonstrations.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from devsecops_connectors.base import (
    Connector,
    ConnectorConfiguration,
    ConnectorHealth,
    FindingEnvelope,
    RetryPolicy,
    SyncCheckpoint,
)
from devsecops_connectors.evidence import EncryptedFileEvidenceStore, EvidenceStoreError
from devsecops_connectors.mock import MockConnector
from devsecops_connectors.registry import ConnectorRegistry
from devsecops_connectors.retry import (
    ConnectorRateLimitError,
    ConnectorTransientError,
    retry_delay_seconds,
)
from devsecops_connectors.vendors import (
    FortifyConnector,
    FossaConnector,
    PrismaAirsConnector,
    PrismaCloudConnector,
)
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from devsecops_api.models import (
    ConnectorConfigurationModel,
    ConnectorQuarantineModel,
    ConnectorSyncCheckpointModel,
    ConnectorSyncJobModel,
    ConnectorWebhookReceiptModel,
    EvidenceBlobModel,
)
from devsecops_api.services import ConflictError, FoundationService, ResourceNotFound
from devsecops_api.settings import Settings


class ConnectorOperationError(RuntimeError):
    """A safe connector operation failure suitable for API error envelopes."""


class ConnectorNotEnabledError(ConnectorOperationError):
    pass


def default_connector_registry() -> ConnectorRegistry:
    """Register only explicit, reviewable adapter factories."""

    registry = ConnectorRegistry()
    registry.register("mock", MockConnector)
    registry.register("fortify", FortifyConnector)
    registry.register("prisma_cloud", PrismaCloudConnector)
    registry.register("prisma_airs", PrismaAirsConnector)
    registry.register("fossa", FossaConnector)
    return registry


class ConnectorService:
    """Coordinates connector contracts, encrypted evidence, and database state."""

    def __init__(
        self,
        foundation: FoundationService | None = None,
        registry: ConnectorRegistry | None = None,
        retry_policy: RetryPolicy | None = None,
    ) -> None:
        self.foundation = foundation or FoundationService()
        self.registry = registry or default_connector_registry()
        self.retry_policy = retry_policy or RetryPolicy()

    @property
    def adapter_types(self) -> tuple[str, ...]:
        return self.registry.adapter_types

    def is_supported_adapter(self, adapter_type: str) -> bool:
        return adapter_type in self.registry.adapter_types

    def get_connector_record(
        self, session: Session, *, tenant_id: UUID, connector_id: UUID
    ) -> ConnectorConfigurationModel:
        record = session.scalar(
            select(ConnectorConfigurationModel).where(
                ConnectorConfigurationModel.id == str(connector_id),
                ConnectorConfigurationModel.tenant_id == str(tenant_id),
            )
        )
        if record is None:
            raise ResourceNotFound("connector does not exist")
        return record

    @staticmethod
    def connector_configuration(record: ConnectorConfigurationModel) -> ConnectorConfiguration:
        return ConnectorConfiguration(
            connector_id=UUID(record.id),
            tenant_id=UUID(record.tenant_id),
            adapter_type=record.adapter_type,
            enabled=record.enabled,
            endpoint_allowlist=record.endpoint_allowlist,
            proxy_reference=record.proxy_reference,
            tls_verify=record.tls_verify,
            credential_reference=record.credential_reference,
            webhook_secret_reference=record.webhook_secret_reference,
            non_secret_configuration=record.non_secret_configuration,
        )

    def _connector_for_record(self, record: ConnectorConfigurationModel) -> Connector:
        try:
            return self.registry.create(record.adapter_type)
        except KeyError as exc:
            raise ConnectorOperationError("connector adapter is not registered") from exc

    def _evidence_store(self, settings: Settings) -> EncryptedFileEvidenceStore:
        if settings.evidence_store_mode != "local_encrypted":
            raise ConnectorOperationError(
                "encrypted evidence storage must be configured before connector synchronization"
            )
        key = settings.evidence_encryption_key_value
        if key is None:
            raise ConnectorOperationError("encrypted evidence storage is not configured")
        try:
            return EncryptedFileEvidenceStore(
                settings.evidence_local_root,
                key,
                settings.evidence_encryption_key_version,
            )
        except EvidenceStoreError as exc:
            raise ConnectorOperationError("encrypted evidence storage is not available") from exc

    def _store_evidence(
        self,
        session: Session,
        *,
        settings: Settings,
        tenant_id: UUID,
        payload: bytes,
    ) -> EvidenceBlobModel:
        store = self._evidence_store(settings)
        try:
            stored = store.store(tenant_id, payload)
        except EvidenceStoreError as exc:
            raise ConnectorOperationError("connector evidence could not be stored") from exc
        evidence = EvidenceBlobModel(
            tenant_id=str(tenant_id),
            storage_key=stored.storage_key,
            reference_sha256=hashlib.sha256(stored.storage_key.encode("utf-8")).hexdigest(),
            content_sha256=stored.content_sha256,
            content_length=stored.content_length,
            encryption_key_version=stored.encryption_key_version,
            retention_until=datetime.now(UTC) + timedelta(days=settings.evidence_retention_days),
        )
        session.add(evidence)
        session.flush()
        return evidence

    @staticmethod
    def _payload_bytes(payload: dict[str, object]) -> bytes:
        serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
        return serialized.encode("utf-8")

    @staticmethod
    def _safe_error_summary(error: BaseException) -> str:
        # Details may contain untrusted connector output; record type only.
        return f"connector operation failed ({type(error).__name__})"

    def _quarantine(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        connector_id: UUID,
        source_identifier: str | None,
        evidence: EvidenceBlobModel,
        payload: bytes,
        reason: str,
        event_id: str | None = None,
    ) -> None:
        session.add(
            ConnectorQuarantineModel(
                tenant_id=str(tenant_id),
                connector_id=str(connector_id),
                source_identifier=source_identifier,
                evidence_id=evidence.id,
                payload_sha256=hashlib.sha256(payload).hexdigest(),
                reason=reason[:1000],
                event_id=event_id,
            )
        )

    async def test_connection(
        self, session: Session, *, tenant_id: UUID, connector_id: UUID
    ) -> ConnectorHealth:
        record = self.get_connector_record(session, tenant_id=tenant_id, connector_id=connector_id)
        connector = self._connector_for_record(record)
        configuration = self.connector_configuration(record)
        validation = await connector.validate_configuration(configuration)
        if not validation.valid:
            return ConnectorHealth(
                healthy=False,
                status="misconfigured",
                detail="Connector configuration is not valid for this adapter.",
            )
        return await connector.test_connection(configuration)

    def create_sync_job(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        connector_id: UUID,
        idempotency_key: str,
        actor_subject: str,
        correlation_id: str,
    ) -> ConnectorSyncJobModel:
        record = self.get_connector_record(session, tenant_id=tenant_id, connector_id=connector_id)
        if not record.enabled:
            raise ConnectorNotEnabledError("connector is disabled")
        if not self.is_supported_adapter(record.adapter_type):
            raise ConnectorOperationError("connector adapter is not registered")
        existing = session.scalar(
            select(ConnectorSyncJobModel).where(
                ConnectorSyncJobModel.tenant_id == str(tenant_id),
                ConnectorSyncJobModel.connector_id == str(connector_id),
                ConnectorSyncJobModel.idempotency_key == idempotency_key,
            )
        )
        if existing is not None:
            return existing
        checkpoint = session.scalar(
            select(ConnectorSyncCheckpointModel).where(
                ConnectorSyncCheckpointModel.tenant_id == str(tenant_id),
                ConnectorSyncCheckpointModel.connector_id == str(connector_id),
            )
        )
        before = {
            "cursor": checkpoint.cursor if checkpoint else None,
            "observed_at": (
                checkpoint.observed_at.isoformat()
                if checkpoint and checkpoint.observed_at
                else None
            ),
        }
        job = ConnectorSyncJobModel(
            tenant_id=str(tenant_id),
            connector_id=str(connector_id),
            idempotency_key=idempotency_key,
            triggered_by=actor_subject,
            correlation_id=correlation_id,
            checkpoint_before=before,
            checkpoint_after=before.copy(),
        )
        session.add(job)
        session.flush()
        self.foundation.audit.append(
            session,
            tenant_id=tenant_id,
            actor_subject=actor_subject,
            action="connector.sync.requested",
            resource_type="connector_sync_job",
            resource_id=job.id,
            outcome="allowed",
            policy_decision="connector.sync.requested.v1",
            correlation_id=correlation_id,
            metadata={"connector_id": str(connector_id), "adapter_type": record.adapter_type},
        )
        return job

    def get_sync_job(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        connector_id: UUID,
        job_id: UUID,
    ) -> ConnectorSyncJobModel:
        job = session.scalar(
            select(ConnectorSyncJobModel).where(
                ConnectorSyncJobModel.id == str(job_id),
                ConnectorSyncJobModel.tenant_id == str(tenant_id),
                ConnectorSyncJobModel.connector_id == str(connector_id),
            )
        )
        if job is None:
            raise ResourceNotFound("connector synchronization job does not exist")
        return job

    async def run_sync_job(
        self,
        session: Session,
        *,
        settings: Settings,
        tenant_id: UUID,
        job: ConnectorSyncJobModel,
    ) -> ConnectorSyncJobModel:
        if job.status == "completed":
            return job
        record = self.get_connector_record(
            session, tenant_id=tenant_id, connector_id=UUID(job.connector_id)
        )
        configuration = self.connector_configuration(record)
        connector = self._connector_for_record(record)
        job.status = "running"
        job.attempt_count += 1
        job.started_at = datetime.now(UTC)
        job.next_attempt_at = None
        session.flush()
        try:
            validation = await connector.validate_configuration(configuration)
            if not validation.valid:
                raise ConnectorOperationError("connector configuration is invalid")
            checkpoint = session.scalar(
                select(ConnectorSyncCheckpointModel).where(
                    ConnectorSyncCheckpointModel.tenant_id == str(tenant_id),
                    ConnectorSyncCheckpointModel.connector_id == job.connector_id,
                )
            )
            sync_checkpoint = (
                SyncCheckpoint(cursor=checkpoint.cursor, observed_at=checkpoint.observed_at)
                if checkpoint
                else None
            )
            last_cursor = sync_checkpoint.cursor if sync_checkpoint else None
            async for envelope in self._fetch_with_timeout(
                connector, configuration, sync_checkpoint
            ):
                processed, quarantined = await self._process_envelope(
                    session,
                    settings=settings,
                    configuration=configuration,
                    envelope=envelope,
                    actor_subject=job.triggered_by,
                    correlation_id=job.correlation_id,
                )
                job.findings_processed += int(processed)
                job.quarantined_count += int(quarantined)
                last_cursor = envelope.source_cursor or envelope.source_finding_id or last_cursor
                self._advance_checkpoint(
                    session,
                    tenant_id=tenant_id,
                    connector_id=UUID(job.connector_id),
                    checkpoint=checkpoint,
                    cursor=last_cursor,
                )
                session.flush()
            job.checkpoint_after = {
                "cursor": last_cursor,
                "observed_at": datetime.now(UTC).isoformat(),
            }
            job.status = "completed"
            job.completed_at = datetime.now(UTC)
            job.error_summary = None
            self.foundation.audit.append(
                session,
                tenant_id=tenant_id,
                actor_subject=job.triggered_by,
                action="connector.sync.completed",
                resource_type="connector_sync_job",
                resource_id=job.id,
                outcome="allowed",
                policy_decision="connector.sync.completed.v1",
                correlation_id=job.correlation_id,
                metadata={
                    "connector_id": job.connector_id,
                    "findings_processed": job.findings_processed,
                    "quarantined_count": job.quarantined_count,
                },
            )
            self.foundation.outbox.append(
                session,
                tenant_id=tenant_id,
                event_type="connector.sync.completed",
                aggregate_type="connector_sync_job",
                aggregate_id=UUID(job.id),
                idempotency_key=f"connector.sync.completed:{job.id}",
                correlation_id=job.correlation_id,
                payload={"connector_id": job.connector_id, "job_id": job.id},
            )
        except ConnectorTransientError as exc:
            self._schedule_retry(session, tenant_id=tenant_id, job=job, error=exc)
        except (ConnectorOperationError, ValueError, ValidationError) as exc:
            job.status = "failed"
            job.error_summary = self._safe_error_summary(exc)
            job.completed_at = datetime.now(UTC)
            self._audit_sync_failure(session, tenant_id=tenant_id, job=job)
        return job

    async def _fetch_with_timeout(
        self,
        connector: Connector,
        configuration: ConnectorConfiguration,
        checkpoint: SyncCheckpoint | None,
    ) -> AsyncIterator[FindingEnvelope]:
        """Enforce a bounded wait per adapter page/record without trusting adapter code."""

        iterator = connector.fetch_findings(configuration, checkpoint).__aiter__()
        while True:
            try:
                envelope = await asyncio.wait_for(
                    anext(iterator), timeout=self.retry_policy.timeout_seconds
                )
            except StopAsyncIteration:
                return
            except TimeoutError as exc:
                raise ConnectorTransientError("connector fetch timed out") from exc
            yield envelope

    async def _receive_webhook_with_timeout(
        self,
        connector: Connector,
        configuration: ConnectorConfiguration,
        body: bytes,
    ) -> AsyncIterator[FindingEnvelope]:
        """Bound every callback iterator step; adapters remain untrusted boundaries."""

        iterator = connector.receive_webhook(configuration, body, None).__aiter__()
        while True:
            try:
                envelope = await asyncio.wait_for(
                    anext(iterator), timeout=self.retry_policy.timeout_seconds
                )
            except StopAsyncIteration:
                return
            except TimeoutError as exc:
                raise ConnectorTransientError("connector webhook receive timed out") from exc
            yield envelope

    def _advance_checkpoint(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        connector_id: UUID,
        checkpoint: ConnectorSyncCheckpointModel | None,
        cursor: str | None,
    ) -> ConnectorSyncCheckpointModel:
        now = datetime.now(UTC)
        if checkpoint is None:
            checkpoint = ConnectorSyncCheckpointModel(
                tenant_id=str(tenant_id),
                connector_id=str(connector_id),
                cursor=cursor,
                observed_at=now,
                updated_at=now,
            )
            session.add(checkpoint)
        else:
            checkpoint.cursor = cursor
            checkpoint.observed_at = now
            checkpoint.updated_at = now
        return checkpoint

    async def _process_envelope(
        self,
        session: Session,
        *,
        settings: Settings,
        configuration: ConnectorConfiguration,
        envelope: FindingEnvelope,
        actor_subject: str,
        correlation_id: str,
        event_id: str | None = None,
    ) -> tuple[bool, bool]:
        payload = self._payload_bytes(envelope.payload)
        evidence = self._store_evidence(
            session,
            settings=settings,
            tenant_id=configuration.tenant_id,
            payload=payload,
        )
        try:
            if (
                envelope.tenant_id != configuration.tenant_id
                or envelope.connector_id != configuration.connector_id
            ):
                raise ValueError("connector envelope has a mismatched tenant or connector")
            connector = self.registry.create(configuration.adapter_type)
            finding = await connector.normalize_finding(envelope)
            finding = finding.model_copy(update={"raw_payload_reference": evidence.storage_key})
            self.foundation.ingest_finding(
                session,
                finding=finding,
                connector_id=configuration.connector_id,
                idempotency_key=envelope.idempotency_key,
                actor_subject=actor_subject,
                correlation_id=correlation_id,
            )
            return True, False
        except (ValueError, ValidationError, ConflictError):
            self._quarantine(
                session,
                tenant_id=configuration.tenant_id,
                connector_id=configuration.connector_id,
                source_identifier=envelope.source_finding_id,
                evidence=evidence,
                payload=payload,
                reason="normalization or ingestion validation failed",
                event_id=event_id,
            )
            return False, True

    def _schedule_retry(
        self, session: Session, *, tenant_id: UUID, job: ConnectorSyncJobModel, error: BaseException
    ) -> None:
        job.error_summary = self._safe_error_summary(error)
        if job.attempt_count >= self.retry_policy.max_attempts:
            job.status = "failed"
            job.completed_at = datetime.now(UTC)
        else:
            job.status = "retry_scheduled"
            delay = retry_delay_seconds(self.retry_policy, job.attempt_count)
            if isinstance(error, ConnectorRateLimitError):
                delay = max(delay, error.retry_after_seconds)
            job.next_attempt_at = datetime.now(UTC) + timedelta(seconds=delay)
        self._audit_sync_failure(session, tenant_id=tenant_id, job=job)

    def _audit_sync_failure(
        self, session: Session, *, tenant_id: UUID, job: ConnectorSyncJobModel
    ) -> None:
        self.foundation.audit.append(
            session,
            tenant_id=tenant_id,
            actor_subject=job.triggered_by,
            action="connector.sync.failed",
            resource_type="connector_sync_job",
            resource_id=job.id,
            outcome="denied",
            policy_decision="connector.sync.failure.v1",
            correlation_id=job.correlation_id,
            metadata={"status": job.status, "attempt_count": job.attempt_count},
        )

    def claim_webhook_receipt(
        self,
        session: Session,
        *,
        settings: Settings,
        tenant_id: UUID,
        connector_id: UUID,
        event_id: str,
        body: bytes,
        correlation_id: str,
    ) -> tuple[ConnectorWebhookReceiptModel, bool]:
        digest = hashlib.sha256(body).hexdigest()
        existing = session.scalar(
            select(ConnectorWebhookReceiptModel).where(
                ConnectorWebhookReceiptModel.tenant_id == str(tenant_id),
                ConnectorWebhookReceiptModel.connector_id == str(connector_id),
                ConnectorWebhookReceiptModel.event_id == event_id,
            )
        )
        if existing is not None:
            if existing.body_sha256 != digest:
                raise ConflictError("webhook event identifier was reused with a different payload")
            now = datetime.now(UTC)
            if (
                existing.status == "retry_scheduled"
                and existing.next_attempt_at is not None
                and existing.next_attempt_at <= now
                and existing.body_evidence_id is not None
            ):
                # A vendor may retry before the local worker claims the due receipt.
                # The original body hash remains immutable, so only the identical
                # signed callback can reclaim this event.
                existing.status = "received"
                existing.next_attempt_at = None
                existing.error_summary = None
                return existing, True
            return existing, False
        if not body:
            raise ConnectorOperationError("webhook payload must not be empty")
        receipt = ConnectorWebhookReceiptModel(
            tenant_id=str(tenant_id),
            connector_id=str(connector_id),
            event_id=event_id,
            body_sha256=digest,
            correlation_id=correlation_id,
        )
        try:
            with session.begin_nested():
                session.add(receipt)
                session.flush()
        except IntegrityError as exc:
            existing = session.scalar(
                select(ConnectorWebhookReceiptModel).where(
                    ConnectorWebhookReceiptModel.tenant_id == str(tenant_id),
                    ConnectorWebhookReceiptModel.connector_id == str(connector_id),
                    ConnectorWebhookReceiptModel.event_id == event_id,
                )
            )
            if existing and existing.body_sha256 == digest:
                return existing, False
            raise ConflictError("webhook receipt could not be reserved") from exc
        # Persist the signature-verified callback once so a trusted worker can
        # retry the same bounded body without accepting arbitrary replay input.
        receipt.body_evidence_id = self._store_evidence(
            session,
            settings=settings,
            tenant_id=tenant_id,
            payload=body,
        ).id
        return receipt, True

    @staticmethod
    def _webhook_correlation_id(receipt: ConnectorWebhookReceiptModel) -> str:
        """Keep an inbound trace when present; fail safely for legacy/corrupt rows."""

        if receipt.correlation_id:
            try:
                return str(UUID(receipt.correlation_id))
            except ValueError:
                pass
        return str(uuid4())

    def _read_webhook_body(
        self,
        session: Session,
        *,
        settings: Settings,
        tenant_id: UUID,
        receipt: ConnectorWebhookReceiptModel,
    ) -> bytes:
        if not receipt.body_evidence_id:
            raise ConnectorOperationError("webhook recovery payload is unavailable")
        evidence = session.get(EvidenceBlobModel, receipt.body_evidence_id)
        if evidence is None or evidence.tenant_id != str(tenant_id):
            raise ConnectorOperationError("webhook recovery evidence is unavailable")
        try:
            body = self._evidence_store(settings).read(tenant_id, evidence.storage_key)
        except EvidenceStoreError as exc:
            raise ConnectorOperationError("webhook recovery evidence is unavailable") from exc
        if hashlib.sha256(body).hexdigest() != receipt.body_sha256:
            raise ConnectorOperationError("webhook recovery evidence is invalid")
        return body

    def _schedule_webhook_retry(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        receipt: ConnectorWebhookReceiptModel,
        error: BaseException,
        correlation_id: str,
    ) -> None:
        receipt.error_summary = self._safe_error_summary(error)
        receipt.processing_started_at = None
        if receipt.attempt_count >= self.retry_policy.max_attempts:
            receipt.status = "failed"
            receipt.next_attempt_at = None
            receipt.processed_at = datetime.now(UTC)
        else:
            receipt.status = "retry_scheduled"
            delay = retry_delay_seconds(self.retry_policy, receipt.attempt_count)
            if isinstance(error, ConnectorRateLimitError):
                delay = max(delay, error.retry_after_seconds)
            receipt.next_attempt_at = datetime.now(UTC) + timedelta(seconds=delay)
        self._audit_webhook_failure(
            session,
            tenant_id=tenant_id,
            receipt=receipt,
            correlation_id=correlation_id,
        )

    def _fail_webhook(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        receipt: ConnectorWebhookReceiptModel,
        error: BaseException,
        correlation_id: str,
    ) -> None:
        receipt.status = "failed"
        receipt.error_summary = self._safe_error_summary(error)
        receipt.next_attempt_at = None
        receipt.processing_started_at = None
        receipt.processed_at = datetime.now(UTC)
        self._audit_webhook_failure(
            session,
            tenant_id=tenant_id,
            receipt=receipt,
            correlation_id=correlation_id,
        )

    def _audit_webhook_failure(
        self,
        session: Session,
        *,
        tenant_id: UUID,
        receipt: ConnectorWebhookReceiptModel,
        correlation_id: str,
    ) -> None:
        self.foundation.audit.append(
            session,
            tenant_id=tenant_id,
            actor_subject=f"connector-webhook:{receipt.connector_id}",
            action="connector.webhook.failed",
            resource_type="connector_webhook",
            resource_id=receipt.id,
            outcome="denied",
            policy_decision="connector.webhook.failure.v1",
            correlation_id=correlation_id,
            metadata={"status": receipt.status, "attempt_count": receipt.attempt_count},
        )

    async def run_claimed_webhook_receipt(
        self,
        session: Session,
        *,
        settings: Settings,
        tenant_id: UUID,
        receipt: ConnectorWebhookReceiptModel,
    ) -> tuple[int, int]:
        """Run a worker-claimed callback from its encrypted, verified body only."""

        if receipt.status != "claimed":
            return 0, 0
        correlation_id = self._webhook_correlation_id(receipt)
        try:
            body = self._read_webhook_body(
                session,
                settings=settings,
                tenant_id=tenant_id,
                receipt=receipt,
            )
        except ConnectorOperationError as exc:
            self._fail_webhook(
                session,
                tenant_id=tenant_id,
                receipt=receipt,
                error=exc,
                correlation_id=correlation_id,
            )
            return 0, 0
        try:
            record = self.get_connector_record(
                session, tenant_id=tenant_id, connector_id=UUID(receipt.connector_id)
            )
        except ResourceNotFound:
            self._fail_webhook(
                session,
                tenant_id=tenant_id,
                receipt=receipt,
                error=ConnectorOperationError("connector is unavailable"),
                correlation_id=correlation_id,
            )
            return 0, 0
        return await self._execute_webhook_receipt(
            session,
            settings=settings,
            tenant_id=tenant_id,
            record=record,
            receipt=receipt,
            body=body,
            correlation_id=correlation_id,
        )

    async def _execute_webhook_receipt(
        self,
        session: Session,
        *,
        settings: Settings,
        tenant_id: UUID,
        record: ConnectorConfigurationModel,
        receipt: ConnectorWebhookReceiptModel,
        body: bytes,
        correlation_id: str,
    ) -> tuple[int, int]:
        if not record.enabled:
            self._fail_webhook(
                session,
                tenant_id=tenant_id,
                receipt=receipt,
                error=ConnectorNotEnabledError("connector is disabled"),
                correlation_id=correlation_id,
            )
            return 0, 0
        try:
            connector = self._connector_for_record(record)
        except ConnectorOperationError as exc:
            self._fail_webhook(
                session,
                tenant_id=tenant_id,
                receipt=receipt,
                error=exc,
                correlation_id=correlation_id,
            )
            return 0, 0
        if not connector.capabilities.supports_webhooks:
            self._fail_webhook(
                session,
                tenant_id=tenant_id,
                receipt=receipt,
                error=ConnectorOperationError("connector does not support webhooks"),
                correlation_id=correlation_id,
            )
            return 0, 0
        receipt.status = "processing"
        receipt.attempt_count += 1
        receipt.processing_started_at = datetime.now(UTC)
        receipt.next_attempt_at = None
        processed = 0
        quarantined = 0
        configuration = self.connector_configuration(record)
        try:
            async for envelope in self._receive_webhook_with_timeout(
                connector, configuration, body
            ):
                did_process, did_quarantine = await asyncio.wait_for(
                    self._process_envelope(
                        session,
                        settings=settings,
                        configuration=configuration,
                        envelope=envelope,
                        actor_subject=f"connector-webhook:{record.id}",
                        correlation_id=correlation_id,
                        event_id=receipt.event_id,
                    ),
                    timeout=self.retry_policy.timeout_seconds,
                )
                processed += int(did_process)
                quarantined += int(did_quarantine)
            receipt.status = "completed"
            receipt.error_summary = None
            receipt.next_attempt_at = None
            receipt.processing_started_at = None
            receipt.processed_at = datetime.now(UTC)
            self.foundation.audit.append(
                session,
                tenant_id=tenant_id,
                actor_subject=f"connector-webhook:{record.id}",
                action="connector.webhook.processed",
                resource_type="connector_webhook",
                resource_id=receipt.id,
                outcome="allowed",
                policy_decision="connector.webhook.processed.v1",
                correlation_id=correlation_id,
                metadata={
                    "event_id": receipt.event_id,
                    "processed": processed,
                    "quarantined": quarantined,
                    "attempt_count": receipt.attempt_count,
                },
            )
        except (ConnectorTransientError, TimeoutError) as exc:
            self._schedule_webhook_retry(
                session,
                tenant_id=tenant_id,
                receipt=receipt,
                error=exc,
                correlation_id=correlation_id,
            )
        except (ConnectorOperationError, ValueError, ValidationError) as exc:
            self._fail_webhook(
                session,
                tenant_id=tenant_id,
                receipt=receipt,
                error=exc,
                correlation_id=correlation_id,
            )
        return processed, quarantined

    async def process_webhook(
        self,
        session: Session,
        *,
        settings: Settings,
        tenant_id: UUID,
        connector_id: UUID,
        event_id: str,
        body: bytes,
        correlation_id: str,
    ) -> tuple[ConnectorWebhookReceiptModel, int, int]:
        record = self.get_connector_record(session, tenant_id=tenant_id, connector_id=connector_id)
        if not record.enabled:
            raise ConnectorNotEnabledError("connector is disabled")
        receipt, claimed = self.claim_webhook_receipt(
            session,
            settings=settings,
            tenant_id=tenant_id,
            connector_id=connector_id,
            event_id=event_id,
            body=body,
            correlation_id=correlation_id,
        )
        if not claimed:
            return receipt, 0, 0
        processed, quarantined = await self._execute_webhook_receipt(
            session,
            settings=settings,
            tenant_id=tenant_id,
            record=record,
            receipt=receipt,
            body=body,
            correlation_id=correlation_id,
        )
        return receipt, processed, quarantined
