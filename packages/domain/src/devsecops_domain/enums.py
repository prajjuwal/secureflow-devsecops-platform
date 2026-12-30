"""Explicit vocabulary shared across API, workers, and extensions."""

from enum import StrEnum


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"
    UNKNOWN = "unknown"


class FindingStatus(StrEnum):
    NEW = "new"
    NORMALIZED = "normalized"
    CORRELATED = "correlated"
    UNDER_ANALYSIS = "under_analysis"
    TRIAGED = "triaged"
    ACTION_REQUIRED = "action_required"
    FIX_PROPOSED = "fix_proposed"
    AWAITING_DEVELOPER_APPROVAL = "awaiting_developer_approval"
    FIX_APPLIED = "fix_applied"
    VALIDATION_IN_PROGRESS = "validation_in_progress"
    AWAITING_RESCAN = "awaiting_rescan"
    VERIFIED = "verified"
    RISK_ACCEPTED = "risk_accepted"
    FALSE_POSITIVE_REQUESTED = "false_positive_requested"
    FALSE_POSITIVE_APPROVED = "false_positive_approved"
    CLOSED = "closed"
    REOPENED = "reopened"


class ExploitabilityState(StrEnum):
    CONFIRMED = "confirmed"
    LIKELY = "likely"
    POSSIBLE = "possible"
    UNLIKELY = "unlikely"
    NOT_EXPLOITABLE = "not_exploitable"
    UNKNOWN = "unknown"


class CorrelationGroupStatus(StrEnum):
    ACTIVE = "active"
    REVIEWED = "reviewed"
    STALE = "stale"
    DISMISSED = "dismissed"


class ExceptionStatus(StrEnum):
    REQUESTED = "requested"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    REVOKED = "revoked"


class RiskPriority(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class Permission(StrEnum):
    VIEW_FINDING = "finding:read"
    VIEW_RAW_EVIDENCE = "evidence:read"
    VIEW_SOURCE_CONTEXT = "source_context:read"
    GENERATE_RECOMMENDATION = "recommendation:generate"
    GENERATE_PATCH = "patch:generate"
    APPLY_PATCH = "patch:apply"
    SUBMIT_EXCEPTION = "exception:request"
    APPROVE_EXCEPTION = "exception:approve"
    CHANGE_ASSIGNMENT = "finding:assign"
    CHANGE_STATUS = "finding:transition"
    CONFIGURE_POLICY = "policy:manage"
    CONFIGURE_CONNECTORS = "connector:manage"
    TRIGGER_SYNCHRONIZATION = "connector:sync"
    TRIGGER_RESCAN = "connector:rescan"
    VIEW_AUDIT_LOGS = "audit:read"
    EXPORT_DATA = "export:read"
    ADMINISTER_TENANTS = "tenant:admin"
    INGEST_FINDINGS = "finding:ingest"


class Role(StrEnum):
    PLATFORM_ADMINISTRATOR = "platform_administrator"
    SECURITY_ADMINISTRATOR = "security_administrator"
    SECURITY_ENGINEER = "security_engineer"
    APPLICATION_SECURITY_ENGINEER = "application_security_engineer"
    CLOUD_SECURITY_ENGINEER = "cloud_security_engineer"
    DEVELOPER = "developer"
    APPLICATION_OWNER = "application_owner"
    BUSINESS_UNIT_OWNER = "business_unit_owner"
    AUDITOR = "auditor"
    READ_ONLY_EXECUTIVE = "read_only_executive"
    CONNECTOR_SERVICE_ACCOUNT = "connector_service_account"


class ScopeKind(StrEnum):
    TENANT = "tenant"
    BUSINESS_UNIT = "business_unit"
    APPLICATION = "application"
    REPOSITORY = "repository"
