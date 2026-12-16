"""ORM model registry."""
from backend.app.models.authorization import Policy, PolicyRoleGrant, PolicyUserGrant, PolicyVersion
from backend.app.models.base import Base
from backend.app.models.documents import (
    Document,
    DocumentChunk,
    DocumentSection,
    DocumentVersion,
    IngestionJob,
)
from backend.app.models.embeddings import ChunkEmbedding
from backend.app.models.identity import (
    Department,
    Permission,
    Role,
    Tenant,
    User,
    UserAttribute,
    UserRole,
)
from backend.app.models.runtime import (
    AuditLog,
    Conversation,
    ConversationSummary,
    EvaluationQuery,
    EvaluationResult,
    Message,
    MessageDependency,
)

__all__ = [
    "AuditLog",
    "Base",
    "ChunkEmbedding",
    "Conversation",
    "ConversationSummary",
    "Department",
    "Document",
    "DocumentChunk",
    "DocumentSection",
    "DocumentVersion",
    "EvaluationQuery",
    "EvaluationResult",
    "IngestionJob",
    "Message",
    "MessageDependency",
    "Permission",
    "Policy",
    "PolicyRoleGrant",
    "PolicyUserGrant",
    "PolicyVersion",
    "Role",
    "Tenant",
    "User",
    "UserAttribute",
    "UserRole",
]
