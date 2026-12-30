package decompengine.acp

import com.agentclientprotocol.model.PermissionOptionKind

enum class AcpPermissionAuditOutcome { ALLOWED, DENIED, CANCELLED, FAILED }

enum class AcpPermissionAuditReason {
    SELECTED,
    DEFAULT_DENY,
    WORKFLOW_POLICY_DENIED,
    REQUEST_CANCELLED,
    NO_USABLE_OPTION,
    INVALID_OFFER,
    INVALID_DECIDER_SELECTION,
    DECIDER_FAILED,
}

/** No title, raw input/output, option label, or option id is retained. */
data class AcpPermissionAuditRecord(
    val sequence: Long,
    val sessionId: String,
    val toolCallIdSha256: String,
    val offeredOptionCount: Int,
    val selectedOptionIdSha256: String?,
    val selectedKind: PermissionOptionKind?,
    val outcome: AcpPermissionAuditOutcome,
    val reason: AcpPermissionAuditReason,
    val authorityExpanded: Boolean,
)
