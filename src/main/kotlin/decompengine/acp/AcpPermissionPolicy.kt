package decompengine.acp

/** Outcome spellings the readers of old ACP receipts accept in a permission audit record. */
enum class AcpPermissionAuditOutcome { ALLOWED, DENIED, CANCELLED, FAILED }

/** Reason spellings the readers of old ACP receipts accept in a permission audit record. */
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
