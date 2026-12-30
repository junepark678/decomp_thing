package decompengine.acp

/** The identifier a model route gave one tool call. */
@JvmInline
internal value class ToolCallId(val value: String)

internal enum class ToolKind { READ, EDIT, DELETE, MOVE, SEARCH, EXECUTE, THINK, FETCH, SWITCH_MODE, OTHER }

internal enum class ToolCallStatus { PENDING, IN_PROGRESS, COMPLETED, FAILED }

/** Content attached to a tool call. The terminal broker reads only terminal references. */
internal interface ToolCallContent {
    /** Names a terminal the broker created, to bind it to the tool call that owns it. */
    data class Terminal(val terminalId: String) : ToolCallContent
}

/**
 * What a model route reports about a tool call. The terminal broker reads [ToolCall.toolCallId] and
 * [ToolCall.content] (and the same two fields of [ToolCallUpdate]) and ignores every other update.
 */
internal interface SessionUpdate {
    data class ToolCall(
        val toolCallId: ToolCallId,
        val title: String,
        val kind: ToolKind? = null,
        val status: ToolCallStatus? = null,
        val content: List<ToolCallContent>? = null,
    ) : SessionUpdate

    data class ToolCallUpdate(
        val toolCallId: ToolCallId,
        val title: String? = null,
        val kind: ToolKind? = null,
        val status: ToolCallStatus? = null,
        val content: List<ToolCallContent>? = null,
    ) : SessionUpdate
}
