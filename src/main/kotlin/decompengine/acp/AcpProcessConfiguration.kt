package decompengine.acp

/** The exact Maven Central release used for stable ACP v1 bindings and JSON-RPC plumbing. */
const val ACP_KOTLIN_SDK_VERSION: String = "0.30.1"

/** Client identity sent during initialize and retained verbatim in archival execution evidence. */
const val ACP_CLIENT_IMPLEMENTATION_NAME: String = "decomp_engine"
const val ACP_CLIENT_IMPLEMENTATION_VERSION: String = "0.1.0"

/** ACP v2 is a draft and is deliberately not included in this client's supported-version set. */
const val ACP_STABLE_PROTOCOL_VERSION: Int = 1

enum class AcpEnvironmentProvenance {
    PUBLIC,
    SECRET,
}

/** Explicit provenance is mandatory; no variable name is treated as a reliable secret oracle. */
data class AcpEnvironmentValue(
    val value: String,
    val provenance: AcpEnvironmentProvenance,
) {
    init {
        require('\u0000' !in value) { "ACP environment values must not contain NUL" }
    }
}

data class AcpProcessDiagnostics(
    val pid: Long,
    val exitCode: Int?,
    val stderr: String,
    val stderrTruncated: Boolean,
    /** Saturating count of bytes consumed from the agent's stdout and stderr pipes. */
    val producedOutputBytes: Long,
    val producedOutputLimitBytes: Long,
    val outputLimitExceeded: Boolean,
    val forcedTermination: Boolean,
    val rootTerminationRequested: Boolean,
    val remainingProcessIds: List<Long>,
    val containment: String,
    val networkIsolated: Boolean,
    val sandboxCleanupVerified: Boolean,
)
