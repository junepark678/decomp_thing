package decompengine.acp

/** One environment variable requested for a terminal. */
internal data class EnvVariable(val name: String, val value: String)

/** The identifier of a terminal the broker created. */
internal data class CreateTerminalResponse(val terminalId: String)

/** How a terminal ended. Both fields are null when the broker could not observe the exit. */
internal data class TerminalExitStatus(
    val exitCode: UInt? = null,
    val signal: String? = null,
)

/** Bounded terminal output so far. [exitStatus] is null while the terminal is still running. */
internal data class TerminalOutputResponse(
    val output: String,
    val truncated: Boolean,
    val exitStatus: TerminalExitStatus? = null,
)

/** The exit a wait observed. */
internal data class WaitForTerminalExitResponse(
    val exitCode: UInt? = null,
    val signal: String? = null,
)

/** A completed kill request. It carries no value; all instances are equal. */
internal class KillTerminalCommandResponse {
    override fun equals(other: Any?): Boolean = other is KillTerminalCommandResponse
    override fun hashCode(): Int = 0
    override fun toString(): String = "KillTerminalCommandResponse()"
}

/** A completed release. It carries no value; all instances are equal. */
internal class ReleaseTerminalResponse {
    override fun equals(other: Any?): Boolean = other is ReleaseTerminalResponse
    override fun hashCode(): Int = 0
    override fun toString(): String = "ReleaseTerminalResponse()"
}
