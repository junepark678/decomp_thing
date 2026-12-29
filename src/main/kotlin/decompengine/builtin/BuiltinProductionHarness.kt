package decompengine.builtin

import decompengine.acp.AcpFilesystemAuditRecorder
import decompengine.acp.AcpFilesystemBroker
import decompengine.acp.AcpFilesystemLimits
import decompengine.acp.AcpHarnessProvenance
import decompengine.acp.MonotonicDeadline
import decompengine.acp.WorkspaceSnapshot
import decompengine.acp.WorkspaceSnapshotBudget
import decompengine.agent.AgentExecutionRequest
import decompengine.agent.AgentCancellation
import decompengine.agent.AgentFileChange
import decompengine.agent.AgentHarness
import decompengine.builtin.provider.ModelProvider
import java.util.concurrent.atomic.AtomicBoolean

/** Production adapters keep the existing descriptor-pinned filesystem and captured repair authorities. */
internal object BuiltinProductionHarness {
    fun create(
        provider: ModelProvider,
        limits: BuiltinLoopLimits,
        secrets: Collection<String>,
        provenance: AcpHarnessProvenance,
    ): AgentHarness = BuiltinAgentHarness(
        provider = provider,
        openTools = { request, control -> openFilesystemTools(request, control, limits) },
        limits = limits,
        secrets = secrets,
        factoryProvenance = provenance,
    )

    fun createCapturedRepair(
        provider: ModelProvider,
        limits: BuiltinLoopLimits,
        secrets: Collection<String>,
        provenance: AcpHarnessProvenance,
    ): AgentHarness = BuiltinCapturedRepairHarness(
        provider = provider,
        limits = limits,
        secrets = secrets,
        factoryProvenance = provenance,
    )

    private fun openFilesystemTools(
        request: AgentExecutionRequest,
        control: BuiltinExecutionControl,
        limits: BuiltinLoopLimits,
    ): BuiltinToolSession {
        control.checkpoint()
        val deadline = MonotonicDeadline(control.remaining())
        val snapshotBudget = WorkspaceSnapshotBudget(control.cancellation, deadline, honorCancellation = true)
        val before = snapshotOrStop(control::checkpoint) { WorkspaceSnapshot.capture(request, snapshotBudget) }
        val audit = AcpFilesystemAuditRecorder()
        val filesystem = AcpFilesystemBroker.open(request, AcpFilesystemLimits(), audit)
        val dispatcher = BuiltinFilesystemDispatcher(request, filesystem, limits.maxToolResultBytes)
        val closed = AtomicBoolean()
        var finalChanges: List<AgentFileChange>? = null

        fun captureChanges(checkpoint: () -> Unit, final: Boolean = false): List<AgentFileChange> {
            finalChanges?.let { return it }
            val selectedBudget = if (final) {
                WorkspaceSnapshotBudget(
                    AgentCancellation.NONE,
                    MonotonicDeadline(java.time.Duration.ofSeconds(30)),
                    honorCancellation = false,
                )
            } else {
                checkpoint()
                snapshotBudget
            }
            if (closed.compareAndSet(false, true)) filesystem.close()
            return snapshotOrStop(checkpoint) {
                before.diff(WorkspaceSnapshot.capture(request, selectedBudget), request, selectedBudget).changes.toList()
            }.also { finalChanges = it }
        }

        return object : BuiltinToolSession {
            override val definitions = dispatcher.definitions

            override fun authorize(call: decompengine.builtin.provider.ModelToolCall, control: BuiltinExecutionControl): Boolean {
                control.checkpoint()
                return definitions.any { it.name == call.name }
            }

            override fun execute(call: decompengine.builtin.provider.ModelToolCall, control: BuiltinExecutionControl) =
                dispatcher.execute(call, control)

            override fun changes(control: BuiltinExecutionControl): List<AgentFileChange> = captureChanges(control::checkpoint)

            override fun finalChanges(): List<AgentFileChange> = captureChanges({}, final = true)

            override fun finalToolAudit() = builtinCapturedAuditJson(audit.snapshot(), emptyList(), emptyList())

            override fun close() {
                if (closed.compareAndSet(false, true)) filesystem.close()
            }
        }
    }

    /** A snapshot cut short by cancellation or the deadline reports that stop, not a tool failure. */
    private inline fun <T> snapshotOrStop(checkpoint: () -> Unit, capture: () -> T): T = try {
        capture()
    } catch (failure: Exception) {
        checkpoint()
        throw failure
    }
}
