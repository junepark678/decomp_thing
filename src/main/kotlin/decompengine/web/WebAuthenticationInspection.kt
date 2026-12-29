package decompengine.web

import decompengine.acp.AcpAgentHarness
import decompengine.acp.AcpAuthenticationInventory
import decompengine.acp.AcpHarnessFactory
import decompengine.acp.AcpHarnessKind
import decompengine.acp.AcpPreflightWorkflow
import decompengine.agent.AgentCancellation
import java.util.concurrent.atomic.AtomicReference

/** Retain the harness's unresolved-cleanup guard across repeated operator inspections. */
internal fun defaultWebAuthenticationInspector(
    selectHarness: (() -> AcpAgentHarness)? = null,
    environment: Map<String, String> = System.getenv(),
): WebObservedAuthenticationInspector {
    val identity = AtomicReference<String?>()
    val summary = AtomicReference<WebAgentRouteSummary?>()
    val selectInspection: () -> (AgentCancellation) -> AcpAuthenticationInventory = if (selectHarness != null) {
        { ->
            val harness = selectHarness.invoke()
            val inspect: (AgentCancellation) -> AcpAuthenticationInventory = { cancellation ->
                harness.preflight(AcpPreflightWorkflow.WEB, cancellation).authentication
            }
            inspect
        }
    } else {
        { ->
            val selection = AcpHarnessFactory.fromEnvironment(environment)
            identity.set(selection.provenance.stableDescriptor)
            summary.set(WebAgentRouteSummary.from(selection))
            if (selection.kind == AcpHarnessKind.BUILTIN) {
                { _: AgentCancellation -> AcpAuthenticationInventory.empty() }
            } else {
                require(selection.kind == AcpHarnessKind.ACP) { "selected route does not support authentication inspection" }
                val harness = selection.createHarness() as AcpAgentHarness
                val inspect: (AgentCancellation) -> AcpAuthenticationInventory = { cancellation ->
                    harness.preflight(AcpPreflightWorkflow.WEB, cancellation).authentication
                }
                inspect
            }
        }
    }
    return WebObservedAuthenticationInspector(selectInspection, identity::get, summary::get)
}

/** Reading the identity does not select, construct or start a harness. */
internal class WebObservedAuthenticationInspector(
    selectInspection: () -> (AgentCancellation) -> AcpAuthenticationInventory,
    private val selectedIdentity: () -> String?,
    private val selectedSummary: () -> WebAgentRouteSummary? = { null },
) : (AgentCancellation) -> AcpAuthenticationInventory {
    // Cache failures as values: lazy alone retries a throwing initializer on every click.
    private val inspection by lazy {
        try { Result.success(selectInspection()) }
        catch (failure: Exception) { Result.failure(failure) }
    }
    override fun invoke(cancellation: AgentCancellation): AcpAuthenticationInventory =
        inspection.getOrThrow().invoke(cancellation)

    fun configurationIdentity(): String? = selectedIdentity()
    fun routeSummary(): WebAgentRouteSummary? = selectedSummary()
}
