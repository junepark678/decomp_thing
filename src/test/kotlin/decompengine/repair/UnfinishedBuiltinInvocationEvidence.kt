package decompengine.repair

import decompengine.acp.AcpHarnessProvenance
import decompengine.agent.AgentExecutionOutcome
import decompengine.agent.AgentStopReason
import decompengine.builtin.BuiltinLoopEvidence
import decompengine.builtin.BuiltinStop

/**
 * Provider evidence of a built-in invocation that ended without a model call, a tool call or a
 * change, for tests of what a workflow retains when the agent does not complete.
 */
internal fun unfinishedBuiltinInvocationEvidence(outcome: AgentExecutionOutcome): BuiltinLoopEvidence =
    BuiltinLoopEvidence(
        stop = when (outcome) {
            is AgentExecutionOutcome.Failed -> BuiltinStop.PROVIDER_FAILED
            is AgentExecutionOutcome.Returned -> when (outcome.result.stopReason) {
                AgentStopReason.CANCELLED -> BuiltinStop.CANCELLED
                AgentStopReason.LIMIT_EXHAUSTED -> BuiltinStop.EXHAUSTED
                else -> BuiltinStop.REFUSED
            }
        },
        records = emptyList(),
        modelCalls = 0,
        toolCalls = 0,
        inputTokens = 0,
        outputTokens = 0,
        estimatedUsage = false,
        cleanupComplete = true,
        factoryProvenance = AcpHarnessProvenance(
            harness = "builtin",
            implementationId = "builtin-loop-v1",
            agentExecutionContractVersion = 1,
            acpProtocolVersion = null,
            acpSdkVersion = null,
            configurationSha256 = "a".repeat(64),
            deprecated = false,
            model = "fixture-model",
        ),
    )
