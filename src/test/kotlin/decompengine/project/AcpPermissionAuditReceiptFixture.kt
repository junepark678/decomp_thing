package decompengine.project

import decompengine.acp.ACP_KOTLIN_SDK_VERSION
import decompengine.acp.ACP_STABLE_PROTOCOL_VERSION
import decompengine.acp.AcpExecutionCleanupDisposition
import decompengine.acp.AcpExecutionEvidenceCompleteness
import decompengine.acp.AcpExecutionEvidenceSnapshot
import decompengine.acp.AcpExecutionLifecyclePhase
import decompengine.acp.AcpHarnessProvenance
import decompengine.acp.AcpInvocationEvidenceSnapshot
import decompengine.acp.AcpNegotiatedAgentEvidence
import decompengine.acp.AcpNegotiatedCapabilitiesEvidence
import decompengine.acp.AcpPermissionAuditOutcome
import decompengine.acp.AcpPermissionAuditReason
import decompengine.acp.AcpPermissionAuditRecord
import decompengine.acp.AcpProcessDiagnostics
import decompengine.acp.PermissionOptionKind
import decompengine.acp.AcpProducedOutputEvidence
import decompengine.acp.AcpRuntimeClosureLimits
import decompengine.acp.AcpSandboxEvidence
import decompengine.acp.AcpSandboxResourceLimits
import decompengine.agent.AgentAccessPolicy
import decompengine.agent.AgentExecutionOutcome
import decompengine.agent.AgentExecutionReceipt
import decompengine.agent.AgentExecutionRequest
import decompengine.agent.AgentExecutionRequestBinding
import decompengine.agent.AgentExecutionResult
import decompengine.agent.AgentSessionReference
import decompengine.agent.AgentStopReason
import decompengine.agent.AgentWorkspaceRoot
import java.nio.file.Path

/**
 * Inputs of `archive-compat/acp-permission-audit-receipt.json`: one release-complete ACP receipt
 * whose permission audit holds a record for every option kind the ACP client could select, and
 * one record without a selection. Every value is fixed, so the writer's output is reproducible.
 */
internal object AcpPermissionAuditReceiptFixture {
    const val RESOURCE = "archive-compat/acp-permission-audit-receipt.json"
    const val EVIDENCE_KIND = "decomp-engine.trace-repair-acp-execution-receipt"
    const val TASK_FIELD = "attemptId"
    const val TASK_ID = "attempt-permission-options"
    private const val IMPLEMENTATION_ID = "permission-fixture-acp"
    private const val SESSION_ID = "permission-fixture-session"

    val request: AgentExecutionRequest = AgentExecutionRequest(
        objective = "record every permission option kind",
        workspaceRoots = listOf(AgentWorkspaceRoot("project", Path.of("/workspace/project"))),
        accessPolicy = AgentAccessPolicy(emptyList()),
    )
    val promptSha256: String = sha256("permission option prompt".toByteArray())

    /** The frozen receipt, rendered again by the ACP writer the tests keep. */
    fun render(): String = requireNotNull(acpExecutionReceiptDocumentOrNull(
        request,
        promptSha256,
        receipt(),
        BoundedAgentExecutionEventRecorder().receiptSnapshot(),
        EVIDENCE_KIND,
        TASK_FIELD,
        TASK_ID,
    )).json

    /** One returned invocation with complete ACP provider evidence, as the ACP client reported it. */
    fun receipt(): AgentExecutionReceipt {
        val factory = AcpHarnessProvenance(
            harness = "acp",
            implementationId = IMPLEMENTATION_ID,
            agentExecutionContractVersion = 1,
            acpProtocolVersion = ACP_STABLE_PROTOCOL_VERSION,
            acpSdkVersion = ACP_KOTLIN_SDK_VERSION,
            configurationSha256 = "a".repeat(64),
            deprecated = false,
        )
        val negotiated = AcpNegotiatedAgentEvidence(
            ACP_STABLE_PROTOCOL_VERSION,
            "permission fixture agent",
            "1",
            null,
            AcpNegotiatedCapabilitiesEvidence(false, false, false, false, false, false, false),
        )
        val diagnostics = AcpProcessDiagnostics(
            pid = 123,
            exitCode = 0,
            stderr = "",
            stderrTruncated = false,
            producedOutputBytes = 0,
            producedOutputLimitBytes = 1_024,
            outputLimitExceeded = false,
            forcedTermination = false,
            rootTerminationRequested = false,
            remainingProcessIds = emptyList(),
            containment = "linux-bubblewrap",
            networkIsolated = true,
            sandboxCleanupVerified = true,
        )
        val sandbox = AcpSandboxEvidence(
            provider = "sandbox-evidence-v1",
            providerVersion = "1",
            providerExecutableSha256 = "b".repeat(64),
            providerExecutableMode = 365,
            resourceLimiterSha256 = "c".repeat(64),
            scopeSupervisorSha256 = "d".repeat(64),
            scopeInspectorSha256 = "e".repeat(64),
            environmentFdOpenerSha256 = "f".repeat(64),
            securityExecutables = emptyList(),
            outerAgentLimits = AcpSandboxResourceLimits(),
            runtimeClosureLimits = AcpRuntimeClosureLimits(),
            cgroupV2PidsLimited = true,
            cgroupV2MemoryLimited = true,
            cgroupV2CpuLimited = true,
            networkIsolated = true,
            outerAgentContained = true,
            nestedUserNamespacesDisabled = true,
            newSession = true,
            dieWithParent = true,
            policySha256 = "1".repeat(64),
            terminalLimits = null,
            launches = emptyList(),
            authorities = emptyList(),
            terminalAudit = emptyList(),
            outerProcessOutput = AcpProducedOutputEvidence(1_024, 0, false),
        )
        val selected = PermissionOptionKind.entries.mapIndexed { index, kind ->
            val allowed = kind.name.startsWith("ALLOW")
            AcpPermissionAuditRecord(
                sequence = index.toLong(),
                sessionId = SESSION_ID,
                toolCallIdSha256 = sha256("tool-$index".toByteArray()),
                offeredOptionCount = PermissionOptionKind.entries.size,
                selectedOptionIdSha256 = sha256("option-$index".toByteArray()),
                selectedKind = kind,
                outcome = if (allowed) AcpPermissionAuditOutcome.ALLOWED else AcpPermissionAuditOutcome.DENIED,
                reason = AcpPermissionAuditReason.SELECTED,
                authorityExpanded = false,
            )
        }
        val unselected = AcpPermissionAuditRecord(
            sequence = selected.size.toLong(),
            sessionId = SESSION_ID,
            toolCallIdSha256 = sha256("tool-${selected.size}".toByteArray()),
            offeredOptionCount = 0,
            selectedOptionIdSha256 = null,
            selectedKind = null,
            outcome = AcpPermissionAuditOutcome.DENIED,
            reason = AcpPermissionAuditReason.DEFAULT_DENY,
            authorityExpanded = false,
        )
        val permissionAudit = selected + unselected
        val complete = AcpExecutionEvidenceSnapshot(
            factory,
            negotiated,
            "2".repeat(64),
            diagnostics,
            emptyList(),
            emptyList(),
            permissionAudit,
            sandbox,
        )
        return AgentExecutionReceipt(
            AgentExecutionRequestBinding.capture(request),
            AgentExecutionOutcome.Returned(AgentExecutionResult(
                AgentStopReason.COMPLETED,
                "permission options recorded",
                emptyList(),
                AgentSessionReference(IMPLEMENTATION_ID, SESSION_ID),
            )),
            AcpInvocationEvidenceSnapshot(
                factory,
                AcpExecutionLifecyclePhase.FINAL_WORKSPACE_SNAPSHOT,
                AcpExecutionCleanupDisposition.VERIFIED,
                negotiated,
                complete.wirePromptSha256,
                diagnostics,
                emptyList(),
                emptyList(),
                permissionAudit,
                sandbox,
                AcpExecutionEvidenceCompleteness(true, true, true),
                complete,
            ),
        )
    }
}
