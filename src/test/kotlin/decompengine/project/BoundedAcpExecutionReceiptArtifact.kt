package decompengine.project

import decompengine.acp.ACP_CLIENT_IMPLEMENTATION_NAME
import decompengine.acp.ACP_CLIENT_IMPLEMENTATION_VERSION
import decompengine.acp.AcpFilesystemAuditRecord
import decompengine.acp.AcpHarnessProvenance
import decompengine.acp.AcpInvocationEvidenceSnapshot
import decompengine.acp.AcpPermissionAuditRecord
import decompengine.acp.AcpSandboxEvidence
import decompengine.acp.AcpSandboxResourceLimits
import decompengine.acp.AcpTerminalAuditRecord
import decompengine.agent.AgentExecutionOutcome
import decompengine.agent.AgentExecutionReceipt
import decompengine.agent.AgentExecutionRequest
import decompengine.agent.AgentExecutionRequestBinding
import decompengine.agent.AgentExecutionResult
import decompengine.agent.AgentFileChange
import decompengine.agent.receiptCommitmentBytes
import java.nio.charset.StandardCharsets

/**
 * What `AcpExecutionReceiptDocument.captureOrNull` returned for ACP provider evidence before the
 * ACP receipt writer left production (#2189). Production refuses that evidence now, so reader
 * tests that need a fresh ACP receipt for their own task identity render it here.
 *
 * The document is built through its private constructor on purpose: production code must stay
 * unable to make a receipt document from anything but the built-in route's evidence.
 */
internal fun acpExecutionReceiptDocumentOrNull(
    request: AgentExecutionRequest,
    promptSha256: String,
    receipt: AgentExecutionReceipt,
    events: ArchivedAgentEventSnapshot,
    evidenceKind: String,
    taskIdentityField: String,
    taskId: String,
): AcpExecutionReceiptDocument? {
    val artifact = BoundedAcpExecutionReceiptArtifact.captureOrNull(request, promptSha256, receipt, events)
        ?: return null
    val rendered = artifact.render(evidenceKind, taskIdentityField, taskId)
    val constructor = AcpExecutionReceiptDocument::class.java.getDeclaredConstructor(
        String::class.java, String::class.java, String::class.java, String::class.java,
        Boolean::class.javaPrimitiveType, String::class.java,
    )
    constructor.isAccessible = true
    return constructor.newInstance(
        artifact.requestSha256,
        artifact.wirePromptSha256,
        artifact.resultChangesSha256,
        artifact.terminalOutcome,
        rendered.releaseComplete,
        rendered.json,
    )
}

/**
 * The schema-v2 ACP receipt writer as production had it until #2189, kept for tests of the readers
 * of old receipts. It renders the full form only; the compact fallback for oversized receipts was
 * not carried over because no reader test needs it.
 */
internal class BoundedAcpExecutionReceiptArtifact private constructor(
    private val request: ArchivedReceiptRequest,
    private val outcome: AgentExecutionOutcome,
    private val events: ArchivedAgentEventSnapshot,
    private val acp: AcpInvocationEvidenceSnapshot,
) {
    val requestSha256: String get() = request.requestSha256
    val wirePromptSha256: String? get() = request.wirePromptSha256
    private val eventChanges: List<AgentFileChange> =
        events.events.filterIsInstance<ArchivedFileChangeEvent>().map { it.change }
    val terminalOutcome: String = when (outcome) {
        is AgentExecutionOutcome.Returned -> "returned-${outcome.result.stopReason.name.wireName()}"
        is AgentExecutionOutcome.Failed -> "failed-${outcome.failure.kind.name.wireName()}"
    }
    val resultChangesSha256: String = when (outcome) {
        is AgentExecutionOutcome.Returned -> agentFileChangeSetSha256(outcome.result.changes)
        is AgentExecutionOutcome.Failed -> agentFileChangeSetSha256(emptyList())
    }
    val releaseComplete: Boolean = (outcome as? AgentExecutionOutcome.Returned)?.result?.let { result ->
        val factory = acp.factoryProvenance ?: return@let false
        val negotiated = acp.negotiatedAgent ?: return@let false
        val diagnostics = acp.diagnostics ?: return@let false
        val sandbox = acp.sandboxEvidence ?: return@let false
        val session = result.session ?: return@let false
        val usage = result.usage
        result.stopReason.name == "COMPLETED" &&
            events.complete && events.observedEventCount == events.events.size.toLong() &&
            eventChanges == result.changes && result.changes.size <= MAXIMUM_ARCHIVED_RESULT_CHANGES &&
            request.workspaceRootIds.complete && request.contextInputIds.complete &&
            acp.phaseReached.name == "FINAL_WORKSPACE_SNAPSHOT" &&
            acp.cleanupDisposition.name == "VERIFIED" &&
            acp.completeness.allPolicyAuditsComplete &&
            acp.completeExecutionEvidence != null &&
            acp.wirePromptSha256 != null &&
            factory.harness == "acp" && !factory.deprecated &&
            factory.acpProtocolVersion == negotiated.protocolVersion &&
            session.harnessId == factory.implementationId &&
            diagnostics.remainingProcessIds.isEmpty() && diagnostics.sandboxCleanupVerified &&
            diagnostics.networkIsolated && diagnostics.containment.isNotBlank() &&
            !diagnostics.forcedTermination && !diagnostics.rootTerminationRequested &&
            !diagnostics.outputLimitExceeded &&
            diagnostics.producedOutputBytes <= diagnostics.producedOutputLimitBytes &&
            sandbox.networkIsolated && sandbox.outerAgentContained &&
            sandbox.nestedUserNamespacesDisabled && sandbox.newSession && sandbox.dieWithParent &&
            sandbox.cgroupV2PidsLimited && sandbox.cgroupV2MemoryLimited && sandbox.cgroupV2CpuLimited &&
            sandbox.outerProcessOutput?.let { output ->
                !output.limitExceeded && output.observedBytes <= output.maximumBytes
            } != false &&
            request.objective.encoding == "utf-8" && request.workspaceRootIds.allUtf8 &&
            request.contextInputIds.allUtf8 && events.events.all(ArchivedAgentEvent::receiptTextUtf8) &&
            releaseOutcomeTextIsUtf8(result) && releaseProviderTextIsUtf8(acp) &&
            (request.maximumInputTokens == null ||
                usage?.inputTokens?.let { it <= request.maximumInputTokens } == true) &&
            (request.maximumOutputTokens == null ||
                usage?.outputTokens?.let { it <= request.maximumOutputTokens } == true) &&
            (usage?.toolCalls == null || usage.toolCalls <= request.maximumToolCalls)
    } == true

    fun render(
        evidenceKind: String,
        taskIdentityField: String,
        taskId: String,
    ): RenderedAcpReceiptArtifact {
        require(evidenceKind.matches(Regex("[a-z0-9][a-z0-9.-]{0,127}"))) {
            "ACP receipt evidence kind is invalid"
        }
        require(taskIdentityField.matches(Regex("[A-Za-z][A-Za-z0-9]{0,63}"))) {
            "ACP receipt task identity field is invalid"
        }
        require(taskId.matches(Regex("[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}"))) {
            "ACP receipt task identity is invalid"
        }
        val text = buildString {
            append("{\n  \"schemaVersion\": 2,")
            append("\n  \"kind\": ").append(evidenceKind.jsonString()).append(',')
            append("\n  ").append(taskIdentityField.jsonString()).append(": ")
                .append(taskId.jsonString()).append(',')
            appendReceiptRequest(request)
            appendReceiptProvider(acp)
            appendReceiptLifecycle(acp, releaseComplete)
            appendReceiptFactory(acp.factoryProvenance)
            appendReceiptProtocolAndAgent(acp)
            appendReceiptSession(outcome)
            appendReceiptEvents(events)
            appendReceiptOutcome(outcome)
            appendReceiptPolicyAudits(
                acp.filesystemAudit,
                acp.terminalAudit,
                acp.permissionAudit,
            )
            appendReceiptProcess(acp)
            appendReceiptSandbox(acp.sandboxEvidence)
            append("\n}\n")
        }
        check(text.toByteArray(StandardCharsets.UTF_8).size <= MAXIMUM_ARCHIVED_EVIDENCE_BYTES) {
            "test ACP receipt exceeds the artifact cap; the compact fallback was not carried over"
        }
        return RenderedAcpReceiptArtifact(text, releaseComplete)
    }

    companion object {
        fun captureOrNull(
            request: AgentExecutionRequest,
            promptSha256: String,
            receipt: AgentExecutionReceipt,
            events: ArchivedAgentEventSnapshot,
        ): BoundedAcpExecutionReceiptArtifact? {
            val provider = receipt.providerEvidence ?: return null
            require(provider is AcpInvocationEvidenceSnapshot && provider.providerId == "acp") {
                "ACP receipt artifact requires invocation-bound ACP provider evidence"
            }
            val binding = AgentExecutionRequestBinding.capture(request)
            require(receipt.requestBinding == binding) {
                "ACP receipt artifact request differs from its invocation binding"
            }
            require(promptSha256.isSha256()) { "ACP receipt prompt digest is invalid" }
            return BoundedAcpExecutionReceiptArtifact(
                request = ArchivedReceiptRequest.capture(request, promptSha256, provider.wirePromptSha256),
                outcome = receipt.outcome,
                events = events,
                acp = provider,
            )
        }
    }
}

internal data class RenderedAcpReceiptArtifact(
    val json: String,
    val releaseComplete: Boolean,
)

private fun StringBuilder.appendReceiptProvider(acp: AcpInvocationEvidenceSnapshot) {
    append("\n  \"provider\": {")
    append("\n    \"id\": ").append(acp.providerId.jsonString()).append(',')
    append("\n    \"evidenceSchemaVersion\": ").append(acp.schemaVersion)
    append("\n  },")
}

private fun StringBuilder.appendReceiptLifecycle(
    acp: AcpInvocationEvidenceSnapshot,
    releaseComplete: Boolean,
) {
    val completeness = acp.completeness
    append("\n  \"lifecycle\": {")
    append("\n    \"phaseReached\": ").append(acp.phaseReached.name.wireName().jsonString()).append(',')
    append("\n    \"cleanupDisposition\": ")
        .append(acp.cleanupDisposition.name.wireName().jsonString()).append(',')
    append("\n    \"filesystemAuditComplete\": ").append(completeness.filesystemAuditComplete).append(',')
    append("\n    \"terminalAuditComplete\": ").append(completeness.terminalAuditComplete).append(',')
    append("\n    \"permissionAuditComplete\": ").append(completeness.permissionAuditComplete).append(',')
    append("\n    \"releaseComplete\": ").append(releaseComplete)
    append("\n  },")
}

private fun StringBuilder.appendReceiptFactory(provenance: AcpHarnessProvenance?) {
    append("\n  \"factoryProvenance\": ")
    if (provenance == null) {
        append("null,")
        return
    }
    append('{')
    append("\n    \"descriptor\": ").append(provenance.stableDescriptor.jsonString()).append(',')
    append("\n    \"harness\": ").append(provenance.harness.jsonString()).append(',')
    append("\n    \"implementationId\": ").append(provenance.implementationId.jsonString()).append(',')
    append("\n    \"agentExecutionContractVersion\": ").append(provenance.agentExecutionContractVersion).append(',')
    append("\n    \"configurationSha256\": ").append(provenance.configurationSha256.jsonNullable()).append(',')
    append("\n    \"deprecated\": ").append(provenance.deprecated)
    append("\n  },")
}

private fun StringBuilder.appendReceiptProtocolAndAgent(acp: AcpInvocationEvidenceSnapshot) {
    val provenance = acp.factoryProvenance
    append("\n  \"protocol\": ")
    if (provenance == null) {
        append("null,")
    } else {
        append('{')
        append("\n    \"name\": \"acp\",")
        append("\n    \"version\": ").append(provenance.acpProtocolVersion ?: "null").append(',')
        append("\n    \"sdkVersion\": ").append(provenance.acpSdkVersion.jsonNullable()).append(',')
        append("\n    \"clientImplementation\": {\"name\":")
            .append(ACP_CLIENT_IMPLEMENTATION_NAME.jsonString())
            .append(",\"version\":").append(ACP_CLIENT_IMPLEMENTATION_VERSION.jsonString()).append('}')
        append("\n  },")
    }
    append("\n  \"agent\": ")
    val agent = acp.negotiatedAgent
    if (agent == null) {
        append("null,")
        return
    }
    append('{')
    append("\n    \"configuredImplementationId\": ")
        .append(provenance?.implementationId.jsonNullable()).append(',')
    append("\n    \"negotiatedImplementation\": {")
    append("\"name\":").appendTextCommitment(ArchivedTextCommitment.capture(agent.implementationName)).append(',')
    append("\"version\":").appendTextCommitment(ArchivedTextCommitment.capture(agent.implementationVersion)).append(',')
    append("\"title\":")
    agent.implementationTitle?.let { appendTextCommitment(ArchivedTextCommitment.capture(it)) } ?: append("null")
    append("},")
    val capabilities = agent.capabilities
    append("\n    \"negotiatedCapabilities\": {")
    append("\"loadSession\":").append(capabilities.loadSession).append(',')
    append("\"promptImage\":").append(capabilities.promptImage).append(',')
    append("\"promptAudio\":").append(capabilities.promptAudio).append(',')
    append("\"promptEmbeddedContext\":").append(capabilities.promptEmbeddedContext).append(',')
    append("\"mcpHttp\":").append(capabilities.mcpHttp).append(',')
    append("\"mcpSse\":").append(capabilities.mcpSse).append(',')
    append("\"sessionAdditionalDirectories\":").append(capabilities.sessionAdditionalDirectories).append('}')
    append("\n  },")
}

private fun StringBuilder.appendReceiptSession(outcome: AgentExecutionOutcome) {
    val session = when (outcome) {
        is AgentExecutionOutcome.Returned -> outcome.result.session
        is AgentExecutionOutcome.Failed -> outcome.failure.session
    }
    append("\n  \"session\": ")
    if (session == null) {
        append("null,")
        return
    }
    append('{')
    append("\n    \"harnessId\": ")
        .appendTextCommitment(ArchivedTextCommitment.capture(session.harnessId)).append(',')
    append("\n    \"sessionId\": ").appendTextCommitment(ArchivedTextCommitment.capture(session.sessionId)).append(',')
    append("\n    \"resumeReference\": ")
    session.resumeReference?.let { appendTextCommitment(ArchivedTextCommitment.capture(it)) } ?: append("null")
    append("\n  },")
}

private fun StringBuilder.appendReceiptProcess(acp: AcpInvocationEvidenceSnapshot) {
    append("\n  \"process\": ")
    val process = acp.diagnostics
    if (process == null) {
        append("null,")
        return
    }
    append('{')
    append("\"exitCode\":").append(process.exitCode ?: "null").append(',')
    append("\"stderr\":").appendTextCommitment(ArchivedTextCommitment.capture(process.stderr)).append(',')
    append("\"stderrTruncated\":").append(process.stderrTruncated).append(',')
    append("\"producedOutputBytes\":").append(process.producedOutputBytes).append(',')
    append("\"producedOutputLimitBytes\":").append(process.producedOutputLimitBytes).append(',')
    append("\"outputLimitExceeded\":").append(process.outputLimitExceeded).append(',')
    append("\"forcedTermination\":").append(process.forcedTermination).append(',')
    append("\"rootTerminationRequested\":").append(process.rootTerminationRequested).append(',')
    append("\"remainingProcessCount\":").append(process.remainingProcessIds.size).append(',')
    append("\"containment\":")
        .appendTextCommitment(ArchivedTextCommitment.capture(process.containment)).append(',')
    append("\"networkIsolated\":").append(process.networkIsolated).append(',')
    append("\"sandboxCleanupVerified\":").append(process.sandboxCleanupVerified).append('}')
    append(',')
}

private fun StringBuilder.appendReceiptSandbox(sandbox: AcpSandboxEvidence?) {
    if (sandbox == null) {
        append("\n  \"sandbox\": null")
        return
    }
    append("\n  \"sandbox\": {")
    append("\n    \"evidenceSha256\": \"").append(sandbox.evidenceSha256).append("\",")
    append("\n    \"detailsRetained\": false,")
    append("\n    \"provider\": ")
        .appendTextCommitment(ArchivedTextCommitment.capture(sandbox.provider)).append(',')
    append("\n    \"providerVersion\": ")
        .appendTextCommitment(ArchivedTextCommitment.capture(sandbox.providerVersion)).append(',')
    append("\n    \"providerExecutableSha256\": \"")
        .append(sandbox.providerExecutableSha256).append("\",")
    append("\n    \"providerExecutableMode\": ").append(sandbox.providerExecutableMode).append(',')
    append("\n    \"resourceLimiterSha256\": \"").append(sandbox.resourceLimiterSha256).append("\",")
    append("\n    \"scopeSupervisorSha256\": \"").append(sandbox.scopeSupervisorSha256).append("\",")
    append("\n    \"scopeInspectorSha256\": \"").append(sandbox.scopeInspectorSha256).append("\",")
    append("\n    \"environmentFdOpenerSha256\": \"")
        .append(sandbox.environmentFdOpenerSha256).append("\",")
    append("\n    \"policySha256\": ").append(sandbox.policySha256.jsonNullable()).append(',')
    append("\n    \"networkIsolated\": ").append(sandbox.networkIsolated).append(',')
    append("\n    \"outerAgentContained\": ").append(sandbox.outerAgentContained).append(',')
    append("\n    \"nestedUserNamespacesDisabled\": ")
        .append(sandbox.nestedUserNamespacesDisabled).append(',')
    append("\n    \"newSession\": ").append(sandbox.newSession).append(',')
    append("\n    \"dieWithParent\": ").append(sandbox.dieWithParent).append(',')
    append("\n    \"cgroupV2PidsLimited\": ").append(sandbox.cgroupV2PidsLimited).append(',')
    append("\n    \"cgroupV2MemoryLimited\": ").append(sandbox.cgroupV2MemoryLimited).append(',')
    append("\n    \"cgroupV2CpuLimited\": ").append(sandbox.cgroupV2CpuLimited).append(',')
    append("\n    \"outerAgentLimits\": ").appendResourceLimits(sandbox.outerAgentLimits).append(',')
    append("\n    \"runtimeClosureLimits\": {")
    append("\"maximumEntries\":").append(sandbox.runtimeClosureLimits.maximumEntries).append(',')
    append("\"maximumUserOwnedFileBytes\":")
        .append(sandbox.runtimeClosureLimits.maximumUserOwnedFileBytes).append(',')
    append("\"maximumDepth\":").append(sandbox.runtimeClosureLimits.maximumDepth).append("},")
    append("\n    \"securityExecutableCount\": ").append(sandbox.securityExecutables.size).append(',')
    append("\n    \"authorityCount\": ").append(sandbox.authorities.size).append(',')
    append("\n    \"launchCount\": ").append(sandbox.launches.size).append(',')
    append("\n    \"runtimeMountCount\": ")
        .append(sandbox.launches.sumOf { it.runtimeMounts.size }).append(',')
    append("\n    \"terminalAuditCount\": ").append(sandbox.terminalAudit.size).append(',')
    append("\n    \"maximumRecordedLaunches\": ").append(sandbox.maximumRecordedLaunches).append(',')
    append("\n    \"maximumRecordedRuntimeMounts\": ")
        .append(sandbox.maximumRecordedRuntimeMounts).append(',')
    append("\n    \"maximumCanonicalMetadataBytes\": ")
        .append(sandbox.maximumCanonicalMetadataBytes).append(',')
    append("\n    \"outerProcessOutput\": ")
    val output = sandbox.outerProcessOutput
    if (output == null) {
        append("null")
    } else {
        append("{\"maximumBytes\":").append(output.maximumBytes)
        append(",\"observedBytes\":").append(output.observedBytes)
        append(",\"limitExceeded\":").append(output.limitExceeded).append('}')
    }
    append("\n  }")
}

private fun StringBuilder.appendReceiptPolicyAudits(
    filesystemAudit: List<AcpFilesystemAuditRecord>,
    terminalAudit: List<AcpTerminalAuditRecord>,
    permissionAudit: List<AcpPermissionAuditRecord>,
) {
    append("\n  \"policyAudits\": {")
    append("\n    \"filesystem\": {")
    append("\"maximumRetainedRecords\":").append(MAXIMUM_ARCHIVED_POLICY_AUDIT_RECORDS).append(',')
    append("\"recordCount\":").append(filesystemAudit.size).append(',')
    append("\"aggregateSha256\":\"").append(digestReceiptFilesystemAudit(filesystemAudit)).append("\",")
    append("\"records\":[")
    filesystemAudit.forEachIndexed { index, record ->
        if (index > 0) append(',')
        append("{\"sequence\":").append(record.sequence)
        append(",\"sessionId\":").appendTextCommitment(ArchivedTextCommitment.capture(record.sessionId))
        append(",\"method\":").appendTextCommitment(ArchivedTextCommitment.capture(record.method))
        append(",\"requestedPathSha256\":")
            .appendTextCommitment(ArchivedTextCommitment.capture(record.requestedPathSha256))
        append(",\"policyPath\":")
        val path = record.policyPath
        if (path == null) {
            append("null")
        } else {
            append("{\"rootId\":")
                .appendTextCommitment(ArchivedTextCommitment.capture(path.rootId))
            append(",\"relativePath\":")
                .appendTextCommitment(ArchivedTextCommitment.capture(path.relativePath)).append('}')
        }
        append(",\"outcome\":").append(record.outcome.name.wireName().jsonString())
        append(",\"reason\":").append(record.reason.name.wireName().jsonString()).append('}')
    }
    append("]},")
    append("\n    \"terminal\": {")
    append("\"maximumRetainedRecords\":").append(MAXIMUM_ARCHIVED_POLICY_AUDIT_RECORDS).append(',')
    append("\"recordCount\":").append(terminalAudit.size).append(',')
    append("\"aggregateSha256\":\"").append(digestReceiptTerminalAudit(terminalAudit)).append("\",")
    append("\"records\":[")
    terminalAudit.forEachIndexed { index, record ->
        if (index > 0) append(',')
        append("{\"sequence\":").append(record.sequence)
        append(",\"sessionId\":").appendTextCommitment(ArchivedTextCommitment.capture(record.sessionId))
        append(",\"method\":").appendTextCommitment(ArchivedTextCommitment.capture(record.method))
        append(",\"requestSha256\":")
            .appendTextCommitment(ArchivedTextCommitment.capture(record.requestSha256))
        append(",\"terminalIdSha256\":")
        record.terminalIdSha256?.let { appendTextCommitment(ArchivedTextCommitment.capture(it)) }
            ?: append("null")
        append(",\"toolCallIdSha256\":")
        record.toolCallIdSha256?.let { appendTextCommitment(ArchivedTextCommitment.capture(it)) }
            ?: append("null")
        append(",\"outcome\":").append(record.outcome.name.wireName().jsonString())
        append(",\"reason\":").append(record.reason.name.wireName().jsonString())
        append(",\"networkIsolated\":").append(record.networkIsolated)
        append(",\"retainedOutputBytes\":").append(record.retainedOutputBytes ?: "null")
        append(",\"producedOutputBytes\":").append(record.producedOutputBytes ?: "null")
        append(",\"outputTruncated\":").append(record.outputTruncated ?: "null").append('}')
    }
    append("]},")
    append("\n    \"permission\": {")
    append("\"maximumRetainedRecords\":").append(MAXIMUM_ARCHIVED_POLICY_AUDIT_RECORDS).append(',')
    append("\"recordCount\":").append(permissionAudit.size).append(',')
    append("\"aggregateSha256\":\"").append(digestReceiptPermissionAudit(permissionAudit)).append("\",")
    append("\"records\":[")
    permissionAudit.forEachIndexed { index, record ->
        if (index > 0) append(',')
        append("{\"sequence\":").append(record.sequence)
        append(",\"sessionId\":").appendTextCommitment(ArchivedTextCommitment.capture(record.sessionId))
        append(",\"toolCallIdSha256\":")
            .appendTextCommitment(ArchivedTextCommitment.capture(record.toolCallIdSha256))
        append(",\"offeredOptionCount\":").append(record.offeredOptionCount)
        append(",\"selectedOptionIdSha256\":")
        record.selectedOptionIdSha256?.let { appendTextCommitment(ArchivedTextCommitment.capture(it)) }
            ?: append("null")
        append(",\"selectedKind\":").append(record.selectedKind?.name?.wireName().jsonNullable())
        append(",\"outcome\":").append(record.outcome.name.wireName().jsonString())
        append(",\"reason\":").append(record.reason.name.wireName().jsonString())
        append(",\"authorityExpanded\":").append(record.authorityExpanded).append('}')
    }
    append("]}")
    append("\n  },")
}

private fun StringBuilder.appendResourceLimits(limits: AcpSandboxResourceLimits): StringBuilder {
    append("{\"maximumProcesses\":").append(limits.maximumProcesses)
    append(",\"maximumOpenFiles\":").append(limits.maximumOpenFiles)
    append(",\"maximumFileBytes\":").append(limits.maximumFileBytes)
    append(",\"maximumAddressSpaceBytes\":").append(limits.maximumAddressSpaceBytes)
    append(",\"maximumCpuSeconds\":").append(limits.maximumCpuSeconds).append('}')
    return this
}

private fun digestReceiptFilesystemAudit(values: List<AcpFilesystemAuditRecord>): String =
    ReceiptEvidenceDigest().apply {
        field("count", values.size.toString())
        values.forEachIndexed { index, record ->
            field("record[$index].sequence", record.sequence.toString())
            field("record[$index].sessionId", record.sessionId)
            field("record[$index].method", record.method)
            field("record[$index].requestedPathSha256", record.requestedPathSha256)
            field("record[$index].policyPath.rootId", record.policyPath?.rootId)
            field("record[$index].policyPath.relativePath", record.policyPath?.relativePath)
            field("record[$index].outcome", record.outcome.name)
            field("record[$index].reason", record.reason.name)
        }
    }.finish()

private fun digestReceiptTerminalAudit(values: List<AcpTerminalAuditRecord>): String =
    ReceiptEvidenceDigest().apply {
        field("count", values.size.toString())
        values.forEachIndexed { index, record ->
            field("record[$index].sequence", record.sequence.toString())
            field("record[$index].sessionId", record.sessionId)
            field("record[$index].method", record.method)
            field("record[$index].requestSha256", record.requestSha256)
            field("record[$index].terminalIdSha256", record.terminalIdSha256)
            field("record[$index].toolCallIdSha256", record.toolCallIdSha256)
            field("record[$index].outcome", record.outcome.name)
            field("record[$index].reason", record.reason.name)
            field("record[$index].networkIsolated", record.networkIsolated.toString())
            field("record[$index].retainedOutputBytes", record.retainedOutputBytes?.toString())
            field("record[$index].producedOutputBytes", record.producedOutputBytes?.toString())
            field("record[$index].outputTruncated", record.outputTruncated?.toString())
        }
    }.finish()

private fun digestReceiptPermissionAudit(values: List<AcpPermissionAuditRecord>): String =
    ReceiptEvidenceDigest().apply {
        field("count", values.size.toString())
        values.forEachIndexed { index, record ->
            field("record[$index].sequence", record.sequence.toString())
            field("record[$index].sessionId", record.sessionId)
            field("record[$index].toolCallIdSha256", record.toolCallIdSha256)
            field("record[$index].offeredOptionCount", record.offeredOptionCount.toString())
            field("record[$index].selectedOptionIdSha256", record.selectedOptionIdSha256)
            field("record[$index].selectedKind", record.selectedKind?.name)
            field("record[$index].outcome", record.outcome.name)
            field("record[$index].reason", record.reason.name)
            field("record[$index].authorityExpanded", record.authorityExpanded.toString())
        }
    }.finish()

private fun releaseOutcomeTextIsUtf8(result: AgentExecutionResult): Boolean {
    val session = result.session ?: return false
    return result.summary?.isReceiptUtf8() != false &&
        session.harnessId.isReceiptUtf8() && session.sessionId.isReceiptUtf8() &&
        session.resumeReference?.isReceiptUtf8() != false &&
        result.changes.all { change ->
            change.path.rootId.isReceiptUtf8() && change.path.relativePath.isReceiptUtf8()
        }
}

private fun releaseProviderTextIsUtf8(acp: AcpInvocationEvidenceSnapshot): Boolean {
    val agent = acp.negotiatedAgent ?: return false
    val diagnostics = acp.diagnostics ?: return false
    val sandbox = acp.sandboxEvidence ?: return false
    return agent.implementationName.isReceiptUtf8() &&
        agent.implementationVersion.isReceiptUtf8() &&
        agent.implementationTitle?.isReceiptUtf8() != false &&
        diagnostics.stderr.isReceiptUtf8() && diagnostics.containment.isReceiptUtf8() &&
        acp.filesystemAudit.all { record ->
            record.sessionId.isReceiptUtf8() && record.method.isReceiptUtf8() &&
                record.requestedPathSha256.isReceiptUtf8() &&
                record.policyPath?.let { it.rootId.isReceiptUtf8() && it.relativePath.isReceiptUtf8() } != false
        } &&
        acp.terminalAudit.all { record ->
            record.sessionId.isReceiptUtf8() && record.method.isReceiptUtf8() &&
                record.requestSha256.isReceiptUtf8() && record.terminalIdSha256?.isReceiptUtf8() != false &&
                record.toolCallIdSha256?.isReceiptUtf8() != false
        } &&
        acp.permissionAudit.all { record ->
            record.sessionId.isReceiptUtf8() && record.toolCallIdSha256.isReceiptUtf8() &&
                record.selectedOptionIdSha256?.isReceiptUtf8() != false
        } &&
        sandbox.provider.isReceiptUtf8() && sandbox.providerVersion.isReceiptUtf8()
}

private fun String.isReceiptUtf8(): Boolean = receiptCommitmentBytes(this).firstOrNull() != 0xff.toByte()

private fun String.wireName(): String = lowercase().replace('_', '-')

private fun String?.jsonNullable(): String = this?.jsonString() ?: "null"

private fun String.jsonString(): String = buildString {
    append('"')
    var index = 0
    while (index < this@jsonString.length) {
        val character = this@jsonString[index]
        when (character) {
            '\\' -> append("\\\\")
            '"' -> append("\\\"")
            '\b' -> append("\\b")
            '\u000c' -> append("\\f")
            '\n' -> append("\\n")
            '\r' -> append("\\r")
            '\t' -> append("\\t")
            else -> when {
                character.code < 0x20 -> append("\\u%04x".format(character.code))
                character.isHighSurrogate() -> {
                    require(index + 1 < this@jsonString.length && this@jsonString[index + 1].isLowSurrogate()) {
                        "ACP execution evidence text is not valid Unicode"
                    }
                    append(character).append(this@jsonString[++index])
                }
                character.isLowSurrogate() -> throw IllegalArgumentException(
                    "ACP execution evidence text is not valid Unicode",
                )
                else -> append(character)
            }
        }
        index++
    }
    append('"')
}

private fun String.isSha256(): Boolean = length == 64 && all { it in '0'..'9' || it in 'a'..'f' }

private const val MAXIMUM_ARCHIVED_RESULT_CHANGES = 8_192
private const val MAXIMUM_ARCHIVED_POLICY_AUDIT_RECORDS = 4_096
private const val MAXIMUM_ARCHIVED_EVIDENCE_BYTES = 64 * 1024 * 1024
