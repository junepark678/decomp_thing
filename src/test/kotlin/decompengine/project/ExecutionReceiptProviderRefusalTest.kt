package decompengine.project

import decompengine.agent.AgentExecutionEvent
import decompengine.agent.AgentExecutionOutcome
import decompengine.agent.AgentExecutionProviderEvidence
import decompengine.agent.AgentExecutionReceipt
import decompengine.agent.AgentExecutionRequest
import decompengine.agent.AgentExecutionRequestBinding
import decompengine.agent.AgentExecutionResult
import decompengine.agent.AgentHarness
import decompengine.agent.AgentStopReason
import kotlin.io.path.createTempDirectory
import kotlin.io.path.exists
import kotlin.io.path.readBytes
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Production writes an execution receipt for the built-in route only (#2189). Provider evidence
 * of any other route is a defect in the caller and stops the invocation; it is never dropped.
 */
class ExecutionReceiptProviderRefusalTest {
    private companion object {
        const val CHECKPOINT_PATH = "reports/modules/parse.json"
        const val RECEIPT_PATH = "reports/agent-executions/parse.json"
        val ATTEMPT_PATHS = listOf("reports/modules/parse.attempt.json", "reports/modules/parse.attempt.execution.json")
        val REPORT_PATHS = listOf(CHECKPOINT_PATH, RECEIPT_PATH) + ATTEMPT_PATHS
    }

    private val request = AcpPermissionAuditReceiptFixture.request

    private fun capture(receipt: AgentExecutionReceipt): AcpExecutionReceiptDocument? =
        AcpExecutionReceiptDocument.captureOrNull(
            request,
            AcpPermissionAuditReceiptFixture.promptSha256,
            receipt,
            BoundedAgentExecutionEventRecorder().receiptSnapshot(),
            AcpPermissionAuditReceiptFixture.EVIDENCE_KIND,
            AcpPermissionAuditReceiptFixture.TASK_FIELD,
            AcpPermissionAuditReceiptFixture.TASK_ID,
        )

    @Test
    fun `complete ACP provider evidence is refused with the fixed internal error`() {
        // The same receipt the kept ACP writer renders into the frozen archive file.
        val failure = assertFailsWith<UnsupportedProviderEvidenceException> { capture(AcpPermissionAuditReceiptFixture.receipt()) }

        assertEquals(UNSUPPORTED_PROVIDER_EVIDENCE_MESSAGE, failure.message)
        assertNull(failure.cause)
    }

    @Test
    fun `provider evidence of an unknown route is refused without naming what it carried`() {
        val unknown = object : AgentExecutionProviderEvidence {
            override val providerId = "route-with-a-private-name"
            override val schemaVersion = 7
            override fun toString(): String = "private provider text"
        }
        val failure = assertFailsWith<UnsupportedProviderEvidenceException> {
            capture(AgentExecutionReceipt(
                AgentExecutionRequestBinding.capture(request),
                AgentExecutionOutcome.Returned(AgentExecutionResult(AgentStopReason.COMPLETED)),
                unknown,
            ))
        }

        assertEquals(
            "internal error: execution receipt carries provider evidence that no supported route records; " +
                "only the built-in route can write an execution receipt",
            failure.message,
        )
        assertNull(failure.cause)
    }

    @Test
    fun `reconstruction stops on unsupported provider evidence and leaves no source checkpoint or receipt`() {
        val unknown = object : AgentExecutionProviderEvidence {
            override val providerId = "route-with-a-private-name"
            override val schemaVersion = 7
        }
        val kinds = mapOf(
            "acp" to requireNotNull(AcpPermissionAuditReceiptFixture.receipt().providerEvidence),
            "unknown" to unknown,
        )
        for ((kind, evidence) in kinds) {
            val project = createTempDirectory("reconstruction-refusal-$kind-").resolve("project")
            val harness = RefusedEvidenceHarness(evidence)

            val failure = assertFailsWith<UnsupportedProviderEvidenceException>(kind) {
                SourceTreeGenerator.generate(ScriptedBuiltinReconstruction.model(), project, reconstructor = harness.reconstructor())
            }

            assertEquals(UNSUPPORTED_PROVIDER_EVIDENCE_MESSAGE, failure.message, kind)
            assertEquals(1, harness.invocations, kind)
            // The invocation wrote the module; the refusal took it back and recorded nothing.
            REPORT_PATHS.forEach { assertFalse(project.resolve(it).exists(), "$kind $it") }
            assertFalse(project.resolve(ScriptedBuiltinReconstruction.SOURCE_PATH).exists(), kind)
        }
    }

    @Test
    fun `reconstruction of a revision stops on ACP provider evidence and restores the accepted revision`() {
        val project = createTempDirectory("reconstruction-refusal-revision-").resolve("project")
        val (accepted, provenance) = ScriptedBuiltinReconstruction.harness()
        val manifest = SourceTreeGenerator.generate(
            ScriptedBuiltinReconstruction.model(),
            project,
            reconstructor = BoundedLlmModuleReconstructor(accepted, harnessProvenanceDescriptor = provenance.stableDescriptor),
        )
        assertTrue(manifest.unresolvedImplementationIds.isEmpty())
        val kept = listOf(ScriptedBuiltinReconstruction.SOURCE_PATH, CHECKPOINT_PATH, RECEIPT_PATH)
        val before = kept.associateWith { project.resolve(it).readBytes() }
        val harness = RefusedEvidenceHarness(
            requireNotNull(AcpPermissionAuditReceiptFixture.receipt().providerEvidence),
            ScriptedBuiltinReconstruction.source(returnValue = 23),
        )

        val failure = assertFailsWith<UnsupportedProviderEvidenceException> {
            SourceTreeGenerator.generate(
                ScriptedBuiltinReconstruction.model(),
                project,
                reconstructor = harness.reconstructor(),
                observedBehavior = "new module evidence",
            )
        }

        assertEquals(UNSUPPORTED_PROVIDER_EVIDENCE_MESSAGE, failure.message)
        assertEquals(1, harness.invocations)
        kept.forEach { assertContentEquals(before.getValue(it), project.resolve(it).readBytes(), it) }
        ATTEMPT_PATHS.forEach { assertFalse(project.resolve(it).exists(), it) }
    }

    /**
     * The scripted built-in invocation, which writes the module and completes, returning its
     * outcome with provider evidence of another route in place of its own.
     */
    private class RefusedEvidenceHarness(
        private val evidence: AgentExecutionProviderEvidence,
        source: String = ScriptedBuiltinReconstruction.source(),
    ) {
        private val scripted = ScriptedBuiltinReconstruction.harness(source)
        var invocations = 0
            private set

        fun reconstructor(): BoundedLlmModuleReconstructor {
            val (builtin, provenance) = scripted
            val harness = object : AgentHarness by builtin {
                override fun executeReceipt(
                    request: AgentExecutionRequest,
                    onEvent: (AgentExecutionEvent) -> Unit,
                ): AgentExecutionReceipt {
                    invocations++
                    val completed = builtin.executeReceipt(request, onEvent)
                    check((completed.outcome as AgentExecutionOutcome.Returned).result.stopReason == AgentStopReason.COMPLETED)
                    return AgentExecutionReceipt(completed.requestBinding, completed.outcome, evidence)
                }
            }
            return BoundedLlmModuleReconstructor(harness, harnessProvenanceDescriptor = provenance.stableDescriptor)
        }
    }

    @Test
    fun `an invocation without provider evidence still has no receipt`() {
        assertNull(capture(AgentExecutionReceipt(
            AgentExecutionRequestBinding.capture(request),
            AgentExecutionOutcome.Returned(AgentExecutionResult(AgentStopReason.CANCELLED)),
            null,
        )))
    }
}
