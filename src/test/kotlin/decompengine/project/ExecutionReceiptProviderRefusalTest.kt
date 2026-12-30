package decompengine.project

import decompengine.agent.AgentExecutionOutcome
import decompengine.agent.AgentExecutionProviderEvidence
import decompengine.agent.AgentExecutionReceipt
import decompengine.agent.AgentExecutionRequestBinding
import decompengine.agent.AgentExecutionResult
import decompengine.agent.AgentStopReason
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

/**
 * Production writes an execution receipt for the built-in route only (#2189). Provider evidence
 * of any other route is a defect in the caller and stops the invocation; it is never dropped.
 */
class ExecutionReceiptProviderRefusalTest {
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
        val failure = assertFailsWith<IllegalStateException> { capture(AcpPermissionAuditReceiptFixture.receipt()) }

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
        val failure = assertFailsWith<IllegalStateException> {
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
    fun `an invocation without provider evidence still has no receipt`() {
        assertNull(capture(AgentExecutionReceipt(
            AgentExecutionRequestBinding.capture(request),
            AgentExecutionOutcome.Returned(AgentExecutionResult(AgentStopReason.CANCELLED)),
            null,
        )))
    }
}
