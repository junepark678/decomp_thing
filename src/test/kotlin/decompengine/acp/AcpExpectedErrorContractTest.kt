package decompengine.acp

import com.agentclientprotocol.protocol.AcpExpectedError
import decompengine.agent.AgentAccessPolicy
import decompengine.agent.AgentCancellation
import decompengine.agent.AgentExecutionRequest
import decompengine.agent.AgentOperation
import decompengine.agent.AgentPathRule
import decompengine.agent.AgentWorkspacePath
import decompengine.agent.AgentWorkspaceRoot
import decompengine.repair.BoundedRepairOutput
import decompengine.repair.RepairResourceBudget
import java.util.concurrent.CancellationException
import kotlinx.coroutines.CopyableThrowable
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotSame
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * Pins how the brokers' expected refusal travels to a caller. Written against the ACP SDK's own
 * type before that dependency was removed (#2189); only the import above names where the type
 * lives, so the same assertions hold for whatever type the brokers throw.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class AcpExpectedErrorContractTest {
    @Test
    fun `expected refusal is a checked exception with its message and no cause`() {
        val error: Throwable = AcpExpectedError("safe refusal")

        assertEquals("safe refusal", error.message)
        assertNull(error.cause)
        assertEquals(0, error.suppressed.size)
        // A direct Exception: handlers for RuntimeException, IllegalStateException or
        // CancellationException (an IllegalStateException on the JVM) must never see a refusal.
        assertEquals<Class<*>>(Exception::class.java, error.javaClass.superclass)
        assertFalse(error is RuntimeException)
        assertFalse(error is CancellationException)
        assertTrue(error is CopyableThrowable<*>)
    }

    @Test
    fun `stack-trace recovery copy keeps type and message and holds the original as suppressed`() {
        val original = AcpExpectedError("safe refusal")

        val copy: Throwable = original.createCopy()

        assertNotSame<Throwable>(original, copy)
        assertSame<Class<*>>(original.javaClass, copy.javaClass)
        assertEquals("safe refusal", copy.message)
        assertNull(copy.cause)
        assertEquals(listOf<Throwable>(original), copy.suppressed.toList())
    }

    @Test
    fun `refusal leaves a blocking coroutine as the thrown instance`() {
        val original = AcpExpectedError("safe refusal")

        val caught = assertFailsWith<AcpExpectedError> { runBlocking<Unit> { throw original } }

        assertSame(original, caught)
    }

    @Test
    fun `refusal crossing a dispatcher boundary arrives as its recovery copy when assertions are on`() {
        // Gradle runs tests with assertions enabled, which turns coroutine stack-trace recovery on.
        // The installed application runs without them and then delivers the thrown instance itself.
        assertTrue(javaClass.desiredAssertionStatus(), "this case pins the recovery mode of an assertion-enabled JVM")
        val original = AcpExpectedError("safe refusal")

        val caught = assertFailsWith<AcpExpectedError> {
            runBlocking<Unit> { withContext(Dispatchers.IO) { throw original } }
        }

        assertNotSame(original, caught)
        assertSame(original.javaClass, caught.javaClass)
        assertEquals("safe refusal", caught.message)
        assertNull(caught.cause)
        assertEquals(listOf<Throwable>(original), caught.suppressed.toList())
    }

    @Test
    fun `broker refusal reaches blocking and dispatched callers with its safe message and an audit record`() {
        val fixture = CapturedFixture()
        val outside = "$ACP_CAPTURED_REPAIR_WORKSPACE/src/other.c"

        val blocking = assertFailsWith<AcpExpectedError> {
            runBlocking { fixture.session.readTextFile("session", outside, null, null) }
        }
        val dispatched = assertFailsWith<AcpExpectedError> {
            runBlocking { withContext(Dispatchers.IO) { fixture.session.readTextFile("session", outside, null, null) } }
        }

        for (failure in listOf(blocking, dispatched)) {
            assertEquals("filesystem read is outside the workflow allowlist", failure.message)
            assertNull(failure.cause)
            assertFalse(failure.message.orEmpty().contains("other.c"))
        }
        assertEquals(0, blocking.suppressed.size)
        assertEquals("filesystem read is outside the workflow allowlist", dispatched.suppressed.single().message)
        assertEquals(
            listOf(AcpFilesystemAuditReason.POLICY_DENIED, AcpFilesystemAuditReason.POLICY_DENIED),
            fixture.audit.snapshot().map { it.reason },
        )
        assertTrue(fixture.audit.snapshot().all { it.outcome == AcpFilesystemAuditOutcome.DENIED })
    }

    @Test
    fun `requested agent cancellation is an audited refusal and not a coroutine cancellation`() {
        var cancelled = false
        val fixture = CapturedFixture(AgentCancellation { cancelled })
        val path = "$ACP_CAPTURED_REPAIR_WORKSPACE/src/module.c"
        runBlocking { assertEquals("old source\n", fixture.session.readTextFile("session", path, null, null).content) }

        cancelled = true
        val read = assertFailsWith<AcpExpectedError> {
            runBlocking { fixture.session.readTextFile("session", path, null, null) }
        }
        val write = assertFailsWith<AcpExpectedError> {
            runBlocking { fixture.session.writeTextFile("session", path, "new source\n") }
        }

        assertEquals("filesystem operation was cancelled", read.message)
        assertEquals("filesystem operation was cancelled", write.message)
        assertEquals(
            listOf(AcpFilesystemAuditReason.COMPLETED, AcpFilesystemAuditReason.CANCELLED, AcpFilesystemAuditReason.CANCELLED),
            fixture.audit.snapshot().map { it.reason },
        )
    }

    @Test
    fun `coroutine cancellation stays a CancellationException and is never reported as a refusal`() {
        val fixture = CapturedFixture()
        val path = "$ACP_CAPTURED_REPAIR_WORKSPACE/src/module.c"

        // The broker call itself does not suspend: it completes, and the cancelled scope then
        // surfaces its own CancellationException instead of the broker's answer or a refusal.
        val afterAllowedRead = assertFailsWith<Throwable> {
            runBlocking {
                withContext(Dispatchers.IO) {
                    cancel(CancellationException("caller stopped"))
                    fixture.session.readTextFile("session", path, null, null).content
                }
            }
        }
        assertTrue(afterAllowedRead is CancellationException, afterAllowedRead.toString())
        assertFalse(afterAllowedRead is AcpExpectedError)
        assertEquals("caller stopped", afterAllowedRead.message)

        // A CancellationException thrown where a broker runs passes every handler written for a refusal.
        val thrown = CancellationException("caller stopped")
        val passed = assertFailsWith<CancellationException> {
            try {
                runBlocking<Unit> { throw thrown }
            } catch (_: AcpExpectedError) {
                error("a cancellation was handled as an expected refusal")
            }
        }
        assertSame(thrown, passed)
        assertEquals(listOf(AcpFilesystemAuditReason.COMPLETED), fixture.audit.snapshot().map { it.reason })
    }

    private class CapturedFixture(cancellation: AgentCancellation = AgentCancellation.NONE) {
        val audit = AcpFilesystemAuditRecorder()
        private val initial = mapOf("src/module.c" to "old source\n".toByteArray())
        val session: AcpFilesystemSession = AcpCapturedRepairFilesystem(
            initial,
            BoundedRepairOutput(initial, initial.keys, RepairResourceBudget()),
        ).open(
            AgentExecutionRequest(
                objective = "repair the captured source",
                workspaceRoots = listOf(AgentWorkspaceRoot("project", ACP_CAPTURED_REPAIR_WORKSPACE)),
                accessPolicy = AgentAccessPolicy(
                    listOf(
                        AgentPathRule(
                            AgentWorkspacePath("project", "src/module.c"),
                            setOf(AgentOperation.READ_FILE, AgentOperation.WRITE_FILE),
                        ),
                    ),
                ),
                cancellation = cancellation,
            ),
            AcpFilesystemLimits(),
            audit,
        )
    }
}
