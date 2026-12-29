package decompengine.builtin

import decompengine.acp.AcpHarnessProvenance
import decompengine.agent.*
import decompengine.builtin.provider.*
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.time.Duration
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import org.junit.jupiter.api.Timeout
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

class BuiltinProductionHarnessSnapshotTest {
    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    fun `cancel after a completed filesystem write preserves the final change receipt`() {
        val cancellation = AgentCancellationSource()
        val receipt = executeAfterWrite(cancellation.cancellation, Duration.ofSeconds(5)) { call ->
            if (call == 1) null else {
                cancellation.cancel()
                throw ModelProviderException(ModelFailureKind.CANCELLED)
            }
        }
        assertEquals(AgentStopReason.CANCELLED, receipt.requireResult().stopReason)
        assertRecordedChange(receipt)
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    fun `deadline after a completed filesystem write preserves the final change receipt`() {
        val receipt = executeAfterWrite(AgentCancellation.NONE, Duration.ofSeconds(1)) { call ->
            if (call == 1) null else {
                Thread.sleep(1_200)
                null
            }
        }
        assertEquals(AgentStopReason.LIMIT_EXHAUSTED, receipt.requireResult().stopReason)
        assertRecordedChange(receipt)
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    fun `cancel during the completion snapshot is reported as cancelled and keeps the change receipt`() {
        val writeDone = AtomicBoolean()
        val cancelled = AtomicBoolean()
        // Cancels from inside the snapshot that follows the final answer, after its own first checkpoint passed.
        val cancellation = AgentCancellation {
            if (writeDone.get() && Throwable().stackTrace.any { it.className.endsWith(".WorkspaceSnapshotBudget") }) {
                cancelled.set(true)
            }
            cancelled.get()
        }
        val receipt = executeAfterWrite(cancellation, Duration.ofSeconds(5), finishAfterWrite = true) { call ->
            if (call == 2) writeDone.set(true)
            null
        }
        assertTrue(cancelled.get(), "the cancellation never reached the snapshot")
        assertEquals(AgentStopReason.CANCELLED, receipt.requireResult().stopReason)
        assertRecordedChange(receipt)
    }

    private fun executeAfterWrite(
        cancellation: AgentCancellation,
        timeout: Duration,
        finishAfterWrite: Boolean = false,
        afterWrite: (Int) -> Nothing?,
    ): AgentExecutionReceipt {
        val root = Files.createTempDirectory(Path.of("build"), "builtin-final-snapshot-")
        try {
            val relativePath = "src/module.c"
            val targetFile = root.resolve(relativePath)
            Files.createDirectories(targetFile.parent)
            val before = "int value(void) { return 1; }\n".toByteArray()
            val after = "int value(void) { return 2; }\n".toByteArray()
            Files.write(targetFile, before)
            var calls = 0
            val provider = ModelProvider { _, emit ->
                calls++
                if (calls > 1) afterWrite(calls)
                if (calls > 1 && finishAfterWrite) {
                    return@ModelProvider ModelResponse("done", emptyList(), ModelFinishReason.STOP, ModelUsage(10, 5, false), 1)
                        .also { response ->
                            emit(ModelEvent.TextDelta(response.text))
                            emit(ModelEvent.Usage(response.usage))
                            emit(ModelEvent.Finished(response.finishReason))
                        }
                }
                val tool = ModelToolCall("call_$calls", "write_text", buildJsonObject {
                    put("root", "project")
                    put("path", relativePath)
                    put("content", after.decodeToString())
                })
                ModelResponse("", listOf(tool), ModelFinishReason.TOOL_CALLS, ModelUsage(10, 5, false), 1).also { response ->
                    response.toolCalls.forEach { emit(ModelEvent.ToolCall(it)) }
                    emit(ModelEvent.Usage(response.usage))
                    emit(ModelEvent.Finished(response.finishReason))
                }
            }
            val harness = BuiltinProductionHarness.create(
                provider,
                BuiltinLoopLimits(),
                emptyList(),
                AcpHarnessProvenance(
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
            val request = AgentExecutionRequest(
                objective = "Update the fixture source",
                workspaceRoots = listOf(AgentWorkspaceRoot("project", root.toAbsolutePath().normalize())),
                accessPolicy = AgentAccessPolicy(listOf(AgentPathRule(
                    AgentWorkspacePath("project", relativePath),
                    setOf(AgentOperation.READ_FILE, AgentOperation.WRITE_FILE),
                ))),
                limits = AgentExecutionLimits(wallClockTimeout = timeout),
                cancellation = cancellation,
            )
            return harness.executeReceipt(request) { }
        } finally {
            root.toFile().deleteRecursively()
        }
    }

    private fun assertRecordedChange(receipt: AgentExecutionReceipt) {
        val change = assertNotNull(receipt.requireResult().changes.singleOrNull())
        assertEquals(AgentFileChangeKind.MODIFIED, change.kind)
        assertEquals(sha256("int value(void) { return 1; }\n".toByteArray()), change.beforeSha256)
        assertEquals(sha256("int value(void) { return 2; }\n".toByteArray()), change.afterSha256)
        assertTrue(change.sizeBytes!! > 0)
    }

    private fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256")
        .digest(bytes).joinToString("") { "%02x".format(it) }
}
