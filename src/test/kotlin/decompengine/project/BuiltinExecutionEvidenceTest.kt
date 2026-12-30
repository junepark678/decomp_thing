package decompengine.project

import decompengine.acp.AcpHarnessProvenance
import decompengine.agent.AgentAccessPolicy
import decompengine.agent.AgentExecutionLimits
import decompengine.agent.AgentFileChangeEvent
import decompengine.agent.AgentExecutionRequest
import decompengine.agent.AgentFileChange
import decompengine.agent.AgentFileChangeKind
import decompengine.agent.AgentOperation
import decompengine.agent.AgentPathRule
import decompengine.agent.AgentWorkspacePath
import decompengine.agent.AgentWorkspaceRoot
import decompengine.builtin.BuiltinAgentHarness
import decompengine.builtin.BuiltinCompletion
import decompengine.builtin.BuiltinExecutionControl
import decompengine.builtin.BuiltinLoopEvidence
import decompengine.builtin.BuiltinToolResult
import decompengine.builtin.BuiltinToolSession
import decompengine.builtin.provider.ModelEvent
import decompengine.builtin.provider.ModelFinishReason
import decompengine.builtin.provider.ModelProvider
import decompengine.builtin.provider.ModelResponse
import decompengine.builtin.provider.ModelToolCall
import decompengine.builtin.provider.ModelToolDefinition
import decompengine.builtin.provider.ModelUsage
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class BuiltinExecutionEvidenceTest {
    @Test
    fun `built-in receipt binds route request changes events and filesystem audit`() {
        val rootPath = Files.createTempDirectory(Path.of("build"), "builtin-receipt-")
        try {
            val workspace = AgentWorkspaceRoot("project", rootPath.toAbsolutePath().normalize())
            val target = AgentWorkspacePath("project", "src/modules/parse.c")
            val bytes = "int parse_input(void) { return 17; }\n".toByteArray()
            val change = AgentFileChange(
                target,
                AgentFileChangeKind.CREATED,
                beforeSha256 = null,
                afterSha256 = sha256(bytes),
                sizeBytes = bytes.size.toLong(),
            )
            var edited = false
            val session = object : BuiltinToolSession {
                override val definitions = listOf(ModelToolDefinition("write_text", "Edit fixture source", buildJsonObject {
                    put("type", "object")
                    put("additionalProperties", false)
                    putJsonObject("properties") { putJsonObject("text") { put("type", "string") } }
                    putJsonArray("required") { add(JsonPrimitive("text")) }
                }))
                override fun authorize(call: ModelToolCall, control: BuiltinExecutionControl): Boolean = true
                override fun execute(call: ModelToolCall, control: BuiltinExecutionControl): BuiltinToolResult {
                    edited = true
                    return BuiltinToolResult("edited")
                }
                override fun changes(control: BuiltinExecutionControl): List<AgentFileChange> = if (edited) listOf(change) else emptyList()
                override fun finalChanges(): List<AgentFileChange> = if (edited) listOf(change) else emptyList()
                override fun finalToolAudit() = buildJsonObject {
                    putJsonArray("filesystem") {
                        add(buildJsonObject {
                            put("sequence", 0)
                            put("callIdSha256", sha256("call-1".toByteArray()))
                            put("methodSha256", sha256("fs/write_text_file".toByteArray()))
                            put("requestedPathSha256", sha256(target.relativePath.toByteArray()))
                            putJsonObject("policyPath") {
                                put("rootSha256", sha256(target.rootId.toByteArray()))
                                put("pathSha256", sha256(target.relativePath.toByteArray()))
                            }
                            put("outcome", "ALLOWED")
                            put("reason", "COMPLETED")
                        })
                    }
                    putJsonArray("restoration") { }
                    putJsonArray("context") { }
                }
                override fun validateCompletion(control: BuiltinExecutionControl) = BuiltinCompletion.REQUIRED
                override fun close() = Unit
            }
            var calls = 0
            val provider = ModelProvider { _, emit ->
                calls++
                val response = if (calls == 1) {
                    ModelResponse("", listOf(ModelToolCall("call-1", "write_text", buildJsonObject { put("text", "source") })),
                        ModelFinishReason.TOOL_CALLS, ModelUsage(10, 5, false), 1)
                } else {
                    ModelResponse("complete", emptyList(), ModelFinishReason.STOP, ModelUsage(10, 5, false), 1)
                }
                response.toolCalls.forEach { emit(ModelEvent.ToolCall(it)) }
                if (response.text.isNotEmpty()) emit(ModelEvent.TextDelta(response.text))
                emit(ModelEvent.Usage(response.usage))
                emit(ModelEvent.Finished(response.finishReason))
                response
            }
            val provenance = AcpHarnessProvenance(
                harness = "builtin",
                implementationId = "builtin-loop-v1",
                agentExecutionContractVersion = 1,
                acpProtocolVersion = null,
                acpSdkVersion = null,
                configurationSha256 = "a".repeat(64),
                deprecated = false,
                model = "fixture-model",
                reasoningEffort = "low",
            )
            val harness = BuiltinAgentHarness(provider, { _, _ -> session }, factoryProvenance = provenance)
            val request = AgentExecutionRequest(
                objective = "edit source",
                workspaceRoots = listOf(workspace),
                accessPolicy = AgentAccessPolicy(listOf(AgentPathRule(target,
                    setOf(AgentOperation.READ_FILE, AgentOperation.WRITE_FILE, AgentOperation.CREATE_FILE)))),
                limits = AgentExecutionLimits(),
            )
            val recorder = BoundedAgentExecutionEventRecorder()
            val receipt = harness.executeReceipt(request, recorder::record)
            val evidence = assertNotNull(ReconstructionAgentExecutionEvidence.captureOrNull(
                request, "parse", "b".repeat(64), receipt, recorder.receiptSnapshot(),
            ))
            val loop = receipt.providerEvidence as BuiltinLoopEvidence
            assertTrue(evidence.releaseComplete,
                "stop=${loop.stop}, cleanup=${loop.cleanupComplete}, modelCalls=${loop.modelCalls}, " +
                    "toolCalls=${loop.toolCalls}, candidates=${loop.candidateChanges.size}, " +
                    "resultChanges=${receipt.requireResult().changes.size}, audit=${loop.toolAudit != null}, " +
                    "resultStop=${receipt.requireResult().stopReason}, candidatesMatch=${loop.candidateChanges == receipt.requireResult().changes}, " +
                    "eventsComplete=${recorder.receiptSnapshot().complete}, " +
                    "eventsMatch=${recorder.receiptSnapshot().events.filterIsInstance<AgentFileChangeEvent>().map { it.change } == receipt.requireResult().changes}")

            val json = evidence.toReceiptJson("parse")
            // Pinned before the ACP receipt writer left production (#2189): a built-in receipt records
            // its tool audit under "provider" and always closes with these three empty policy audits.
            val emptyAudit = "{\"maximumRetainedRecords\":4096,\"recordCount\":0,\"aggregateSha256\":" +
                "\"f052d58065937e8a5fe2ca75bd8e1d08bd4e924b750b48e6d7404bf7bd115e00\",\"records\":[]}"
            assertEquals(
                "\n  \"policyAudits\": {\n    \"filesystem\": $emptyAudit,\n    \"terminal\": $emptyAudit," +
                    "\n    \"permission\": $emptyAudit\n  },\n  \"process\":null,\"sandbox\":null\n}\n",
                json.substring(json.indexOf("\n  \"policyAudits\"")),
            )
            val verified = verifyAcpExecutionReceiptDocument(
                json.toByteArray(), "decomp-engine.reconstruction-acp-execution-receipt", "moduleId", "parse",
            )
            assertTrue(verified.releaseComplete)
            assertEquals("returned-completed", verified.terminalOutcome)
            assertEquals(agentFileChangeSetSha256(listOf(change)), verified.resultChangesSha256)
            assertEquals(null, verified.releaseFacts)
            assertEquals(1, assertNotNull(verified.changes).size)
            assertFalse(builtinAuditCoversChanges(buildJsonObject {
                putJsonArray("filesystem") { }
                putJsonArray("restoration") { }
                putJsonArray("context") { }
            }, listOf(change)))
            val audit = assertNotNull(loop.toolAudit)
            fun event(call: String, tool: String, status: String) =
                BuiltinToolEventClaim(sha256(call.toByteArray()), sha256(tool.toByteArray()), status)
            val started = event("call-1", "write_text", "in-progress")
            val succeeded = event("call-1", "write_text", "succeeded")
            assertTrue(builtinAuditMatchesToolEvents(audit, 1, listOf(started, succeeded)))
            assertFalse(builtinAuditMatchesToolEvents(audit, 2, listOf(started, succeeded)), "uncounted call")
            assertFalse(builtinAuditMatchesToolEvents(audit, 0, emptyList()), "operation without a tool event")
            assertFalse(builtinAuditMatchesToolEvents(audit, 1, listOf(succeeded)), "call that never started")
            assertFalse(builtinAuditMatchesToolEvents(audit, 1, listOf(started, event("call-1", "write_text", "failed"))))
            assertFalse(builtinAuditMatchesToolEvents(audit, 1,
                listOf(event("call-2", "write_text", "in-progress"), event("call-2", "write_text", "succeeded"))), "other call")
            assertFalse(builtinAuditMatchesToolEvents(audit, 1,
                listOf(event("call-1", "read_text", "in-progress"), event("call-1", "read_text", "succeeded"))), "a read is not a write")
            val record = audit.getValue("filesystem").jsonArray.single()
            val none = JsonArray(emptyList())
            assertFalse(builtinAuditMatchesToolEvents(JsonObject(audit + ("restoration" to JsonArray(listOf(record)))),
                1, listOf(started, succeeded)), "restored files have no tool event")
            assertFalse(builtinAuditCoversChanges(JsonObject(audit +
                mapOf("filesystem" to none, "restoration" to JsonArray(listOf(record)))), listOf(change)), "restored write")
            fun context(tool: String) = JsonObject(audit + mapOf("filesystem" to none, "context" to JsonArray(listOf(buildJsonObject {
                put("callIdSha256", sha256("call-1".toByteArray())); put("toolSha256", sha256(tool.toByteArray()))
                put("resultSha256", "0".repeat(64)); put("failed", false)
            }))))
            assertTrue(builtinAuditMatchesToolEvents(context("read_evidence"), 1,
                listOf(event("call-1", "read_evidence", "in-progress"), event("call-1", "read_evidence", "succeeded"))))
            assertFalse(builtinAuditMatchesToolEvents(context("write_text"), 1, listOf(started, succeeded)), "context tools only read")
            assertEquals("builtin", kotlinx.serialization.json.Json.parseToJsonElement(json)
                .jsonObject.getValue("provider").jsonObject.getValue("id").jsonPrimitive.content)

            val auditOffset = json.indexOf("\"toolAuditSha256\":\"")
            assertTrue(auditOffset >= 0)
            val start = auditOffset + "\"toolAuditSha256\":\"".length
            val tampered = json.replaceRange(start, start + 64, "0".repeat(64))
            assertFailsWith<IllegalArgumentException> {
                verifyAcpExecutionReceiptDocument(
                    tampered.toByteArray(), "decomp-engine.reconstruction-acp-execution-receipt", "moduleId", "parse",
                )
            }
        } finally {
            rootPath.toFile().deleteRecursively()
        }
    }

    private fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256")
        .digest(bytes).joinToString("") { "%02x".format(it) }
}
