package decompengine.builtin

import com.agentclientprotocol.model.FileSystemCapability
import com.agentclientprotocol.model.ReadTextFileResponse
import com.agentclientprotocol.model.WriteTextFileResponse
import com.agentclientprotocol.protocol.AcpExpectedError
import decompengine.acp.AcpFilesystemSession
import decompengine.agent.AgentAccessPolicy
import decompengine.agent.AgentExecutionRequest
import decompengine.agent.AgentOperation
import decompengine.agent.AgentPathRule
import decompengine.agent.AgentWorkspacePath
import decompengine.agent.AgentWorkspaceRoot
import decompengine.builtin.provider.ModelToolCall
import java.nio.file.Path
import java.util.concurrent.CancellationException
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * Pins which broker outcomes the built-in file tools turn into a failed tool result. Written
 * against the ACP SDK's types before that dependency was removed (#2189); only the imports above
 * name where the types live.
 */
class BuiltinToolRefusalMappingTest {
    private val root = AgentWorkspaceRoot("project", Path.of("/workspace/project"))
    private val request = AgentExecutionRequest("repair source", listOf(root), accessPolicy = AgentAccessPolicy(listOf(
        AgentPathRule(AgentWorkspacePath(root.id, "source.c"), setOf(AgentOperation.READ_FILE, AgentOperation.WRITE_FILE)),
    )))
    private fun control() = BuiltinExecutionControl(request, System.nanoTime() + request.limits.wallClockTimeout.toNanos())
    private fun call(name: String, content: String? = null) = ModelToolCall("call-1", name, buildJsonObject {
        put("root", "project"); put("path", "source.c"); content?.let { put("content", it) }
    })

    private class ThrowingSession(private val failure: () -> Throwable) : AcpFilesystemSession {
        override val capability = FileSystemCapability(readTextFile = true, writeTextFile = true)
        override suspend fun readTextFile(sessionId: String, requestedPath: String, line: UInt?, limit: UInt?): ReadTextFileResponse =
            throw failure()
        override suspend fun writeTextFile(sessionId: String, requestedPath: String, content: String): WriteTextFileResponse =
            throw failure()
        override fun close() = Unit
    }

    @Test fun `expected broker refusal becomes a failed tool result without the broker's text`() {
        val dispatcher = BuiltinFilesystemDispatcher(request, ThrowingSession { AcpExpectedError("refused /workspace/project/source.c") }, 4096)

        val search = ModelToolCall("call-1", "search_text", buildJsonObject {
            put("root", "project"); put("path", "source.c"); put("query", "needle")
        })
        for (tool in listOf(call("read_text"), search, call("write_text", "new"))) {
            val result = dispatcher.execute(tool, control())
            assertTrue(result.failed, tool.name)
            assertEquals("shared filesystem authority denied or failed this operation", result.content, tool.name)
        }
    }

    @Test fun `coroutine cancellation from a broker call is rethrown and never becomes a tool result`() {
        val thrown = CancellationException("caller stopped")
        val dispatcher = BuiltinFilesystemDispatcher(request, ThrowingSession { thrown }, 4096)

        assertSame(thrown, assertFailsWith<CancellationException> { dispatcher.execute(call("read_text"), control()) })
        assertSame(thrown, assertFailsWith<CancellationException> { dispatcher.execute(call("write_text", "new"), control()) })
    }

    @Test fun `unexpected broker failures are rethrown and never become a tool result`() {
        val state = IllegalStateException("captured filesystem is closed")
        val dispatcher = BuiltinFilesystemDispatcher(request, ThrowingSession { state }, 4096)

        assertSame(state, assertFailsWith<IllegalStateException> { dispatcher.execute(call("read_text"), control()) })
        assertFalse((state as Throwable) is AcpExpectedError)
    }

    @Test fun `successful broker answers are passed through as the tool result`() {
        val session = object : AcpFilesystemSession {
            override val capability = FileSystemCapability(readTextFile = true, writeTextFile = true)
            var written: String? = null
            override suspend fun readTextFile(sessionId: String, requestedPath: String, line: UInt?, limit: UInt?) =
                ReadTextFileResponse("alpha\nneedle here\n")
            override suspend fun writeTextFile(sessionId: String, requestedPath: String, content: String): WriteTextFileResponse {
                written = "$requestedPath=$content"
                return WriteTextFileResponse()
            }
            override fun close() = Unit
        }
        val dispatcher = BuiltinFilesystemDispatcher(request, session, 4096)

        assertEquals("alpha\nneedle here\n", dispatcher.execute(call("read_text"), control()).content)
        val write = dispatcher.execute(call("write_text", "new"), control())
        assertFalse(write.failed)
        assertEquals("candidate text replaced", write.content)
        assertEquals("/workspace/project/source.c=new", session.written)
    }
}
