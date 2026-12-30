package decompengine.acp

import com.agentclientprotocol.model.CreateTerminalResponse
import com.agentclientprotocol.model.EnvVariable
import com.agentclientprotocol.model.FileSystemCapability
import com.agentclientprotocol.model.KillTerminalCommandResponse
import com.agentclientprotocol.model.ReadTextFileResponse
import com.agentclientprotocol.model.ReleaseTerminalResponse
import com.agentclientprotocol.model.SessionUpdate
import com.agentclientprotocol.model.TerminalExitStatus
import com.agentclientprotocol.model.TerminalOutputResponse
import com.agentclientprotocol.model.ToolCallContent
import com.agentclientprotocol.model.ToolCallId
import com.agentclientprotocol.model.ToolCallStatus
import com.agentclientprotocol.model.ToolKind
import com.agentclientprotocol.model.WaitForTerminalExitResponse
import com.agentclientprotocol.model.WriteTextFileResponse
import decompengine.agent.AgentAccessPolicy
import decompengine.agent.AgentExecutionRequest
import decompengine.agent.AgentOperation
import decompengine.agent.AgentPathRule
import decompengine.agent.AgentWorkspacePath
import decompengine.agent.AgentWorkspaceRoot
import decompengine.repair.BoundedRepairOutput
import decompengine.repair.RepairResourceBudget
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNull

/**
 * Pins the fields and defaults of the values the brokers take and return and the built-in tools
 * read. Written against the ACP SDK's model before that dependency was removed (#2189); only the
 * imports above name where the types live.
 */
class AcpBrokerCarrierTypesTest {
    @Test
    fun `filesystem capability and responses carry exactly the fields the tools read`() {
        val disabled = FileSystemCapability()
        assertEquals(false, disabled.readTextFile)
        assertEquals(false, disabled.writeTextFile)
        val readOnly = FileSystemCapability(readTextFile = true)
        assertEquals(true, readOnly.readTextFile)
        assertEquals(false, readOnly.writeTextFile)
        assertEquals(FileSystemCapability(readTextFile = true, writeTextFile = false), readOnly)
        assertNotEquals(FileSystemCapability(readTextFile = true, writeTextFile = true), readOnly)

        val read = ReadTextFileResponse("line one\nline two\n")
        assertEquals("line one\nline two\n", read.content)
        assertEquals(ReadTextFileResponse("line one\nline two\n"), read)
        assertNotEquals(ReadTextFileResponse("other"), read)

        assertEquals(WriteTextFileResponse(), WriteTextFileResponse())
        assertEquals(WriteTextFileResponse().hashCode(), WriteTextFileResponse().hashCode())
    }

    @Test
    fun `terminal request and response values carry exactly the fields the tools read`() {
        val variable = EnvVariable("MODE", "strict")
        assertEquals("MODE", variable.name)
        assertEquals("strict", variable.value)
        assertEquals(EnvVariable("MODE", "strict"), variable)
        assertNotEquals(EnvVariable("MODE", "other"), variable)

        val created = CreateTerminalResponse("terminal-1")
        assertEquals("terminal-1", created.terminalId)
        assertEquals(CreateTerminalResponse("terminal-1"), created)

        val running = TerminalOutputResponse(output = "partial", truncated = true)
        assertEquals("partial", running.output)
        assertEquals(true, running.truncated)
        assertNull(running.exitStatus)

        val unknownExit = TerminalExitStatus()
        assertNull(unknownExit.exitCode)
        assertNull(unknownExit.signal)
        val exit = TerminalExitStatus(exitCode = 3u, signal = "SIGTERM")
        assertEquals(3u, exit.exitCode)
        assertEquals("SIGTERM", exit.signal)
        val finished = TerminalOutputResponse(output = "", truncated = false, exitStatus = exit)
        assertEquals(exit, finished.exitStatus)
        assertEquals(TerminalOutputResponse("", false, TerminalExitStatus(3u, "SIGTERM")), finished)

        val unknownWait = WaitForTerminalExitResponse()
        assertNull(unknownWait.exitCode)
        assertNull(unknownWait.signal)
        val waited = WaitForTerminalExitResponse(exitCode = 0u)
        // The built-in process tool reports a pass only for this exact comparison.
        assertEquals(true, waited.exitCode == 0u && waited.signal == null)
        assertEquals(4_294_967_295L, WaitForTerminalExitResponse(exitCode = UInt.MAX_VALUE).exitCode?.toLong())
        assertEquals(WaitForTerminalExitResponse(exitCode = 0u, signal = null), waited)
        assertNotEquals(WaitForTerminalExitResponse(exitCode = 0u, signal = "SIGKILL"), waited)

        assertEquals(KillTerminalCommandResponse(), KillTerminalCommandResponse())
        assertEquals(ReleaseTerminalResponse(), ReleaseTerminalResponse())
    }

    @Test
    fun `tool-call binding values carry the tool-call id and terminal ids the terminal broker reads`() {
        val id = ToolCallId("call-1")
        assertEquals("call-1", id.value)
        assertEquals(ToolCallId("call-1"), id)

        val terminal = ToolCallContent.Terminal("terminal-1")
        assertEquals("terminal-1", terminal.terminalId)

        val update = SessionUpdate.ToolCallUpdate(
            toolCallId = id,
            title = "Run approved operation",
            kind = ToolKind.EXECUTE,
            status = ToolCallStatus.IN_PROGRESS,
            content = listOf(terminal),
        )
        assertEquals("call-1", update.toolCallId.value)
        assertEquals("Run approved operation", update.title)
        assertEquals(ToolKind.EXECUTE, update.kind)
        assertEquals(ToolCallStatus.IN_PROGRESS, update.status)
        assertEquals(listOf<ToolCallContent>(terminal), update.content)

        val bare = SessionUpdate.ToolCallUpdate(toolCallId = id)
        assertNull(bare.title)
        assertNull(bare.kind)
        assertNull(bare.status)
        assertNull(bare.content)

        val call = SessionUpdate.ToolCall(toolCallId = id, title = "Run approved operation", content = listOf(terminal))
        assertEquals("call-1", call.toolCallId.value)
        assertEquals(listOf<ToolCallContent>(terminal), call.content)

        assertEquals(
            listOf("READ", "EDIT", "DELETE", "MOVE", "SEARCH", "EXECUTE", "THINK", "FETCH", "SWITCH_MODE", "OTHER"),
            ToolKind.entries.map { it.name },
        )
        assertEquals(listOf("PENDING", "IN_PROGRESS", "COMPLETED", "FAILED"), ToolCallStatus.entries.map { it.name })
    }

    @Test
    fun `captured filesystem session returns those values with the broker's content and capability`() {
        val initial = mapOf("src/module.c" to "one\ntwo\nthree\n".toByteArray())
        val path = AgentWorkspacePath("project", "src/module.c")
        fun session(operations: Set<AgentOperation>) = AcpCapturedRepairFilesystem(
            initial,
            BoundedRepairOutput(initial, initial.keys, RepairResourceBudget()),
        ).open(
            AgentExecutionRequest(
                objective = "repair the captured source",
                workspaceRoots = listOf(AgentWorkspaceRoot("project", ACP_CAPTURED_REPAIR_WORKSPACE)),
                accessPolicy = AgentAccessPolicy(listOf(AgentPathRule(path, operations))),
            ),
            AcpFilesystemLimits(),
            AcpFilesystemAuditRecorder(),
        )

        val readWrite = session(setOf(AgentOperation.READ_FILE, AgentOperation.WRITE_FILE))
        assertEquals(FileSystemCapability(readTextFile = true, writeTextFile = true), readWrite.capability)
        assertEquals(FileSystemCapability(readTextFile = true), session(setOf(AgentOperation.READ_FILE)).capability)
        val absolute = "$ACP_CAPTURED_REPAIR_WORKSPACE/src/module.c"
        runBlocking {
            assertEquals(ReadTextFileResponse("one\ntwo\nthree\n"), readWrite.readTextFile("session", absolute, null, null))
            assertEquals(ReadTextFileResponse("two\n"), readWrite.readTextFile("session", absolute, 2u, 1u))
            assertEquals(WriteTextFileResponse(), readWrite.writeTextFile("session", absolute, "four\n"))
            assertEquals("four\n", readWrite.readTextFile("session", absolute, null, null).content)
        }
    }
}
