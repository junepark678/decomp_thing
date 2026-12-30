package decompengine.acp

import decompengine.agent.AgentAccessPolicy
import decompengine.agent.AgentCancellation
import decompengine.agent.AgentExecutionRequest
import decompengine.agent.AgentFileChangeKind
import decompengine.agent.AgentOperation
import decompengine.agent.AgentPathRule
import decompengine.agent.AgentWorkspacePath
import decompengine.agent.AgentWorkspaceRoot
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.time.Duration
import java.util.concurrent.atomic.AtomicInteger
import kotlin.io.path.ExperimentalPathApi
import kotlin.io.path.createTempDirectory
import kotlin.io.path.deleteRecursively
import kotlin.io.path.writeBytes
import kotlin.io.path.writeText
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** Cancellation, wall time and large files at the snapshot itself, with no harness or sandbox around it. */
class WorkspaceSnapshotBudgetTest {
    @Test
    fun `a file larger than one read buffer is hashed completely and reported as modified`() {
        val root = workspace()
        val before = ByteArray(2 * 1024 * 1024) { 'x'.code.toByte() }
        val after = before.copyOf().also { it[it.size - 1] = 'y'.code.toByte() }
        root.resolve("src/large").writeBytes(before)
        val request = request(root)

        val first = WorkspaceSnapshot.capture(request, budget())
        root.resolve("src/large").writeBytes(after)
        val change = first.diff(WorkspaceSnapshot.capture(request, budget()), request, budget()).changes.single()

        assertEquals(AgentWorkspacePath("project", "src/large"), change.path)
        assertEquals(AgentFileChangeKind.MODIFIED, change.kind)
        assertEquals(sha256(before), change.beforeSha256)
        assertEquals(sha256(after), change.afterSha256)
    }

    @Test
    fun `requested cancellation stops the capture at its first checkpoint only when it is honored`() {
        val root = workspace()
        root.resolve("src/file").writeText("content")
        val request = request(root)
        val polls = AtomicInteger()
        val cancelled = AgentCancellation { polls.incrementAndGet(); true }

        val stopped = assertFailsWith<RuntimeException> {
            WorkspaceSnapshot.capture(request, budget(cancellation = cancelled, honorCancellation = true))
        }
        assertEquals("decompengine.acp.WorkspaceSnapshotCancelled", stopped.javaClass.name)
        assertEquals(1, polls.get())

        // The final snapshot after a run ignores the caller's cancellation so that changes are still reported.
        polls.set(0)
        val unhonored = budget(cancellation = cancelled, honorCancellation = false)
        val complete = WorkspaceSnapshot.capture(request, unhonored)
        assertEquals(0, polls.get())
        root.resolve("src/file").writeText("changed")
        val change = complete.diff(WorkspaceSnapshot.capture(request, budget()), request, budget()).changes.single()
        assertEquals(AgentFileChangeKind.MODIFIED, change.kind)
    }

    @Test
    fun `cancellation that arrives during traversal stops the capture without a partial snapshot`() {
        val root = workspace()
        repeat(8) { root.resolve("src/file-$it").writeText("content $it") }
        val request = request(root)
        val polls = AtomicInteger()
        val cancellation = AgentCancellation { polls.incrementAndGet() >= 4 }

        val stopped = assertFailsWith<RuntimeException> {
            WorkspaceSnapshot.capture(request, budget(cancellation = cancellation, honorCancellation = true))
        }

        assertEquals("decompengine.acp.WorkspaceSnapshotCancelled", stopped.javaClass.name)
        assertEquals(4, polls.get())
    }

    @Test
    fun `an expired wall deadline stops the capture whether or not cancellation is honored`() {
        val root = workspace()
        root.resolve("src/file").writeText("content")
        val request = request(root)

        for (honorCancellation in listOf(true, false)) {
            val stopped = assertFailsWith<RuntimeException>("honorCancellation=$honorCancellation") {
                WorkspaceSnapshot.capture(
                    request,
                    budget(deadline = MonotonicDeadline(Duration.ZERO), honorCancellation = honorCancellation),
                )
            }
            assertEquals("decompengine.acp.WorkspaceSnapshotTimedOut", stopped.javaClass.name)
        }

        // An honored cancellation is reported before the deadline when both hold.
        val both = assertFailsWith<RuntimeException> {
            WorkspaceSnapshot.capture(
                request,
                budget(AgentCancellation { true }, MonotonicDeadline(Duration.ZERO), honorCancellation = true),
            )
        }
        assertEquals("decompengine.acp.WorkspaceSnapshotCancelled", both.javaClass.name)
    }

    @Test
    fun `cancellation and deadline stops are not limit refusals and carry no text`() {
        val expired = WorkspaceSnapshotBudget(AgentCancellation.NONE, MonotonicDeadline(Duration.ZERO), true)
        val cancelled = WorkspaceSnapshotBudget(AgentCancellation { true }, MonotonicDeadline(Duration.ofSeconds(10)), true)

        for (budget in listOf(expired, cancelled)) {
            val stopped = assertFailsWith<RuntimeException> { budget.checkpoint() }
            assertTrue(stopped !is WorkspaceSnapshotLimitExceeded && stopped !is WorkspaceSnapshotInvalidEntry)
            assertEquals(null, stopped.message)
            assertEquals(null, stopped.cause)
            // Every entry passes the same checkpoint before it is counted.
            assertEquals(stopped.javaClass, assertFailsWith<RuntimeException> { budget.entry() }.javaClass)
        }
    }

    private val workspaces = mutableListOf<Path>()

    @OptIn(ExperimentalPathApi::class)
    @AfterTest
    fun deleteWorkspaces() {
        workspaces.forEach { it.deleteRecursively() }
        workspaces.clear()
    }

    /** Repository-local fixture root: tests must not create files outside the repository. */
    private fun workspace(): Path = createTempDirectory(
        Files.createDirectories(Path.of("build", "test-tmp", "workspace-snapshot-budget").toAbsolutePath()), "ws-",
    ).also {
        workspaces.add(it)
        Files.createDirectory(it.resolve("src"))
    }

    private fun request(root: Path): AgentExecutionRequest {
        val operations = setOf(AgentOperation.READ_FILE, AgentOperation.WRITE_FILE)
        return AgentExecutionRequest(
            "snapshot fixture",
            listOf(AgentWorkspaceRoot("project", root)),
            emptyList(),
            AgentAccessPolicy(listOf(AgentPathRule(AgentWorkspacePath("project", "src"), operations, recursive = true))),
        )
    }

    private fun budget(
        cancellation: AgentCancellation = AgentCancellation.NONE,
        deadline: MonotonicDeadline = MonotonicDeadline(Duration.ofSeconds(30)),
        honorCancellation: Boolean = true,
    ) = WorkspaceSnapshotBudget(cancellation, deadline, honorCancellation)

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
}
