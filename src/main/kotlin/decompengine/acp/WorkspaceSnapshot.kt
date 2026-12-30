package decompengine.acp

import decompengine.agent.AgentCancellation
import decompengine.agent.AgentExecutionException
import decompengine.agent.AgentExecutionRequest
import decompengine.agent.AgentFailure
import decompengine.agent.AgentFailureKind
import decompengine.agent.AgentFileChangeKind
import decompengine.agent.AgentOperation
import decompengine.agent.AgentSessionReference
import decompengine.agent.AgentWorkspacePath
import java.io.IOException
import java.nio.file.Path
import java.time.Duration

private data class FileMetadata(val mode: Int, val uid: Int, val gid: Int, val linkCount: Int)
private data class FileState(val sha256: String, val size: Long, val metadata: FileMetadata, val validUtf8: Boolean)

internal data class WorkspaceSnapshotLimits(
    val entries: Int = 8192,
    val files: Int = 4096,
    val fileBytes: Long = 8L * 1024 * 1024,
    val totalBytes: Long = 64L * 1024 * 1024,
) {
    init {
        require(entries in 1..8192 && files in 1..4096)
        require(fileBytes in 1..8L * 1024 * 1024 && totalBytes in 1..64L * 1024 * 1024)
    }
}

internal class WorkspaceSnapshotLimitExceeded(val dimension: String) : RuntimeException()
internal class WorkspaceSnapshotInvalidEntry(val reason: String) : RuntimeException()

/** Snapshot admission follows the broker's single-link regular-file policy before capture work. */
internal fun <T> withSingleLinkWorkspaceSnapshotFile(linkCount: Int, capture: () -> T): T {
    if (linkCount != 1) throw WorkspaceSnapshotInvalidEntry("unsupported-link-count")
    return capture()
}

internal class WorkspaceSnapshotBudget(
    private val cancellation: AgentCancellation,
    private val wallDeadline: MonotonicDeadline,
    private val honorCancellation: Boolean,
    private val limits: WorkspaceSnapshotLimits = WorkspaceSnapshotLimits(),
) {
    private var entries = 0
    private var files = 0
    private var bytes = 0L

    fun entry() {
        checkpoint()
        if (entries == limits.entries) throw WorkspaceSnapshotLimitExceeded("entry-count")
        entries++
    }

    fun file() {
        if (files == limits.files) throw WorkspaceSnapshotLimitExceeded("file-count")
        files++
    }

    fun declaredSize(size: Long) {
        if (size < 0 || size > limits.fileBytes) throw WorkspaceSnapshotLimitExceeded("file-bytes")
        if (size > limits.totalBytes - bytes) throw WorkspaceSnapshotLimitExceeded("total-bytes")
    }

    fun readBytes(count: Int, fileSize: Long) {
        if (fileSize > limits.fileBytes) throw WorkspaceSnapshotLimitExceeded("file-bytes")
        if (count > limits.totalBytes - bytes) throw WorkspaceSnapshotLimitExceeded("total-bytes")
        bytes += count
    }

    fun checkpoint() {
        if (honorCancellation && cancellation.isCancellationRequested()) throw WorkspaceSnapshotCancelled()
        if (wallDeadline.hasExpired()) throw WorkspaceSnapshotTimedOut()
    }
}

private class WorkspaceSnapshotCancelled : RuntimeException()
private class WorkspaceSnapshotTimedOut : RuntimeException()

internal class WorkspaceSnapshot private constructor(
    private val files: Map<AgentWorkspacePath, FileState>,
) {
    fun diff(
        after: WorkspaceSnapshot,
        request: AgentExecutionRequest,
        budget: WorkspaceSnapshotBudget,
        session: AgentSessionReference? = null,
    ): WorkspaceChangeSet {
        return (files.keys + after.files.keys)
            .distinct()
            .sortedWith(compareBy(AgentWorkspacePath::rootId, AgentWorkspacePath::relativePath))
            .mapNotNull { path ->
                budget.checkpoint()
                val beforeState = files[path]
                val afterState = after.files[path]
                if (beforeState != null && afterState != null && beforeState.metadata != afterState.metadata) {
                    throw AgentExecutionException(AgentFailure(
                        AgentFailureKind.WORKSPACE_VIOLATION,
                        "ACP workspace file metadata changed without metadata authority; changes are indeterminate",
                        session = session,
                        details = mapOf("phase" to "final-workspace-snapshot", "reason" to "file-metadata-changed"),
                    ))
                }
                if (beforeState == afterState) return@mapNotNull null
                val kind = when {
                    beforeState == null -> AgentFileChangeKind.CREATED
                    afterState == null -> AgentFileChangeKind.DELETED
                    else -> AgentFileChangeKind.MODIFIED
                }
                val operation = when (kind) {
                    AgentFileChangeKind.CREATED -> AgentOperation.CREATE_FILE
                    AgentFileChangeKind.MODIFIED -> AgentOperation.WRITE_FILE
                    AgentFileChangeKind.DELETED -> AgentOperation.DELETE_FILE
                }
                if (!request.accessPolicy.allowsMutation(
                        path,
                        operation,
                        (afterState ?: beforeState)?.size,
                        (afterState ?: beforeState)?.validUtf8,
                    )) {
                    throw AgentExecutionException(
                        AgentFailure(
                            AgentFailureKind.WORKSPACE_VIOLATION,
                            "ACP agent changed a path without $operation authority: ${path.rootId}:${path.relativePath}",
                            session = session,
                            details = mapOf("phase" to "final-workspace-snapshot", "rootId" to path.rootId, "relativePath" to path.relativePath),
                        ),
                    )
                }
                WorkspaceSnapshotChange(
                    source = path,
                    kind = kind,
                    beforeSha256 = beforeState?.sha256,
                    afterSha256 = afterState?.sha256,
                    beforeSizeBytes = beforeState?.size,
                    afterSizeBytes = afterState?.size,
                )
            }
            .let { WorkspaceChangeSetClassifier.classify(it, budget::checkpoint) }
    }

    companion object {
        fun capture(request: AgentExecutionRequest, budget: WorkspaceSnapshotBudget): WorkspaceSnapshot {
            val states = LinkedHashMap<AgentWorkspacePath, FileState>()
            val roots = LinkedHashMap<String, LinuxDescriptor>()
            fun visit(rootId: String, parent: LinuxDescriptor, name: String, relative: String,
                      recursive: Boolean, missingAllowed: Boolean, depth: Int) {
                budget.checkpoint()
                if (depth > 64) throw WorkspaceSnapshotLimitExceeded("directory-depth")
                val entry = LinuxFilesystemSyscalls.openPathAtOrNull(parent.fd, name)
                if (entry == null) {
                    if (missingAllowed) return
                    throw WorkspaceSnapshotInvalidEntry("entry-disappeared")
                }
                entry.use {
                    val identity = entry.identity
                    if (identity.isSymbolicLink) throw WorkspaceSnapshotInvalidEntry("symbolic-link")
                    if (identity.isRegularFile) {
                        withSingleLinkWorkspaceSnapshotFile(identity.linkCount) {
                            val path = AgentWorkspacePath(rootId, relative)
                            if (path !in states) {
                                budget.file()
                                val anchor = Path.of("/proc/self/fd/${roots.getValue(rootId).fd}")
                                states[path] = hashFile(anchor, relative, budget, identity)
                            }
                        }
                    } else if (identity.isDirectory) {
                        if (recursive) LinuxFilesystemSyscalls.openDirectoryAt(parent.fd, name).use { directory ->
                            if (directory.identity != identity) throw WorkspaceSnapshotInvalidEntry("directory-binding-changed")
                            val names = LinuxFilesystemSyscalls.directoryEntryNames(directory, 8192, budget::entry)
                            names.forEach { child -> visit(rootId, directory, child, "$relative/$child", true, false, depth + 1) }
                        }
                    } else throw WorkspaceSnapshotInvalidEntry("special-file")
                }
            }
            try {
                request.accessPolicy.pathRules.forEach { rule ->
                    budget.entry()
                    val root = request.workspaceRoots.single { it.id == rule.path.rootId }
                    val pinnedRoot = roots[root.id] ?: run {
                        if (roots.size == 64) throw WorkspaceSnapshotLimitExceeded("root-count")
                        if (root.path.fileSystem != java.nio.file.FileSystems.getDefault()) {
                            throw WorkspaceSnapshotInvalidEntry("unsupported-filesystem")
                        }
                        LinuxFilesystemSyscalls.requireSupported(root.path)
                        LinuxFilesystemSyscalls.openRoot(root.path).also { roots[root.id] = it }
                    }
                    val parts = rule.path.relativePath.split('/')
                    if (parts.size > 64) throw WorkspaceSnapshotLimitExceeded("directory-depth")
                    val parents = mutableListOf<LinuxDescriptor>()
                    try {
                        var parent = pinnedRoot
                        for (segment in parts.dropLast(1)) {
                            budget.entry()
                            val entry = LinuxFilesystemSyscalls.openPathAtOrNull(parent.fd, segment) ?: return@forEach
                            entry.use {
                                if (entry.identity.isSymbolicLink) throw WorkspaceSnapshotInvalidEntry("symbolic-link")
                                if (!entry.identity.isDirectory) throw WorkspaceSnapshotInvalidEntry("parent-not-directory")
                                parent = LinuxFilesystemSyscalls.openDirectoryAt(parent.fd, segment).also { parents += it }
                                if (parent.identity != entry.identity) throw WorkspaceSnapshotInvalidEntry("directory-binding-changed")
                            }
                        }
                        visit(root.id, parent, parts.last(), rule.path.relativePath, rule.recursive, true, parts.size)
                    } finally {
                        parents.asReversed().forEach { it.close() }
                    }
                }
                roots.forEach { (id, pinned) ->
                    budget.checkpoint()
                    val root = request.workspaceRoots.single { it.id == id }
                    LinuxFilesystemSyscalls.openRoot(root.path).use { current ->
                        if (current.identity != pinned.identity) throw WorkspaceSnapshotInvalidEntry("root-binding-changed")
                    }
                }
                return WorkspaceSnapshot(states)
            } catch (_: IOException) {
                throw WorkspaceSnapshotInvalidEntry("entry-unavailable")
            } finally {
                roots.values.toList().asReversed().forEach { it.close() }
            }
        }

        private fun hashFile(root: Path, relative: String, budget: WorkspaceSnapshotBudget, expected: LinuxFileIdentity): FileState {
            val result = try {
                decompengine.repair.hashStableRegularFile(root, relative,
                    budget::declaredSize, budget::readBytes, budget::checkpoint,
                    validateMetadata = { descriptor ->
                        if (LinuxFilesystemSyscalls.extendedAttributeNames(descriptor, budget::checkpoint).isNotEmpty()) {
                            throw WorkspaceSnapshotInvalidEntry("unsupported-extended-attributes")
                        }
                    })
            } catch (_: IOException) {
                throw WorkspaceSnapshotInvalidEntry("file-binding-unavailable")
            } catch (_: IllegalArgumentException) {
                throw WorkspaceSnapshotInvalidEntry("file-binding-changed")
            }
            if (result.identity != expected) throw WorkspaceSnapshotInvalidEntry("file-binding-changed")
            return FileState(result.sha256, result.size, FileMetadata(
                result.identity.mode, result.identity.uid, result.identity.gid, result.identity.linkCount), result.validUtf8)
        }
    }
}

internal class MonotonicDeadline(timeout: Duration) {
    private val startedAt = System.nanoTime()
    private val timeoutNanos = try {
        timeout.toNanos()
    } catch (_: ArithmeticException) {
        Long.MAX_VALUE
    }

    fun hasExpired(now: Long = System.nanoTime()): Boolean = elapsedNanos(now) >= timeoutNanos

    fun remainingMillis(now: Long = System.nanoTime()): Long {
        val remaining = (timeoutNanos - elapsedNanos(now)).coerceAtLeast(0)
        return remaining / NANOS_PER_MILLI + if (remaining % NANOS_PER_MILLI == 0L) 0 else 1
    }

    /** Observation only, using this original deadline; never a fresh budget. */
    fun observationSample(now: Long): LongArray {
        val elapsed = elapsedNanos(now)
        return longArrayOf(elapsed, (timeoutNanos - elapsed).coerceAtLeast(0))
    }

    private fun elapsedNanos(now: Long): Long = (now - startedAt).coerceAtLeast(0)
}

private const val NANOS_PER_MILLI = 1_000_000L
