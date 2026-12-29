package decompengine.builtin

import decompengine.builtin.provider.ModelEvent
import decompengine.builtin.provider.ModelFailureKind
import decompengine.builtin.provider.ModelProvider
import decompengine.builtin.provider.ModelProviderException
import decompengine.builtin.provider.ModelRequest
import decompengine.builtin.provider.ModelResponse
import decompengine.builtin.provider.ModelUsage
import kotlinx.serialization.json.*
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.OpenOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption.CREATE
import java.nio.file.StandardOpenOption.WRITE
import java.nio.file.attribute.PosixFilePermissions
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.util.concurrent.ConcurrentHashMap

/** Data-only labels for one configured workflow's accounting records. */
class ModelUsageAccountingConfiguration(
    val path: Path,
    val userLabel: String,
    val workflow: String,
    val runId: String,
    val effort: String,
    val protectedRoots: List<Path> = emptyList(),
) {
    init {
        require(path.isAbsolute && path.normalize() == path) { "Invalid accounting file configuration" }
        require(userLabel.matches(Regex("[A-Za-z0-9][A-Za-z0-9_.-]{0,63}"))) { "Invalid accounting label" }
        require(workflow.matches(Regex("[A-Za-z0-9][A-Za-z0-9_.-]{0,63}"))) { "Invalid accounting workflow" }
        require(runId.matches(Regex("[A-Za-z0-9][A-Za-z0-9_.-]{0,127}"))) { "Invalid accounting run id" }
        require(effort.matches(Regex("[A-Za-z0-9][A-Za-z0-9_.-]{0,63}"))) { "Invalid accounting effort" }
    }
    override fun toString() = "ModelUsageAccountingConfiguration(redacted)"
}

/** One public integration point for wrapping a configured provider. */
fun withModelUsageAccounting(
    provider: ModelProvider,
    configuration: ModelUsageAccountingConfiguration,
): ModelProvider = ModelUsageAccountingProvider(provider, configuration)

private class ModelUsageAccountingProvider(
    private val delegate: ModelProvider,
    private val configuration: ModelUsageAccountingConfiguration,
) : ModelProvider {
    override val identity get() = delegate.identity

    override fun generate(request: ModelRequest, onEvent: (ModelEvent) -> Unit): ModelResponse {
        val started = System.nanoTime()
        val attempts = mutableListOf<Attempt>()
        var current = 1
        var attemptStarted = started
        try {
            val response = delegate.generate(request) { event ->
                if (event is ModelEvent.Retrying) {
                    attempts += Attempt(event.attempt, "retrying", event.kind.name.lowercase(),
                        elapsedMillis(attemptStarted), null)
                    current = event.attempt + 1
                    attemptStarted = System.nanoTime()
                }
                onEvent(event)
            }
            attempts += Attempt(current, if (response.finishReason.name == "REFUSED") "refused" else "success",
                null, elapsedMillis(attemptStarted), response.usage)
            attempts.forEach(::appendIgnoringFailure)
            return response
        } catch (failure: Throwable) {
            val kind = (failure as? ModelProviderException)?.kind
            val outcome = when (kind) {
                ModelFailureKind.CANCELLED -> "cancelled"
                ModelFailureKind.TIMEOUT -> "timed_out"
                else -> "failed"
            }
            attempts += Attempt(current, outcome, kind?.name?.lowercase(), elapsedMillis(attemptStarted), null)
            attempts.forEach(::appendIgnoringFailure)
            throw failure
        }
    }

    private fun appendIgnoringFailure(attempt: Attempt) {
        try { appendAccountingLine(configuration, delegate.identity?.model ?: "unknown", attempt) }
        catch (_: Exception) { /* Accounting is best effort and cannot replace a workflow result. */ }
    }

    private fun elapsedMillis(started: Long) = ((System.nanoTime() - started).coerceAtLeast(0) / 1_000_000)
}

private data class Attempt(val number: Int, val outcome: String, val failureKind: String?, val durationMillis: Long, val usage: ModelUsage?)

private val accountingLocks = ConcurrentHashMap<Path, Any>()

private fun appendAccountingLine(configuration: ModelUsageAccountingConfiguration, model: String, attempt: Attempt) {
    val path = configuration.path
    val roots = configuration.protectedRoots.map { it.toAbsolutePath().normalize() }
    require(roots.none { path.startsWith(it) }) { "Accounting path is not permitted" }
    val parent = path.parent ?: throw IllegalArgumentException("Accounting path is not permitted")
    require(roots.none { parent.startsWith(it) }) { "Accounting path is not permitted" }
    Files.createDirectories(parent, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
    require(!Files.isSymbolicLink(parent) && !Files.isSymbolicLink(path)) { "Accounting path is not permitted" }
    val realParent = parent.toRealPath()
    require(roots.none { root -> realParent.startsWith(root) ||
        (Files.exists(root, NOFOLLOW_LINKS) && realParent.startsWith(root.toRealPath())) }) {
        "Accounting path is not permitted"
    }
    if (Files.exists(path, NOFOLLOW_LINKS)) {
        require(Files.isRegularFile(path, NOFOLLOW_LINKS) &&
            Files.getPosixFilePermissions(path, NOFOLLOW_LINKS) == PosixFilePermissions.fromString("rw-------")) {
            "Accounting path is not permitted"
        }
    }
    val line = buildJsonObject {
        put("time", Instant.now().toString()); put("user", configuration.userLabel); put("runId", configuration.runId)
        put("workflow", configuration.workflow); put("model", model); put("effort", configuration.effort)
        put("outcome", attempt.outcome); put("failureKind", attempt.failureKind?.let(::JsonPrimitive) ?: JsonNull)
        put("durationMillis", attempt.durationMillis); put("attempt", attempt.number)
        put("inputTokens", attempt.usage?.inputTokens?.let(::JsonPrimitive) ?: JsonNull)
        put("outputTokens", attempt.usage?.outputTokens?.let(::JsonPrimitive) ?: JsonNull)
        put("reasoningTokens", JsonNull)
        put("estimated", attempt.usage?.estimated?.let(::JsonPrimitive) ?: JsonNull)
    }.toString() + "\n"
    val bytes = line.toByteArray(Charsets.UTF_8)
    synchronized(accountingLocks.computeIfAbsent(path) { Any() }) {
        FileChannel.open(path, setOf<OpenOption>(CREATE, WRITE, NOFOLLOW_LINKS),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))).use { channel ->
            channel.lock().use {
                channel.position(channel.size())
                val buffer = ByteBuffer.wrap(bytes)
                while (buffer.hasRemaining()) channel.write(buffer)
                channel.force(true)
            }
        }
    }
}

data class ModelUsageTotals(val user: String, val model: String, val day: LocalDate, val requests: Long,
                            val inputTokens: Long, val outputTokens: Long, val reasoningTokens: Long)

data class ModelUsageReadResult(val totals: List<ModelUsageTotals>, val skippedIncompleteFinalLine: Boolean)

/** Reads complete JSONL records; an incomplete final append is reported without exposing its contents. */
fun readModelUsageAccounting(path: Path): ModelUsageReadResult {
    val bytes = Files.readAllBytes(path)
    val newline = bytes.lastOrNull() == '\n'.code.toByte()
    val text = bytes.toString(Charsets.UTF_8)
    val lines = text.split('\n').dropLast(1)
    val records = lines.mapNotNull { line -> runCatching { Json.parseToJsonElement(line).jsonObject }.getOrNull() }
    val totals = records.groupBy { record ->
        Triple(record.getValue("user").jsonPrimitive.content, record.getValue("model").jsonPrimitive.content,
            LocalDate.parse(record.getValue("time").jsonPrimitive.content.substring(0, 10)))
    }.map { (key, group) ->
        ModelUsageTotals(key.first, key.second, key.third, group.size.toLong(),
            group.sumOf { it["inputTokens"]?.jsonPrimitive?.longOrNull ?: 0L },
            group.sumOf { it["outputTokens"]?.jsonPrimitive?.longOrNull ?: 0L },
            group.sumOf { it["reasoningTokens"]?.jsonPrimitive?.longOrNull ?: 0L })
    }.sortedWith(compareBy({ it.day }, { it.user }, { it.model }))
    return ModelUsageReadResult(totals, !newline)
}

fun printModelUsageAccounting(path: Path) {
    val result = try { readModelUsageAccounting(path) } catch (_: Exception) {
        System.err.println("usage accounting file unavailable")
        return
    }
    result.totals.forEach { row ->
        println("${row.day} user=${row.user} model=${row.model} requests=${row.requests} input=${row.inputTokens} output=${row.outputTokens} reasoning=${row.reasoningTokens}")
    }
    if (result.skippedIncompleteFinalLine) System.err.println("Skipped incomplete final accounting line")
}

fun defaultModelUsageAccountingPath(): Path {
    val state = System.getenv("XDG_STATE_HOME")?.takeIf { it.isNotBlank() }?.let(Path::of)
        ?: Path.of(System.getProperty("user.home"), ".local", "state")
    return state.resolve("llm_bin_patch").resolve("usage.jsonl").toAbsolutePath().normalize()
}
