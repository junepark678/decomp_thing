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
import java.nio.file.StandardOpenOption.READ
import java.nio.file.StandardOpenOption.WRITE
import java.nio.file.attribute.PosixFilePermissions
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

/** Data-only labels for one configured workflow's accounting records. */
class ModelUsageAccountingConfiguration(
    val path: Path,
    val userLabel: String,
    val workflow: String,
    val runId: String,
    val effort: String,
    val protectedRoots: List<Path>,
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
    reportAccountingFailure: () -> Unit = { System.err.println("Model usage accounting write failed") },
): ModelProvider = ModelUsageAccountingProvider(provider, configuration, reportAccountingFailure)

private class ModelUsageAccountingProvider(
    private val delegate: ModelProvider,
    private val configuration: ModelUsageAccountingConfiguration,
    private val reportAccountingFailure: () -> Unit,
) : ModelProvider {
    override val identity get() = delegate.identity
    private val failureReported = AtomicBoolean(false)

    override fun generate(request: ModelRequest, onEvent: (ModelEvent) -> Unit): ModelResponse {
        var attemptStartedNanos = System.nanoTime()
        var attemptStartedAt = Instant.now()
        var current = 1
        try {
            val response = delegate.generate(request) { event ->
                if (event is ModelEvent.Retrying) {
                    appendIgnoringFailure(Attempt(event.attempt, "retrying", event.kind.name.lowercase(),
                        elapsedMillis(attemptStartedNanos), attemptStartedAt, null))
                    current = event.attempt + 1
                    attemptStartedNanos = System.nanoTime() + event.delay.toNanos()
                    attemptStartedAt = Instant.now().plus(event.delay)
                }
                onEvent(event)
            }
            appendIgnoringFailure(Attempt(current,
                if (response.finishReason == decompengine.builtin.provider.ModelFinishReason.REFUSED) "refused" else "success",
                null, elapsedMillis(attemptStartedNanos), attemptStartedAt, response.usage))
            return response
        } catch (failure: Throwable) {
            val kind = (failure as? ModelProviderException)?.kind
            val outcome = when (kind) {
                ModelFailureKind.REFUSAL -> "refused"
                ModelFailureKind.CANCELLED -> "cancelled"
                ModelFailureKind.TIMEOUT -> "timed_out"
                else -> "failed"
            }
            if (System.nanoTime() >= attemptStartedNanos) {
                appendIgnoringFailure(Attempt(current, outcome, kind?.name?.lowercase(), elapsedMillis(attemptStartedNanos),
                    attemptStartedAt, null))
            }
            throw failure
        }
    }

    private fun appendIgnoringFailure(attempt: Attempt) {
        try { appendAccountingLine(configuration, delegate.identity?.model ?: "unknown", attempt) }
        catch (_: Exception) {
            if (failureReported.compareAndSet(false, true)) try { reportAccountingFailure() } catch (_: Exception) { }
        }
    }

    private fun elapsedMillis(started: Long) = ((System.nanoTime() - started).coerceAtLeast(0) / 1_000_000)
}

private data class Attempt(
    val number: Int,
    val outcome: String,
    val failureKind: String?,
    val durationMillis: Long,
    val time: Instant,
    val usage: ModelUsage?,
)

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
        put("time", attempt.time.toString()); put("user", configuration.userLabel); put("runId", configuration.runId)
        put("workflow", configuration.workflow); put("model", model); put("effort", configuration.effort)
        put("outcome", attempt.outcome); put("failureKind", attempt.failureKind?.let(::JsonPrimitive) ?: JsonNull)
        put("durationMillis", attempt.durationMillis); put("attempt", attempt.number)
        put("inputTokens", attempt.usage?.inputTokens?.let(::JsonPrimitive) ?: JsonNull)
        put("outputTokens", attempt.usage?.outputTokens?.let(::JsonPrimitive) ?: JsonNull)
        put("reasoningTokens", attempt.usage?.reasoningTokens?.let(::JsonPrimitive) ?: JsonNull)
        put("estimated", attempt.usage?.estimated?.let(::JsonPrimitive) ?: JsonNull)
    }.toString() + "\n"
    val bytes = line.toByteArray(Charsets.UTF_8)
    synchronized(accountingLocks.computeIfAbsent(path) { Any() }) {
        FileChannel.open(path, setOf<OpenOption>(CREATE, READ, WRITE, NOFOLLOW_LINKS),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))).use { channel ->
            channel.lock().use {
                val size = channel.size()
                if (size > 0) {
                    channel.position(size - 1)
                    val lastByte = ByteBuffer.allocate(1)
                    channel.read(lastByte)
                    if (lastByte.array()[0] != '\n'.code.toByte()) {
                        channel.write(ByteBuffer.wrap(byteArrayOf('\n'.code.toByte())))
                    }
                }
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

data class ModelUsageReadResult(val totals: List<ModelUsageTotals>, val skippedLines: Int) {
    val skippedIncompleteFinalLine: Boolean get() = skippedLines > 0
}

/** Reads complete JSONL records; an incomplete final append is reported without exposing its contents. */
fun readModelUsageAccounting(path: Path): ModelUsageReadResult {
    val bytes = Files.readAllBytes(path)
    val newline = bytes.lastOrNull() == '\n'.code.toByte()
    val text = bytes.toString(Charsets.UTF_8)
    val lines = text.split('\n').dropLast(1)
    var skippedLines = if (bytes.isNotEmpty() && !newline) 1 else 0
    val records = lines.mapNotNull { line ->
        val record = runCatching { Json.parseToJsonElement(line).jsonObject }.getOrNull()
        val valid = record?.let {
            val user = it["user"] as? JsonPrimitive
            val model = it["model"] as? JsonPrimitive
            val time = it["time"] as? JsonPrimitive
            user?.isString == true && model?.isString == true && time?.isString == true &&
                runCatching { LocalDate.parse(time.content.substring(0, 10)) }.isSuccess
        } == true
        if (valid) record else { skippedLines++; null }
    }
    val totals = records.groupBy { record ->
        Triple(record.getValue("user").jsonPrimitive.content, record.getValue("model").jsonPrimitive.content,
            LocalDate.parse(record.getValue("time").jsonPrimitive.content.substring(0, 10)))
    }.map { (key, group) ->
        ModelUsageTotals(key.first, key.second, key.third, group.size.toLong(),
            group.sumOf { (it["inputTokens"] as? JsonPrimitive)?.longOrNull ?: 0L },
            group.sumOf { (it["outputTokens"] as? JsonPrimitive)?.longOrNull ?: 0L },
            group.sumOf { (it["reasoningTokens"] as? JsonPrimitive)?.longOrNull ?: 0L })
    }.sortedWith(compareBy({ it.day }, { it.user }, { it.model }))
    return ModelUsageReadResult(totals, skippedLines)
}

fun printModelUsageAccounting(path: Path, output: java.io.PrintStream = System.out, error: java.io.PrintStream = System.err): Int {
    val result = try { readModelUsageAccounting(path) } catch (_: Exception) {
        error.println("usage accounting file unavailable")
        return 1
    }
    if (result.totals.isEmpty()) output.println("no usage recorded")
    result.totals.forEach { row ->
        output.println("${row.day} user=${row.user} model=${row.model} requests=${row.requests} input=${row.inputTokens} output=${row.outputTokens} reasoning=${row.reasoningTokens}")
    }
    if (result.skippedLines > 0) error.println("Skipped ${result.skippedLines} invalid or incomplete accounting line(s)")
    return 0
}

fun defaultModelUsageAccountingPath(): Path {
    val state = System.getenv("XDG_STATE_HOME")?.takeIf { it.isNotBlank() }?.let(Path::of)
        ?: Path.of(System.getProperty("user.home"), ".local", "state")
    return state.resolve("llm_bin_patch").resolve("usage.jsonl").toAbsolutePath().normalize()
}
