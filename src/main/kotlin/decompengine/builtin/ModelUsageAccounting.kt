package decompengine.builtin

import decompengine.builtin.provider.ModelAttempt
import decompengine.builtin.provider.ModelFailureKind
import decompengine.builtin.provider.ModelFinishReason
import kotlinx.serialization.json.*
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.OpenOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption.CREATE
import java.nio.file.StandardOpenOption.READ
import java.nio.file.StandardOpenOption.WRITE
import java.nio.file.attribute.PosixFilePermission.GROUP_WRITE
import java.nio.file.attribute.PosixFilePermission.OTHERS_WRITE
import java.nio.file.attribute.PosixFilePermissions
import java.time.LocalDate
import java.util.TreeMap
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock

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
        require(userLabel.matches(USER_PATTERN)) { "Invalid accounting label" }
        require(workflow.matches(USER_PATTERN) && runId.matches(RUN_PATTERN) && effort.matches(USER_PATTERN)) {
            "Invalid accounting metadata"
        }
    }
    override fun toString() = "ModelUsageAccountingConfiguration(redacted)"
}

private val USER_PATTERN = Regex("[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
private val RUN_PATTERN = Regex("[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
private val MODEL_PATTERN = Regex("[A-Za-z0-9._:/-]{1,200}")
private val accountingLocks = ConcurrentHashMap<Path, ReentrantLock>()

/** Converts adapter-reported attempts into content-free JSONL rows. */
fun modelUsageAccountingObserver(
    configuration: ModelUsageAccountingConfiguration,
    model: String,
): (ModelAttempt) -> Unit {
    require(model.matches(MODEL_PATTERN)) { "Invalid accounting model" }
    val reported = AtomicBoolean(false)
    return { attempt ->
        val outcome = when {
            attempt.finishReason == ModelFinishReason.REFUSED || attempt.failureKind == ModelFailureKind.REFUSAL -> "refused"
            attempt.failureKind == ModelFailureKind.CANCELLED -> "cancelled"
            attempt.failureKind == ModelFailureKind.TIMEOUT -> "timed_out"
            attempt.failureKind != null -> "failed"
            attempt.finishReason == null -> "failed"
            else -> "success"
        }
        try { appendAccountingLine(configuration, model, attempt, outcome) }
        catch (_: Exception) {
            if (reported.compareAndSet(false, true)) System.err.println("Model usage accounting write failed")
        }
    }
}

data class ModelUsageTotals(
    val user: String,
    val model: String,
    val day: LocalDate,
    val requests: Long,
    val unknownUsageRequests: Long,
    val estimatedUsageRequests: Long,
    val inputTokens: Long,
    val outputTokens: Long,
    val reasoningTokens: Long,
)

data class ModelUsageReadResult(val totals: List<ModelUsageTotals>, val skippedLines: Long)

private data class TotalsKey(val user: String, val model: String, val day: LocalDate) : Comparable<TotalsKey> {
    override fun compareTo(other: TotalsKey): Int = compareValuesBy(this, other, TotalsKey::day, TotalsKey::user, TotalsKey::model)
}

private class MutableTotals(val key: TotalsKey) {
    var requests = 0L
    var unknown = 0L
    var estimated = 0L
    var input = 0L
    var output = 0L
    var reasoning = 0L
    fun freeze() = ModelUsageTotals(key.user, key.model, key.day, requests, unknown, estimated, input, output, reasoning)
}

fun readModelUsageAccounting(path: Path): ModelUsageReadResult {
    val totals = TreeMap<TotalsKey, MutableTotals>()
    var skipped = 0L
    Files.newBufferedReader(path, Charsets.UTF_8).use { reader ->
        val line = StringBuilder()
        while (true) {
            val character = reader.read()
            if (character == -1) {
                if (line.isNotEmpty()) skipped++
                break
            }
            if (character == '\n'.code) {
                val record = runCatching { Json.parseToJsonElement(line.toString().removeSuffix("\r")).jsonObject }.getOrNull()
                if (record == null || !addRecord(record, totals)) skipped++
                line.setLength(0)
            } else line.append(character.toChar())
        }
    }
    return ModelUsageReadResult(totals.values.map(MutableTotals::freeze), skipped)
}

private fun addRecord(record: JsonObject, totals: TreeMap<TotalsKey, MutableTotals>): Boolean {
    val user = (record["user"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: return false
    val model = (record["model"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: return false
    if (!user.matches(USER_PATTERN) || !model.matches(MODEL_PATTERN)) return false
    val time = (record["time"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: return false
    val day = runCatching { LocalDate.parse(time.take(10)) }.getOrNull() ?: return false
    val input = nonNegativeLong(record, "inputTokens")
    val output = nonNegativeLong(record, "outputTokens")
    val reasoning = nonNegativeLong(record, "reasoningTokens")
    if (input == INVALID_TOKEN_COUNT || output == INVALID_TOKEN_COUNT || reasoning == INVALID_TOKEN_COUNT) return false
    val estimated = (record["estimated"] as? JsonPrimitive)?.booleanOrNull ?: false
    val item = totals.getOrPut(TotalsKey(user, model, day)) { MutableTotals(TotalsKey(user, model, day)) }
    item.requests++
    if (input == null || output == null) item.unknown++
    if (estimated) item.estimated++
    item.input += input ?: 0L
    item.output += output ?: 0L
    item.reasoning += reasoning ?: 0L
    return true
}

private fun nonNegativeLong(record: JsonObject, field: String): Long? {
    val value = record[field] ?: return null
    if (value == JsonNull) return null
    val number = (value as? JsonPrimitive)?.longOrNull ?: return null
    return number.takeIf { it >= 0 } ?: INVALID_TOKEN_COUNT
}

private const val INVALID_TOKEN_COUNT = -1L

fun printModelUsageAccounting(path: Path, output: java.io.PrintStream = System.out, error: java.io.PrintStream = System.err): Int {
    val result = try { readModelUsageAccounting(path) } catch (_: Exception) {
        error.println("usage accounting file unavailable")
        return 1
    }
    if (result.totals.isEmpty()) output.println("no usage recorded")
    result.totals.forEach { row ->
        output.println("${row.day} user=${row.user} model=${row.model} requests=${row.requests} unknownUsage=${row.unknownUsageRequests} estimatedUsage=${row.estimatedUsageRequests} input=${row.inputTokens} output=${row.outputTokens} reasoning=${row.reasoningTokens}")
    }
    if (result.skippedLines > 0) error.println("Skipped ${result.skippedLines} invalid or incomplete accounting line(s)")
    return 0
}

internal fun appendAccountingLine(config: ModelUsageAccountingConfiguration, model: String, attempt: ModelAttempt, outcome: String) {
    val rawParent = config.path.parent ?: throw IOException("Accounting path unavailable")
    val roots = config.protectedRoots.map { resolveExistingPart(it.toAbsolutePath().normalize()) }
    val candidateParent = resolveExistingPart(rawParent)
    require(roots.none(candidateParent::startsWith)) { "Accounting path is not permitted" }
    Files.createDirectories(candidateParent, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
    val realParent = candidateParent.toRealPath()
    require(roots.none(realParent::startsWith)) { "Accounting path is not permitted" }
    val permissions = Files.getPosixFilePermissions(realParent, NOFOLLOW_LINKS)
    require(GROUP_WRITE !in permissions && OTHERS_WRITE !in permissions &&
        Files.getOwner(realParent, NOFOLLOW_LINKS).name == System.getProperty("user.name")) {
        "Accounting directory is not private"
    }
    val target = realParent.resolve(config.path.fileName.toString())
    if (Files.exists(target, NOFOLLOW_LINKS)) {
        require(Files.isRegularFile(target, NOFOLLOW_LINKS) &&
            Files.getPosixFilePermissions(target, NOFOLLOW_LINKS) == PosixFilePermissions.fromString("rw-------")) {
            "Accounting file is not private"
        }
    }
    val json = buildJsonObject {
        put("time", attempt.startedAt.toString()); put("user", config.userLabel); put("runId", config.runId)
        put("workflow", config.workflow); put("model", model); put("effort", config.effort)
        put("outcome", outcome); put("failureKind", attempt.failureKind?.name?.lowercase()?.let(::JsonPrimitive) ?: JsonNull)
        put("durationMillis", attempt.duration.toMillis()); put("attempt", attempt.number)
        put("inputTokens", attempt.usage?.inputTokens?.let(::JsonPrimitive) ?: JsonNull)
        put("outputTokens", attempt.usage?.outputTokens?.let(::JsonPrimitive) ?: JsonNull)
        put("reasoningTokens", attempt.usage?.reasoningTokens?.let(::JsonPrimitive) ?: JsonNull)
        put("estimated", attempt.usage?.estimated?.let(::JsonPrimitive) ?: JsonNull)
    }.toString() + "\n"
    withoutInterrupts { appendBytes(target, json.toByteArray(Charsets.UTF_8)) }
}

/**
 * A cancelled run still accounts for its request. File channels close when their thread is interrupted, so the
 * write runs on its own thread; the caller waits for it and gets its interrupt status back afterwards.
 */
private fun withoutInterrupts(write: () -> Unit) {
    var failure: Exception? = null
    val writer = Thread({ try { write() } catch (caught: Exception) { failure = caught } }, "model-usage-accounting")
    writer.start()
    var interrupted = false
    while (true) {
        try { writer.join(); break } catch (_: InterruptedException) { interrupted = true }
    }
    if (interrupted) Thread.currentThread().interrupt()
    failure?.let { throw it }
}

private fun appendBytes(target: Path, bytes: ByteArray) {
    val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(1)
    val lock = accountingLocks.computeIfAbsent(target) { ReentrantLock() }
    if (!lock.tryLock(1, TimeUnit.SECONDS)) throw IOException("Accounting file unavailable")
    try {
        FileChannel.open(target, setOf<OpenOption>(CREATE, READ, WRITE, NOFOLLOW_LINKS),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))).use { channel ->
            var fileLock = try { channel.tryLock() } catch (_: java.nio.channels.OverlappingFileLockException) { null }
            while (fileLock == null) {
                if (System.nanoTime() >= deadline) throw IOException("Accounting file unavailable")
                Thread.sleep(10)
                fileLock = try { channel.tryLock() } catch (_: java.nio.channels.OverlappingFileLockException) { null }
            }
            fileLock.use {
                val size = channel.size()
                if (size > 0) {
                    channel.position(size - 1)
                    val last = ByteBuffer.allocate(1)
                    channel.read(last)
                    if (last.array()[0] != '\n'.code.toByte()) channel.write(ByteBuffer.wrap(byteArrayOf('\n'.code.toByte())))
                }
                channel.position(channel.size())
                val buffer = ByteBuffer.wrap(bytes)
                while (buffer.hasRemaining()) channel.write(buffer)
                channel.force(true)
            }
        }
    } finally {
        lock.unlock()
    }
}

/** Follows symbolic links in the part of the path that exists, so a folder can be checked before it is created. */
private fun resolveExistingPart(path: Path): Path {
    var ancestor = path
    while (!Files.exists(ancestor)) ancestor = ancestor.parent ?: throw IOException("Accounting path unavailable")
    return ancestor.toRealPath().resolve(ancestor.relativize(path)).normalize()
}

fun defaultModelUsageAccountingPath(): Path {
    val state = System.getenv("XDG_STATE_HOME")?.takeIf { it.isNotBlank() }?.let(Path::of)
        ?: Path.of(System.getProperty("user.home"), ".local", "state")
    return state.resolve("llm_bin_patch").resolve("usage.jsonl").toAbsolutePath().normalize()
}
