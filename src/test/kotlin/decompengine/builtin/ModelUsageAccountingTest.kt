package decompengine.builtin

import decompengine.runModelUsage
import decompengine.builtin.provider.*
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.io.PrintStream
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption.APPEND
import java.nio.file.attribute.PosixFilePermissions
import java.time.Duration
import java.util.concurrent.Executors

class ModelUsageAccountingTest {
    @TempDir lateinit var temp: Path

    private fun config(path: Path, roots: List<Path> = emptyList()) = ModelUsageAccountingConfiguration(
        path.toAbsolutePath().normalize(), "team-a", "repair", "run-1", "high", roots,
    )

    private fun response(text: String = "answer") = ModelResponse(text, emptyList(), ModelFinishReason.STOP, ModelUsage(11, 7, true, 5), 2)

    @Test fun recordsRetryAndFinalAttemptWithoutContent() {
        val path = temp.resolve("accounting.jsonl")
        val secretValues = listOf("secret-key", "https://private.invalid", "prompt text", "answer text", "source.c")
        val provider = ModelProvider { _, event ->
            event(ModelEvent.Retrying(1, ModelFailureKind.RATE_LIMIT, Duration.ZERO))
            response(secretValues[3])
        }
        withModelUsageAccounting(provider, config(path)).generate(
            ModelRequest(listOf(ModelMessage(ModelRole.USER, secretValues.joinToString(" ")))), {},
        )
        val lines = Files.readAllLines(path)
        assertEquals(2, lines.size)
        assertTrue(lines.all { line -> secretValues.none(line::contains) })
        val rows = lines.map { Json.parseToJsonElement(it).jsonObject }
        assertEquals(listOf(1, 2), rows.map { it.getValue("attempt").toString().toInt() })
        assertEquals("retrying", rows[0].getValue("outcome").toString().trim('"'))
        assertEquals("success", rows[1].getValue("outcome").toString().trim('"'))
        assertEquals("null", rows[0].getValue("reasoningTokens").toString())
        assertEquals("11", rows[1].getValue("inputTokens").toString())
        assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(path))
    }

    @Test fun writesConcurrentRecordsAndReaderSkipsIncompleteTail() {
        val path = temp.resolve("accounting.jsonl")
        val wrapped = withModelUsageAccounting(ModelProvider { _, _ -> response() }, config(path))
        val pool = Executors.newFixedThreadPool(8)
        try {
            (1..48).map { pool.submit { wrapped.generate(ModelRequest(listOf(ModelMessage(ModelRole.USER, "x"))), {}) } }
                .forEach { it.get() }
        } finally { pool.shutdownNow() }
        Files.writeString(path, "{\"incomplete\":", APPEND)
        repeat(2) { wrapped.generate(ModelRequest(listOf(ModelMessage(ModelRole.USER, "x"))), {}) }
        val result = readModelUsageAccounting(path)
        assertTrue(result.skippedIncompleteFinalLine)
        assertEquals(1, result.skippedLines)
        assertEquals(50, result.totals.single().requests)
    }

    @Test fun rejectsProtectedPathAndStillReturnsResponse() {
        val protected = temp.resolve("project").toAbsolutePath().normalize()
        Files.createDirectories(protected)
        val path = protected.resolve("usage.jsonl")
        var reports = 0
        val wrapped = withModelUsageAccounting(ModelProvider { _, _ -> response() }, config(path, listOf(protected))) { reports++ }
        assertEquals("answer", wrapped.generate(ModelRequest(listOf(ModelMessage(ModelRole.USER, "x"))), {}).text)
        assertEquals("answer", wrapped.generate(ModelRequest(listOf(ModelMessage(ModelRole.USER, "x"))), {}).text)
        assertFalse(Files.exists(path))
        assertEquals(1, reports)
    }

    @Test fun writesRetryLineBeforeNextAttemptAndExcludesBackoffFromDuration() {
        val path = temp.resolve("accounting.jsonl")
        val delay = Duration.ofMillis(100)
        var linesAtNextAttempt = 0
        var returnedFromRetryEventNanos = 0L
        val provider = ModelProvider { _, event ->
            event(ModelEvent.Retrying(1, ModelFailureKind.RATE_LIMIT, delay))
            linesAtNextAttempt = Files.readAllLines(path).size
            returnedFromRetryEventNanos = System.nanoTime()
            Thread.sleep(delay.toMillis() + 80)
            response()
        }
        val generateStartedNanos = System.nanoTime()
        withModelUsageAccounting(provider, config(path)).generate(
            ModelRequest(listOf(ModelMessage(ModelRole.USER, "x"))), {},
        )
        assertEquals(1, linesAtNextAttempt)
        val rows = Files.readAllLines(path).map { Json.parseToJsonElement(it).jsonObject }
        val duration = rows[1].getValue("durationMillis").toString().toLong()
        val elapsedAfterRetry = (System.nanoTime() - returnedFromRetryEventNanos) / 1_000_000
        assertTrue(duration <= elapsedAfterRetry - delay.toMillis() + 10,
            "next attempt duration should exclude the measured retry delay")
        assertTrue(returnedFromRetryEventNanos >= generateStartedNanos)
        assertNotEquals(rows[0].getValue("time"), rows[1].getValue("time"))
    }

    @Test fun cancellationDuringRetryDelayDoesNotRecordUnsentAttempt() {
        val path = temp.resolve("accounting.jsonl")
        val provider = ModelProvider { _, event ->
            event(ModelEvent.Retrying(1, ModelFailureKind.RATE_LIMIT, Duration.ofHours(1)))
            throw ModelProviderException(ModelFailureKind.CANCELLED)
        }
        runCatching { withModelUsageAccounting(provider, config(path))
            .generate(ModelRequest(listOf(ModelMessage(ModelRole.USER, "x"))), {}) }
        val rows = Files.readAllLines(path).map { Json.parseToJsonElement(it).jsonObject }
        assertEquals(1, rows.size)
        assertEquals("retrying", rows.single().getValue("outcome").toString().trim('"'))
    }

    @Test fun recordsRefusedFailedCancelledAndTimedOutWithoutSensitiveText() {
        val path = temp.resolve("accounting.jsonl")
        val planted = listOf("secret-key", "https://private.invalid", "prompt text", "answer text", "source.c", "error body")
        val request = ModelRequest(listOf(ModelMessage(ModelRole.USER, planted.joinToString(" "))))
        withModelUsageAccounting(ModelProvider { _, _ -> response(planted[3]).let {
            ModelResponse(it.text, emptyList(), ModelFinishReason.REFUSED, it.usage, it.attempts)
        } }, config(path)).generate(request, {})
        val failures = listOf(ModelFailureKind.TRANSPORT, ModelFailureKind.REFUSAL,
            ModelFailureKind.CANCELLED, ModelFailureKind.TIMEOUT)
        failures.forEachIndexed { index, kind ->
            val provider = ModelProvider { _, _ ->
                if (index == 0) throw IllegalStateException(planted.joinToString(" "))
                throw ModelProviderException(kind)
            }
            runCatching { withModelUsageAccounting(provider, config(path)).generate(request, {}) }
        }
        val content = Files.readString(path)
        assertTrue(planted.none(content::contains))
        val outcomes = Files.readAllLines(path).map { Json.parseToJsonElement(it).jsonObject.getValue("outcome").toString().trim('"') }
        assertEquals(listOf("refused", "failed", "refused", "cancelled", "timed_out"), outcomes)
    }

    @Test fun printsTotalsByUserModelAndDay() {
        val path = temp.resolve("accounting.jsonl")
        repeat(2) { withModelUsageAccounting(ModelProvider { _, _ -> response() }, config(path))
            .generate(ModelRequest(listOf(ModelMessage(ModelRole.USER, "x"))), {}) }
        val original = System.out
        val output = ByteArrayOutputStream()
        try {
            System.setOut(PrintStream(output))
            printModelUsageAccounting(path)
        } finally { System.setOut(original) }
        assertTrue(output.toString().contains("user=team-a model=unknown requests=2 input=22 output=14 reasoning=10"))
    }

    @Test fun readerIgnoresNonPrimitiveTokenFields() {
        val path = temp.resolve("accounting.jsonl")
        repeat(2) { withModelUsageAccounting(ModelProvider { _, _ -> response() }, config(path))
            .generate(ModelRequest(listOf(ModelMessage(ModelRole.USER, "x"))), {}) }
        val time = Json.parseToJsonElement(Files.readAllLines(path).first()).jsonObject.getValue("time").toString().trim('"')
        Files.writeString(path,
            "{\"user\":\"team-a\",\"model\":\"unknown\",\"time\":\"$time\",\"inputTokens\":{},\"outputTokens\":[],\"reasoningTokens\":{}}\n",
            APPEND)
        val row = readModelUsageAccounting(path).totals.single()
        assertEquals(3, row.requests)
        assertEquals(22, row.inputTokens)
        assertEquals(14, row.outputTokens)
        assertEquals(10, row.reasoningTokens)
    }

    @Test fun usageCliDistinguishesMissingOverrideAndEmptyFileAndCountsInvalidLines() {
        val defaultOut = ByteArrayOutputStream()
        assertEquals(0, runModelUsage(emptyList(), PrintStream(defaultOut), PrintStream(ByteArrayOutputStream()),
            temp.resolve("no-default-file.jsonl")))
        assertEquals("no usage recorded\n", defaultOut.toString())

        val missing = temp.resolve("missing.jsonl")
        val out = ByteArrayOutputStream()
        val err = ByteArrayOutputStream()
        assertEquals(1, runModelUsage(listOf("--file", missing.toString()), PrintStream(out), PrintStream(err)))
        assertEquals("usage accounting file unavailable\n", err.toString())

        val empty = temp.resolve("empty.jsonl")
        Files.writeString(empty, "{\"unrecognized\":true}\n")
        out.reset(); err.reset()
        assertEquals(0, runModelUsage(listOf("--file", empty.toString()), PrintStream(out), PrintStream(err)))
        assertEquals("no usage recorded\n", out.toString())
        assertEquals("Skipped 1 invalid or incomplete accounting line(s)\n", err.toString())
    }
}
