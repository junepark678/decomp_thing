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
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption.*
import java.nio.file.attribute.PosixFilePermissions
import java.time.Duration
import java.time.Instant
import java.util.concurrent.Executors

class ModelUsageAccountingTest {
    @TempDir lateinit var temp: Path

    private fun config(path: Path, roots: List<Path> = emptyList()) = ModelUsageAccountingConfiguration(
        path.toAbsolutePath().normalize(), "team-a", "repair", "run-1", "high", roots,
    )
    private fun attempt(number: Int = 1, usage: ModelUsage? = ModelUsage(11, 7, true, 5)) =
        ModelAttempt(number, Instant.now(), Duration.ofMillis(12), ModelFinishReason.STOP, null, usage)

    @Test fun observerWritesContentFreeAttemptsAndSummaryCountsKnownness() {
        val path = temp.resolve("usage.jsonl")
        val observe = modelUsageAccountingObserver(config(path), "model-v1")
        observe(attempt())
        observe(attempt(2, null))
        val rows = Files.readAllLines(path)
        assertEquals(2, rows.size)
        assertTrue(rows.all { "team-a" in it && "model-v1" in it })
        assertTrue(rows.none { "prompt" in it || "answer" in it })
        val summary = readModelUsageAccounting(path).totals.single()
        assertEquals(2, summary.requests)
        assertEquals(1, summary.unknownUsageRequests)
        assertEquals(1, summary.estimatedUsageRequests)
        assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(path))
    }

    @Test fun readerSkipsMalformedAndNegativeTokenLinesAndToleratesNonPrimitiveTokens() {
        val path = temp.resolve("usage.jsonl")
        val day = Instant.now().toString()
        Files.writeString(path,
            "{\"user\":\"team-a\",\"model\":\"m\",\"time\":\"$day\",\"inputTokens\":{},\"outputTokens\":[],\"reasoningTokens\":{}}\n" +
                "{\"user\":\"team-a\",\"model\":\"m\",\"time\":\"$day\",\"inputTokens\":-1}\n" +
                "{\"user\":\"bad\\nuser\",\"model\":\"m\",\"time\":\"$day\"}\n")
        val result = readModelUsageAccounting(path)
        assertEquals(2, result.skippedLines)
        assertEquals(1, result.totals.single().requests)
        assertEquals(1, result.totals.single().unknownUsageRequests)
    }

    @Test fun appendAfterAnIncompleteLineKeepsEveryCompleteRecord() {
        val path = temp.resolve("usage.jsonl")
        val observe = modelUsageAccountingObserver(config(path), "model-v1")
        observe(attempt())
        Files.writeString(path, "{\"user\":\"team-a\",\"mod", APPEND)
        assertEquals(1, readModelUsageAccounting(path).let { it.totals.single().requests })
        assertEquals(1, readModelUsageAccounting(path).skippedLines)
        observe(attempt(2)); observe(attempt(3))
        val result = readModelUsageAccounting(path)
        assertEquals(3, result.totals.single().requests)
        assertEquals(1, result.skippedLines)
    }

    @Test fun appendsConcurrentAttemptsWithoutInterleaving() {
        val path = temp.resolve("usage.jsonl")
        val observe = modelUsageAccountingObserver(config(path), "model-v1")
        val pool = Executors.newFixedThreadPool(8)
        try {
            (1..64).map { pool.submit { observe(attempt(it)) } }.forEach { it.get() }
        } finally { pool.shutdownNow() }
        assertEquals(64, Files.readAllLines(path).size)
        assertEquals(64, readModelUsageAccounting(path).totals.single().requests)
    }

    @Test fun restoresInterruptAndWritesTheCancelledAttempt() {
        val path = temp.resolve("usage.jsonl")
        Thread.currentThread().interrupt()
        try {
            modelUsageAccountingObserver(config(path), "model-v1")(
                ModelAttempt(1, Instant.now(), Duration.ZERO, null, ModelFailureKind.CANCELLED, null))
            assertTrue(Thread.currentThread().isInterrupted)
            Thread.interrupted()
            assertEquals(1, readModelUsageAccounting(path).totals.single().requests)
        } finally { Thread.interrupted() }
    }

    @Test fun refusesProtectedSymlinkBeforeCreatingDirectoriesAndReportsOnce() {
        val protected = temp.resolve("protected")
        Files.createDirectory(protected)
        val link = temp.resolve("link")
        Files.createSymbolicLink(link, protected)
        val errors = ByteArrayOutputStream()
        val original = System.err
        try {
            System.setErr(PrintStream(errors))
            val observe = modelUsageAccountingObserver(config(link.resolve("new/usage.jsonl"), listOf(protected)), "model-v1")
            observe(attempt()); observe(attempt(2))
        } finally { System.setErr(original) }
        assertFalse(Files.exists(protected.resolve("new")))
        // The protected folder itself may not exist yet and may be named through the link.
        assertThrows(IllegalArgumentException::class.java) {
            appendAccountingLine(config(protected.resolve("future/usage.jsonl"), listOf(link.resolve("future"))),
                "model-v1", attempt(), "success")
        }
        assertFalse(Files.exists(protected.resolve("future")))
        assertEquals(1, errors.toString().lines().count { it == "Model usage accounting write failed" })
    }

    @Test fun timesOutOnHeldFileLockAndReportsWriteFailure() {
        val path = temp.resolve("usage.jsonl")
        modelUsageAccountingObserver(config(path), "model-v1")(attempt())
        val errors = ByteArrayOutputStream()
        val original = System.err
        FileChannel.open(path, WRITE).use { channel ->
            channel.lock().use {
                try {
                    System.setErr(PrintStream(errors))
                    val started = System.nanoTime()
                    modelUsageAccountingObserver(config(path), "model-v1")(attempt(2))
                    assertTrue(Duration.ofNanos(System.nanoTime() - started).toMillis() < 1500)
                } finally { System.setErr(original) }
            }
        }
        assertEquals(1, errors.toString().lines().count { it == "Model usage accounting write failed" })
    }

    @Test fun interruptWhileWaitingForTheFileLockKeepsTheLineAndTheFlag() {
        val path = temp.resolve("usage.jsonl")
        val observe = modelUsageAccountingObserver(config(path), "model-v1")
        observe(attempt())
        var flagKept = false
        val writer = Thread { observe(attempt(2)); flagKept = Thread.currentThread().isInterrupted }
        FileChannel.open(path, WRITE).use { channel ->
            channel.lock().use {
                writer.start()
                Thread.sleep(100)
                writer.interrupt()
                Thread.sleep(100)
            }
        }
        writer.join(5_000)
        assertFalse(writer.isAlive)
        assertTrue(flagKept)
        assertEquals(2, readModelUsageAccounting(path).totals.single().requests)
    }

    @Test fun interruptsAtAnyMomentNeverLoseALine() {
        val path = temp.resolve("usage.jsonl")
        val observe = modelUsageAccountingObserver(config(path), "model-v1")
        val writer = Thread { repeat(50) { observe(attempt(it + 1)) } }
        writer.start()
        while (writer.isAlive) { writer.interrupt(); Thread.sleep(0, 100_000) }
        val result = readModelUsageAccounting(path)
        assertEquals(0, result.skippedLines)
        assertEquals(50, result.totals.single().requests)
    }

    @Test fun usageCliPrintsTotalsPerDayUserAndModel() {
        val path = temp.resolve("usage.jsonl")
        fun row(day: String, user: String, model: String, tokens: String) = Files.writeString(path,
            "{\"time\":\"${day}T10:00:00Z\",\"user\":\"$user\",\"model\":\"$model\",$tokens}\n", CREATE, APPEND)
        val known = "\"inputTokens\":10,\"outputTokens\":4,\"reasoningTokens\":3,\"estimated\":false"
        row("2026-01-02", "team-a", "m1", known)
        row("2026-01-02", "team-a", "m1", "\"inputTokens\":1,\"outputTokens\":1,\"reasoningTokens\":null,\"estimated\":true")
        row("2026-01-02", "team-a", "m2", known)
        row("2026-01-02", "team-b", "m1", "\"inputTokens\":null,\"outputTokens\":null,\"reasoningTokens\":null,\"estimated\":null")
        row("2026-01-01", "team-b", "m1", known)
        val out = ByteArrayOutputStream()
        val err = ByteArrayOutputStream()
        assertEquals(0, runModelUsage(listOf("--file", path.toString()), PrintStream(out), PrintStream(err)))
        assertEquals("""
            2026-01-01 user=team-b model=m1 requests=1 unknownUsage=0 estimatedUsage=0 input=10 output=4 reasoning=3
            2026-01-02 user=team-a model=m1 requests=2 unknownUsage=0 estimatedUsage=1 input=11 output=5 reasoning=3
            2026-01-02 user=team-a model=m2 requests=1 unknownUsage=0 estimatedUsage=0 input=10 output=4 reasoning=3
            2026-01-02 user=team-b model=m1 requests=1 unknownUsage=1 estimatedUsage=0 input=0 output=0 reasoning=0
        """.trimIndent() + "\n", out.toString())
        assertEquals("", err.toString())
    }

    @Test fun usageCliDistinguishesMissingDefaultAndExplicitFiles() {
        val out = ByteArrayOutputStream()
        val err = ByteArrayOutputStream()
        assertEquals(0, runModelUsage(emptyList(), PrintStream(out), PrintStream(err), temp.resolve("absent.jsonl")))
        assertEquals("no usage recorded\n", out.toString())
        out.reset()
        assertEquals(1, runModelUsage(listOf("--file", temp.resolve("absent.jsonl").toString()), PrintStream(out), PrintStream(err)))
        assertEquals("usage accounting file unavailable\n", err.toString())
    }
}
