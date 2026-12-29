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
