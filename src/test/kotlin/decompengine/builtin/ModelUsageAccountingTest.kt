package decompengine.builtin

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

    private fun response() = ModelResponse("answer", emptyList(), ModelFinishReason.STOP, ModelUsage(11, 7, true), 2)

    @Test fun recordsRetryAndFinalAttemptWithoutContent() {
        val path = temp.resolve("accounting.jsonl")
        val secretValues = listOf("secret-key", "https://private.invalid", "prompt text", "answer text", "source.c")
        val provider = ModelProvider { _, event ->
            event(ModelEvent.Retrying(1, ModelFailureKind.RATE_LIMIT, Duration.ZERO))
            response()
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
        val result = readModelUsageAccounting(path)
        assertTrue(result.skippedIncompleteFinalLine)
        assertEquals(48, result.totals.single().requests)
    }

    @Test fun rejectsProtectedPathAndStillReturnsResponse() {
        val protected = temp.resolve("project").toAbsolutePath().normalize()
        Files.createDirectories(protected)
        val path = protected.resolve("usage.jsonl")
        val wrapped = withModelUsageAccounting(ModelProvider { _, _ -> response() }, config(path, listOf(protected)))
        assertEquals("answer", wrapped.generate(ModelRequest(listOf(ModelMessage(ModelRole.USER, "x"))), {}).text)
        assertFalse(Files.exists(path))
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
        assertTrue(output.toString().contains("user=team-a model=unknown requests=2 input=22 output=14"))
    }
}
