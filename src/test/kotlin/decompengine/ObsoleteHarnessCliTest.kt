package decompengine

import decompengine.acp.AcpHarnessFactory
import decompengine.testing.ChildJvm
import decompengine.testing.ChildJvm.withRepositoryTemporary
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Failure messages here name only the case, never an argument, a setting value or the child's output. */
class ObsoleteHarnessCliTest {
    private val privateValue = "PRIVATE_CLI_ROUTE_VALUE"
    private val root: Path = Files.createTempDirectory(Path.of(ChildJvm.temporaryDirectory), "obsolete-harness-cli-")
    private val input = root.resolve("input").toString()
    private val out = root.resolve("out").toString()
    private val project = root.resolve("project").toString()
    private val jobs = root.resolve("jobs").toString()

    @AfterTest fun cleanup() { root.toFile().deleteRecursively() }

    @Test
    fun `every model command refuses the removed option in any position and form`() {
        val cases = listOf(
            "doctor" to listOf("doctor", "--harness", privateValue),
            "reconstruct" to listOf("reconstruct", input, "--output", out, "--harness", privateValue),
            "repair" to listOf("repair", input, project, "--harness", privateValue),
            "patch" to listOf("patch", "--harness", privateValue),
            "web" to listOf("web", "--harness", privateValue),
            // The option before it must not take it as a value, and a value written with "=" must not be repeated.
            "doctor output" to listOf("doctor", "--tools-only", "--output", "--harness"),
            "reconstruct output" to listOf("reconstruct", input, "--output", "--harness=$privateValue"),
            "repair reports" to listOf("repair", input, project, "--reports", "--harness"),
            "patch output" to listOf("patch", input, "--yes", "--output", "--harness=$privateValue"),
            "web storage" to listOf("web", "--port", "0", "--data-dir", "--harness"),
            "web joined" to listOf("web", "--harness=$privateValue"),
        )
        for ((label, arguments) in cases) assertRefused(label, arguments, emptyMap())
    }

    @Test
    fun `every model command refuses a removed setting before it judges its arguments`() {
        val cases = listOf(
            "bare doctor" to listOf("doctor"),
            "doctor tools" to listOf("doctor", "--tools-only", "--output", out),
            "bare reconstruct" to listOf("reconstruct"),
            "reconstruct" to listOf("reconstruct", input, "--output", out),
            "reconstruct evidence" to listOf("reconstruct", input, "--output", out, "--evidence-only"),
            "bare repair" to listOf("repair"),
            "repair" to listOf("repair", input, project),
            "bare patch" to listOf("patch"),
            "patch" to listOf("patch", input, "--output", out, "--yes"),
            "web" to listOf("web", "--port", "0", "--data-dir", jobs),
            "web unknown" to listOf("web", "--$privateValue"),
        )
        for ((name, value) in listOf("ACP_HARNESS" to "", "ACP_CONFIG_FILE" to privateValue)) {
            for ((label, arguments) in cases) assertRefused("$label with $name", arguments, mapOf(name to value))
        }
    }

    @Test
    fun `commands without a model route keep their own arguments`() {
        val settings = mapOf("ACP_HARNESS" to "acp")
        for (command in listOf("explore", "runner", "usage", "runs", "repair-history", "help")) {
            assertFalse(selectsObsoleteRoute(listOf(command, "--arg", "--harness"), settings), command)
        }
        assertFalse(selectsObsoleteRoute(emptyList(), settings))
        assertFalse(selectsObsoleteRoute(listOf("patch", "harness", "--harnesses"), emptyMap()))
    }

    private fun assertRefused(label: String, arguments: List<String>, environment: Map<String, String>) {
        val captured = root.resolve("captured")
        val process = ProcessBuilder(ChildJvm.command("-cp", System.getProperty("java.class.path"),
            "decompengine.MainKt", *arguments.toTypedArray()))
            .redirectErrorStream(true).redirectOutput(captured.toFile())
            .apply { environment().clear(); environment().putAll(environment) }
            .withRepositoryTemporary().start()
        try {
            process.outputStream.close()
            assertTrue(process.waitFor(20, TimeUnit.SECONDS), "$label did not stop promptly")
        } finally {
            if (process.isAlive) process.destroyForcibly().waitFor(5, TimeUnit.SECONDS)
        }
        assertEquals(2, process.exitValue(), "$label exit code")
        val expected = AcpHarnessFactory.OBSOLETE_ROUTE_MESSAGE + System.lineSeparator()
        assertTrue(Files.size(captured) == expected.length.toLong() && Files.readString(captured) == expected,
            "$label did not print exactly the fixed message")
        Files.delete(captured)
        assertEquals(0L, Files.list(root).use { it.count() }, "$label created a file")
    }
}
