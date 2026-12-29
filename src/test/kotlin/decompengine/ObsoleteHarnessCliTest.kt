package decompengine

import decompengine.testing.ChildJvm
import decompengine.testing.ChildJvm.withRepositoryTemporary
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ObsoleteHarnessCliTest {
    @Test
    fun `every model command stops at an obsolete option or setting before any output and without its value`() {
        val root = Files.createTempDirectory(Path.of(ChildJvm.temporaryDirectory), "obsolete-harness-cli-")
        val privateValue = "PRIVATE_CLI_ROUTE_VALUE"
        val commands = listOf(
            listOf("doctor", "--harness", privateValue),
            listOf("reconstruct", root.resolve("input").toString(), "--output", root.resolve("out").toString(), "--harness", privateValue),
            listOf("repair", root.resolve("input").toString(), root.resolve("project").toString(), "--harness", privateValue),
            listOf("patch", "--harness", privateValue),
            listOf("web", "--harness", privateValue),
        )
        fun invoke(arguments: List<String>, environment: Map<String, String>): Pair<Int, String> {
            val process = ProcessBuilder(ChildJvm.command("-cp", System.getProperty("java.class.path"),
                "decompengine.MainKt", *arguments.toTypedArray()))
                .redirectErrorStream(true).apply { environment().clear(); environment().putAll(environment) }
                .withRepositoryTemporary().start()
            try {
                val output = process.inputStream.readNBytes(32 * 1024).decodeToString()
                assertTrue(process.waitFor(10, TimeUnit.SECONDS), "CLI did not stop promptly: $arguments")
                return process.exitValue() to output
            } finally {
                if (process.isAlive) process.destroyForcibly().waitFor(5, TimeUnit.SECONDS)
            }
        }
        fun assertObsolete(arguments: List<String>, environment: Map<String, String>) {
            val (status, output) = invoke(arguments, environment)
            assertEquals(2, status, "${arguments.first()} output:\n$output")
            assertTrue(output.contains(decompengine.acp.AcpHarnessFactory.OBSOLETE_ROUTE_MESSAGE), output)
            assertFalse(output.contains(privateValue), output)
        }
        for (arguments in commands) {
            assertObsolete(arguments, emptyMap())
            assertFalse(Files.exists(root.resolve("out")))
            assertFalse(Files.exists(root.resolve("project")))
        }
        val jobs = root.resolve("jobs")
        val withoutOption = commands.filterNot { it.first() in setOf("patch", "web") }.map { it.dropLast(2) } + listOf(
            listOf("reconstruct", root.resolve("input").toString(), "--output", root.resolve("out").toString(), "--evidence-only"),
            listOf("doctor", "--tools-only", "--output", root.resolve("out").toString()),
            listOf("patch", root.resolve("input").toString(), "--output", root.resolve("out").toString(), "--yes"),
            listOf("web", "--port", "0", "--data-dir", jobs.toString()),
        )
        for ((name, value) in listOf("ACP_HARNESS" to "", "ACP_CONFIG_FILE" to privateValue)) for (arguments in withoutOption) {
            assertObsolete(arguments, mapOf(name to value))
            for (created in listOf("out", "project", "jobs")) assertFalse(Files.exists(root.resolve(created)), "$arguments created $created")
        }
    }
}
