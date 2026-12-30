package decompengine.repair

import decompengine.agent.AgentExecutionLimits
import decompengine.agent.AgentHarness
import decompengine.project.GeneratedCRepairValidationStrategy
import decompengine.project.MakeProjectBuilder
import decompengine.validation.ProcessInput
import org.junit.jupiter.api.Timeout
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.TimeUnit
import kotlin.io.path.createDirectories
import kotlin.io.path.createTempDirectory
import kotlin.io.path.readBytes
import kotlin.io.path.readText
import kotlin.io.path.writeText
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/**
 * Compile and behavior repairs through the captured repair adapter, the generated-C validation strategy and
 * the revision graph. Every retained input is validated and a rejected edit restores the accepted tree.
 */
@Timeout(value = 180, unit = TimeUnit.SECONDS)
class TraceGuidedRepairIntegrationTest {
    @Test
    fun `compile repair validates every retained input`() {
        val fixture = fixture("#include \"fixture.h\"\nint main(void) {\n")
        val result = loop(fixture, "repair").use {
            it.repairUntilValid(fixture.project, fixture.original, INPUTS, maxIterations = 1)
        }
        assertTrue(result.validation.matches)
        assertEquals(INPUTS.map { it.id }.sorted(), result.validation.cases.map { it.input.id }.sorted())
        val iteration = result.iterations.single()
        assertEquals("compile", iteration.failureKind)
        assertEquals("valid", iteration.after?.kind)
        assertTrue(iteration.succeeded)
        assertAccepted(fixture, iteration)
    }

    @Test
    fun `behavior repair validates every retained input`() {
        val fixture = fixture(program("\"wrong\""))
        val rebuilt = MakeProjectBuilder.build(fixture.project).projectDir.resolve("build/reconstructed")
        val iteration = loop(fixture, "repair").use {
            it.repairBehaviorMismatch(fixture.project, fixture.original, rebuilt, INPUTS, fixture.reports)
        }
        assertEquals("behavior", iteration.failureKind)
        assertEquals("valid", iteration.after?.kind)
        assertTrue(iteration.succeeded)
        assertAccepted(fixture, iteration)
    }

    @Test
    fun `compile breaking behavior edit restores the accepted tree`() {
        val fixture = fixture(program("\"wrong\""))
        val rebuilt = MakeProjectBuilder.build(fixture.project).projectDir.resolve("build/reconstructed")
        val before = sourceSnapshot(fixture.project)
        val head = head(fixture.project)
        val iteration = loop(fixture, "compile-invalid").use {
            it.repairBehaviorMismatch(fixture.project, fixture.original, rebuilt, INPUTS, fixture.reports)
        }
        assertFalse(iteration.succeeded)
        assertEquals("retained-regression", iteration.after?.kind)
        assertRejected(fixture, head, before)
    }

    @Test
    fun `retained case regression restores the accepted tree`() {
        val fixture = fixture(program("\"default\""))
        val before = sourceSnapshot(fixture.project)
        val head = head(fixture.project)
        assertFailsWith<RepairExhaustedException> {
            loop(fixture, "retained-regression").use {
                it.repairUntilValid(fixture.project, fixture.original, INPUTS, maxIterations = 1)
            }
        }
        assertEquals("retained-regression", RepairHistory(fixture.reports.resolve("repair_history.json"))
            .all().single().after?.kind)
        assertRejected(fixture, head, before)
    }

    private fun assertAccepted(fixture: Fixture, iteration: RepairIteration) {
        ModuleRevisionGraph.open(fixture.project, PROFILE).use { graph ->
            val node = graph.snapshot.nodes.last()
            assertEquals(ModuleRevisionStatus.ACCEPTED, node.status)
            assertEquals(node.id, graph.snapshot.headId)
            assertEquals(INPUTS.sortedBy { it.id }, graph.retainedRegressionCorpus().inputs)
        }
        assertEquals(program("argc > 1 ? \"argument\" : \"default\""),
            fixture.project.resolve("src/program.c").readText())
        assertEquals(listOf("src/program.c"), iteration.patches.map { it.relativePath })
        assertFalse(iteration.releaseComplete, "host build fixture must remain non-release")
    }

    private fun assertRejected(fixture: Fixture, head: String, before: Map<String, ByteArray>) {
        ModuleRevisionGraph.open(fixture.project, PROFILE).use { graph ->
            assertEquals(head, graph.snapshot.headId)
            val node = graph.snapshot.nodes.last()
            assertEquals(ModuleRevisionStatus.REJECTED, node.status)
            assertNotEquals(node.id, graph.snapshot.headId)
            assertEquals(INPUTS.sortedBy { it.id }, graph.retainedRegressionCorpus().inputs)
        }
        val after = sourceSnapshot(fixture.project)
        assertEquals(before.keys, after.keys)
        before.forEach { (path, bytes) -> assertContentEquals(bytes, after.getValue(path), path) }
        val iteration = RepairHistory(fixture.reports.resolve("repair_history.json")).all().single()
        assertFalse(iteration.succeeded)
        assertEquals("rejected", repairAttemptLabel(iteration))
    }

    private data class Fixture(val project: Path, val original: Path) {
        val reports: Path get() = project.resolve("reports")
    }

    private fun fixture(source: String): Fixture {
        val root = createTempDirectory("trace-repair-integration-")
        val project = root.resolve("project")
        project.resolve("src").createDirectories()
        project.resolve("include").createDirectories()
        project.resolve("reports").createDirectories()
        project.resolve("include/fixture.h").writeText("#define FIXTURE 1\n")
        project.resolve("src/program.c").writeText(source)
        project.resolve("src/unrelated.c").writeText("int unrelated(void) { return 7; }\n")
        project.resolve("Makefile").writeText(
            "all: build/reconstructed\nbuild/reconstructed: src/program.c include/fixture.h\n" +
                "\t@mkdir -p build\n\tcc -std=c11 -Wall -Wextra -Werror -Iinclude src/program.c -o build/reconstructed\n",
        )
        val originalSource = root.resolve("original.c")
        originalSource.writeText(program("argc > 1 ? \"argument\" : \"default\""))
        val original = root.resolve("original")
        val diagnostics = root.resolve("original.log")
        val process = ProcessBuilder("/usr/bin/cc", "-I${project.resolve("include")}",
            originalSource.toString(), "-o", original.toString()).redirectErrorStream(true)
            .redirectOutput(diagnostics.toFile()).start()
        check(process.waitFor(20, TimeUnit.SECONDS)) { process.destroyForcibly(); "fixture compile timed out" }
        check(process.exitValue() == 0) { diagnostics.readText() }
        return Fixture(project, original)
    }

    private fun sourceSnapshot(project: Path): Map<String, ByteArray> = listOf(
        "src/program.c", "src/unrelated.c", "include/fixture.h", "Makefile",
    ).associateWith { project.resolve(it).readBytes() }

    private fun head(project: Path): String = ModuleRevisionGraph.open(project, PROFILE)
        .use { it.snapshot.headId }

    private fun loop(fixture: Fixture, mode: String): TraceGuidedRepairLoop {
        val harness: AgentHarness = RepairClientAgentHarness(object : RepairClient {
            override fun requestRepair(request: RepairRequest, invocation: RepairClientInvocation): RepairResponse {
                assertTrue(INPUTS.all { it.id in request.prompt })
                assertTrue("stdinHex=6b6570740a" in request.prompt)
                assertTrue("src/program.c" in request.projectFiles)
                assertTrue("include/fixture.h" in request.projectFiles)
                assertFalse("src/unrelated.c" in request.projectFiles)
                val replacement = when (mode) {
                    "compile-invalid" -> "#include \"fixture.h\"\nint main(void) {\n"
                    "retained-regression" -> program("\"argument\"")
                    else -> program("argc > 1 ? \"argument\" : \"default\"")
                }
                return RepairResponse("repair fixture", listOf(SourcePatch("src/program.c", replacement)))
            }
        })
        return TraceGuidedRepairLoop.forTesting(harness, RepairHistory(fixture.reports.resolve("repair_history.json")),
            PROFILE, GeneratedCRepairValidationStrategy(TestOnlyGeneratedCRepairValidationBoundary),
            CapturedRepairStagingAuthority, limits = AgentExecutionLimits(
                wallClockTimeout = Duration.ofSeconds(30), idleTimeout = Duration.ofSeconds(10),
                maxTurns = 1, maxToolCalls = 8, maxOutputBytes = 128 * 1024,
            ))
    }

    private fun program(expression: String): String = "#include <stdio.h>\n#include \"fixture.h\"\n" +
        "int main(int argc, char **argv) { (void)argc; (void)argv; puts($expression); return 0; }\n"

    private companion object {
        val PROFILE = DeclarativeRepairIndexProfile("trace-acp-fixture-v1", RepairIndexLayout(
            sourcePaths = listOf("Makefile", "include/fixture.h", "src/program.c", "src/unrelated.c"),
            editablePaths = listOf("src/program.c", "src/unrelated.c"),
            modules = listOf(
                RepairModuleEvidence("program", listOf("src/program.c"), dependencyModuleIds = listOf("support")),
                RepairModuleEvidence("support", listOf("include/fixture.h"), dependencyContextPaths = listOf("include/fixture.h")),
                RepairModuleEvidence("unrelated", listOf("src/unrelated.c")),
            ),
            sharedContextPaths = listOf("Makefile"),
            behaviorRootModuleIds = listOf("program"),
        ))
        val INPUTS = listOf(ProcessInput("default", stdin = "kept\n".toByteArray()),
            ProcessInput("argument", args = listOf("kept"), stdin = "kept\n".toByteArray()))
    }
}
