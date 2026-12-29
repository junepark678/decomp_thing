package decompengine.mvp

import decompengine.agent.AgentExecutionEvent
import decompengine.agent.AgentExecutionRequest
import decompengine.agent.AgentExecutionResult
import decompengine.agent.AgentStopReason
import decompengine.agent.captureAgentExecutionReceipt
import decompengine.repair.BoundedRepairOutput
import decompengine.repair.CapturedRepairAgentHarness
import decompengine.repair.RepairClient
import decompengine.repair.RepairClientAgentHarness
import decompengine.repair.RepairClientInvocation
import decompengine.repair.RepairRequest
import decompengine.repair.RepairResponse
import decompengine.repair.SourcePatch
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlin.io.path.createDirectories
import kotlin.io.path.createTempDirectory
import kotlin.io.path.exists
import kotlin.io.path.readText
import kotlin.io.path.writeText
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** The corpus runner reads summaries that the real workflow wrote; only the agent and the sandbox are scripted. */
class MvpPatchCorpusRunSummaryTest {
    @Test
    fun `runner classifies summaries of real workflow runs`() {
        val validated = classify("validated", scripted(vulnerableSource, repairedSource))
        assertEquals("NON_RELEASE", validated.text("result"))
        assertEquals("validated", validated.text("status"))
        assertEquals("seen", validated.text("weaknessBeforePatch"))
        assertEquals("not seen", validated.text("weaknessAfterPatch"))
        assertTrue(validated.getValue("phases").jsonObject.values.all { it.jsonPrimitive.content == "PASS" }, validated.toString())
        assertEquals(10, validated.getValue("checks").jsonArray.size, "a successful run must have every known check")
        assertEquals("PASS", validated.getValue("behaviorChecks").jsonObject.text("behaviorValidation"))
        assertTrue(validated.getValue("sandbox").jsonObject.values.all { it.jsonPrimitive.content == "true" })

        // The model repaired the weakness while recovering the source, so no patch may be credited for it.
        val repairedEarly = classify("repaired-early", scripted(vulnerableSource.replace("badge[8]", "badge[64]")))
        assertEquals("failed", repairedEarly.text("status"))
        assertEquals("not seen", repairedEarly.text("weaknessBeforePatch"))
        assertEquals("could not be checked", repairedEarly.text("weaknessAfterPatch"))
        assertEquals("FAIL", repairedEarly.getValue("phases").jsonObject.text("reproduce"))
        assertEquals(JsonNull, repairedEarly["stopCode"])

        val refused = classify("refused", stoppingAtPatch(AgentStopReason.REFUSED))
        assertEquals("refused", refused.text("status"))
        assertEquals("agent-stop-refused", refused.text("stopCode"))
        assertEquals("seen", refused.text("weaknessBeforePatch"))
        assertEquals("could not be checked", refused.text("weaknessAfterPatch"))

        val limited = classify("limited", stoppingAtPatch(AgentStopReason.LIMIT_EXHAUSTED))
        assertEquals("failed", limited.text("status"))
        assertEquals("agent-stop-limit-exhausted", limited.text("stopCode"))

        val ineffective = classify("ineffective", scripted(vulnerableSource, vulnerableSource.replace("badge[8]", "badge[9]")))
        assertEquals("failed", ineffective.text("status"))
        assertEquals("seen", ineffective.text("weaknessBeforePatch"))
        assertEquals("security check failed", ineffective.text("weaknessAfterPatch"))
        assertEquals("PASS", ineffective.getValue("build").jsonObject.text("patchedSanitizer"))
    }

    private fun JsonObject.text(name: String) = getValue(name).jsonPrimitive.content

    private fun scripted(vararg sources: String): CapturedRepairAgentHarness {
        val replies = ArrayDeque(sources.toList())
        var target = "decompiled.c"
        return RepairClientAgentHarness(object : RepairClient {
            override fun requestRepair(request: RepairRequest, invocation: RepairClientInvocation): RepairResponse =
                RepairResponse("scripted answer", listOf(SourcePatch(target, replies.removeFirst()))).also { target = "patched.c" }
        })
    }

    private fun stoppingAtPatch(reason: AgentStopReason): CapturedRepairAgentHarness {
        val recovery = scripted(vulnerableSource)
        var turns = 0
        return object : CapturedRepairAgentHarness by recovery {
            override fun executeCapturedReceipt(
                request: AgentExecutionRequest,
                initialFiles: Map<String, ByteArray>,
                output: BoundedRepairOutput,
                onEvent: (AgentExecutionEvent) -> Unit,
            ) = if (turns++ == 0) recovery.executeCapturedReceipt(request, initialFiles, output, onEvent)
            else captureAgentExecutionReceipt(request) { AgentExecutionResult(reason) }
        }
    }

    private fun classify(name: String, harness: CapturedRepairAgentHarness): JsonObject {
        val root = createTempDirectory(Path.of("build/test-tmp").createDirectories(), "corpus-$name-")
        try {
            val source = root.resolve("original.c").also { it.writeText(repairedSource) }
            val input = root.resolve("original")
            run(listOf("gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", source.toString(), "-o", input.toString()))
            val output = root.resolve("output")
            runCatching {
                MvpPatchWorkflow(
                    harness = harness,
                    environment = emptyMap(),
                    approve = { true },
                    decompiler = BinaryDecompiler { _, _, _, raw -> raw.writeText("int main(void) { /* ghidra */ }\n") },
                    binaryExecution = BinaryExecutionBoundary { executable, directory, environment ->
                        val process = ProcessBuilder(executable.toAbsolutePath().toString()).directory(directory.toFile())
                            .apply { environment().putAll(environment) }.start()
                        BinaryExecutionResult(
                            process.waitFor(),
                            process.inputStream.bufferedReader().readText(),
                            process.errorStream.bufferedReader().readText(),
                            BinaryIsolation("deterministic test boundary", networkIsolated = true, credentialsIsolated = true),
                        )
                    },
                    publicationMode = MvpPublicationMode.TEST_ONLY_NON_RELEASE,
                ).run(MvpPatchOptions(input, output))
            }.onFailure { if (it !is MvpPatchException) throw it }
            val summary = output.resolve("summary/SUMMARY.md")
            assertTrue(summary.exists(), "$name wrote no summary")
            val facts = run(listOf(
                "python3", "-I", "-c",
                "import importlib.util, json, pathlib, sys\n" +
                    "spec = importlib.util.spec_from_file_location('corpus_runner', sys.argv[1])\n" +
                    "runner = importlib.util.module_from_spec(spec)\n" +
                    "spec.loader.exec_module(runner)\n" +
                    "print(json.dumps(runner.summary_facts(pathlib.Path(sys.argv[2]))))\n",
                "scripts/run-c-vul-patch-corpus.py", summary.toString(),
            ))
            return Json.parseToJsonElement(facts).jsonObject.also {
                assertTrue(it.text("result") != "not available", "$name: ${summary.readText()}")
            }
        } finally {
            Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists) }
        }
    }

    private fun run(command: List<String>): String {
        val process = ProcessBuilder(command).redirectErrorStream(true).start()
        val output = process.inputStream.bufferedReader().readText()
        check(process.waitFor(60, TimeUnit.SECONDS) && process.exitValue() == 0) { output }
        return output
    }

    private val repairedSource = """
        #include <stdio.h>
        int main(void) {
            puts("[03] Alexandria Stone");
            return 0;
        }
    """.trimIndent() + "\n"

    private val vulnerableSource = """
        #include <stdio.h>
        int main(void) {
            char badge[8];
            const char *message = "[03] Alexandria Stone";
            for (volatile int i = 0; message[i] != '\0'; i++) {
                badge[i] = message[i];
            }
            puts("[03] Alexandria Stone");
            return badge[0] == 0;
        }
    """.trimIndent() + "\n"
}
