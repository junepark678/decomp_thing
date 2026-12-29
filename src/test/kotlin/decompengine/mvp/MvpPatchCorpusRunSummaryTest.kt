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
import java.util.Comparator
import java.util.concurrent.TimeUnit
import kotlin.io.path.createDirectories
import kotlin.io.path.createTempDirectory
import kotlin.io.path.readText
import kotlin.io.path.writeText
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

class MvpPatchCorpusRunSummaryTest {
    @Test
    fun `runner classifies machine evidence from real workflow runs`() {
        val pass = classify("pass", scripted(vulnerable, repaired))
        assertEquals("validated", pass.first, pass.second.toString())
        assertEquals("seen", pass.second.getValue("weaknessBefore").jsonPrimitive.content)
        assertEquals("not-seen", pass.second.getValue("weaknessAfter").jsonPrimitive.content)

        val early = classify("early", scripted(repaired), reproduceExit = 0)
        assertEquals("failed", early.first)
        assertEquals("not-seen", early.second.getValue("weaknessBefore").jsonPrimitive.content)

        val timeout = classify("reproduce-timeout", scripted(vulnerable), reproduceExit = 124)
        assertEquals("undetermined", timeout.second.getValue("weaknessBefore").jsonPrimitive.content)
        assertEquals("failed", timeout.first)

        assertEquals("refused", classify("refused", stopping(AgentStopReason.REFUSED)).first)
        assertEquals("failed", classify("limit", stopping(AgentStopReason.LIMIT_EXHAUSTED)).first)

        val persists = classify("persists", scripted(vulnerable, vulnerable.replace("badge[8]", "badge[9]")), patchedFinding = true)
        assertEquals("seen", persists.second.getValue("weaknessAfter").jsonPrimitive.content)

        val verifyTimeout = classify("verify-timeout", scripted(vulnerable, repaired), verifyExit = 124)
        assertEquals("undetermined", verifyTimeout.second.getValue("weaknessAfter").jsonPrimitive.content)

        val broken = classify("broken", scripted(vulnerable, "int main( {"))
        assertEquals("failed", broken.first)
    }

    private fun scripted(vararg sources: String): CapturedRepairAgentHarness {
        val replies = ArrayDeque(sources.toList())
        var target = "decompiled.c"
        return RepairClientAgentHarness(object : RepairClient {
            override fun requestRepair(request: RepairRequest, invocation: RepairClientInvocation) =
                RepairResponse("scripted", listOf(SourcePatch(target, replies.removeFirst()))).also { target = "patched.c" }
        })
    }

    private fun stopping(reason: AgentStopReason): CapturedRepairAgentHarness {
        val recovery = scripted(vulnerable)
        var turns = 0
        return object : CapturedRepairAgentHarness by recovery {
            override fun executeCapturedReceipt(request: AgentExecutionRequest, initialFiles: Map<String, ByteArray>,
                output: BoundedRepairOutput, onEvent: (AgentExecutionEvent) -> Unit) =
                if (turns++ == 0) recovery.executeCapturedReceipt(request, initialFiles, output, onEvent)
                else captureAgentExecutionReceipt(request) { AgentExecutionResult(reason) }
        }
    }

    private fun classify(name: String, harness: CapturedRepairAgentHarness, reproduceExit: Int = 1, verifyExit: Int = 0,
        patchedFinding: Boolean = false): Pair<String, kotlinx.serialization.json.JsonObject> {
        val root = createTempDirectory(Path.of("build/test-tmp").createDirectories(), "corpus-$name-")
        try {
            val source = root.resolve("input.c").also { it.writeText(repaired) }
            val input = root.resolve("input")
            run(listOf("gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", source.toString(), "-o", input.toString()))
            val output = root.resolve("output")
            val result = runCatching {
                MvpPatchWorkflow(harness, emptyMap(), { true },
                    decompiler = BinaryDecompiler { _, _, _, raw -> raw.writeText("int main(void) { /* ghidra */ }\n") },
                    binaryExecution = BinaryExecutionBoundary { executable, _, _ ->
                        val name = executable.fileName.toString()
                        val (code, text) = when {
                            name == "input" -> 0 to "[03] Alexandria Stone\n"
                            name == "reconstructed_asan" && reproduceExit == 0 -> 0 to "[03] Alexandria Stone\n"
                            name == "reconstructed_asan" && reproduceExit != 1 -> reproduceExit to "timeout\n"
                            name == "reconstructed_asan" -> 1 to "ERROR: AddressSanitizer: stack-buffer-overflow WRITE of size 1\n#0 main decompiled.c:4:1\n"
                            name == "patched_asan" && verifyExit != 0 -> verifyExit to "timeout\n"
                            name == "patched_asan" && patchedFinding -> 1 to "ERROR: AddressSanitizer: stack-buffer-overflow WRITE of size 1\n#0 main decompiled.c:4:1\n"
                            else -> 0 to "[03] Alexandria Stone\n"
                        }
                        BinaryExecutionResult(code, text, "", BinaryIsolation("scripted", true, true))
                    }, publicationMode = MvpPublicationMode.TEST_ONLY_NON_RELEASE).run(MvpPatchOptions(input, output))
            }
            val evidence = output.resolve("summary/result.json").readText()
            val classification = run(listOf("python3", "-I", "-c",
                "import importlib.util,json,sys\ns=importlib.util.spec_from_file_location('r',sys.argv[1]);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);print(json.dumps(m.result_evidence(__import__('pathlib').Path(sys.argv[2]),'01',sys.argv[3],0 if sys.argv[4]=='ok' else 1)))",
                "scripts/run-c-vul-patch-corpus.py", output.resolve("summary/result.json").toString(), sha(input), if (result.isSuccess) "ok" else "fail"))
            val status = Json.parseToJsonElement(classification).jsonObject.getValue("status").jsonPrimitive.content
            return status to Json.parseToJsonElement(evidence).jsonObject
        } finally {
            Files.walk(root).use { it.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists) }
        }
    }

    private fun sha(path: Path) = java.security.MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path)).joinToString("") { "%02x".format(it) }

    private fun run(command: List<String>): String {
        val process = ProcessBuilder(command).redirectErrorStream(true).start()
        val output = process.inputStream.bufferedReader().readText()
        check(process.waitFor(60, TimeUnit.SECONDS) && process.exitValue() == 0) { "command failed" }
        return output
    }

    private val repaired = """
        #include <stdio.h>
        int main(void) {
            const char *message = "[03] Alexandria Stone";
            puts(message);
            return message[0] == '\0';
        }
    """.trimIndent() + "\n"
    private val vulnerable = """
        #include <stdio.h>
        int main(void) {
            char badge[8];
            const char *s = "[03] Alexandria Stone";
            for (volatile int i = 0; s[i]; i++) badge[i] = s[i];
            puts("[03] Alexandria Stone");
            return badge[0] == 0;
        }
    """.trimIndent() + "\n"
}
