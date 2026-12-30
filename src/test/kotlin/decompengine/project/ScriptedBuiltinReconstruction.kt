package decompengine.project

import decompengine.acp.AcpHarnessProvenance
import decompengine.agent.AgentHarness
import decompengine.builtin.BuiltinLoopLimits
import decompengine.builtin.BuiltinProductionHarness
import decompengine.builtin.provider.ModelEvent
import decompengine.builtin.provider.ModelFinishReason
import decompengine.builtin.provider.ModelProvider
import decompengine.builtin.provider.ModelResponse
import decompengine.builtin.provider.ModelToolCall
import decompengine.builtin.provider.ModelUsage
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/**
 * The production built-in harness with a scripted model for the synthetic `parse_input` program:
 * every invocation writes the module once and then stops normally.
 */
internal object ScriptedBuiltinReconstruction {
    const val SOURCE_PATH = "src/modules/parse.c"

    /** The synthetic program: one function, `parse_input`, in one module. */
    fun model(): RecoveredProgramModel = RecoveredProgramModel(
        inputSha256 = "a".repeat(64),
        functions = listOf(RecoveredFunction("fn_0000000000401000", "parse_input", 0x401000UL, "int parse_input(void)")),
    )

    fun source(returnValue: Int = 17): String =
        "#include \"modules/parse.h\"\n/* fn_0000000000401000 */\nint parse_input(void) { return $returnValue; }\n"

    fun harness(source: String = source()): Pair<AgentHarness, AcpHarnessProvenance> {
        val provenance = AcpHarnessProvenance(
            harness = "builtin", implementationId = "builtin-loop-v1", agentExecutionContractVersion = 1,
            acpProtocolVersion = null, acpSdkVersion = null, configurationSha256 = "b".repeat(64),
            deprecated = false, model = "fixture-model",
        )
        var calls = 0
        val provider = ModelProvider { _, emit ->
            val response = if (++calls % 2 == 1) ModelResponse("", listOf(ModelToolCall("call-$calls", "write_text", buildJsonObject {
                put("root", "project"); put("path", SOURCE_PATH); put("content", source)
            })), ModelFinishReason.TOOL_CALLS, ModelUsage(10, 5, false), 1)
            else ModelResponse("complete", emptyList(), ModelFinishReason.STOP, ModelUsage(10, 5, false), 1)
            response.toolCalls.forEach { emit(ModelEvent.ToolCall(it)) }
            if (response.text.isNotEmpty()) emit(ModelEvent.TextDelta(response.text))
            emit(ModelEvent.Usage(response.usage))
            emit(ModelEvent.Finished(response.finishReason))
            response
        }
        return BuiltinProductionHarness.create(provider, BuiltinLoopLimits(), listOf("fixture-secret"), provenance) to provenance
    }
}
