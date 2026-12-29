package decompengine.doctor

import decompengine.project.ReconstructionProfile
import decompengine.project.ReconstructionProfiles
import java.nio.file.Path

internal data class DoctorInvocation(val options: DoctorOptions, val profile: ReconstructionProfile)

/** Parses selections without inspecting the environment, probing tools, or creating output. */
internal fun parseDoctorInvocation(args: List<String>, defaultOutput: Path): DoctorInvocation {
    var toolsOnly = false
    var output = defaultOutput
    var profile = ReconstructionProfiles.default
    var index = 0
    fun nextValue(message: String): String = args.getOrNull(index + 1)
        ?: throw IllegalArgumentException(message)

    while (index < args.size) {
        when (args[index]) {
            "--tools-only" -> {
                toolsOnly = true
                index++
            }
            "--harness" -> throw IllegalArgumentException(decompengine.acp.AcpHarnessFactory.OBSOLETE_ROUTE_MESSAGE)
            "--output" -> {
                output = Path.of(nextValue("--output requires a directory"))
                index += 2
            }
            "--profile" -> {
                profile = ReconstructionProfiles.named(nextValue("--profile requires a profile id"))
                index += 2
            }
            else -> throw IllegalArgumentException("unexpected argument: ${args[index]}")
        }
    }
    return DoctorInvocation(
        DoctorOptions(
            outputDir = output,
            toolsOnly = toolsOnly,
        ),
        profile,
    )
}
