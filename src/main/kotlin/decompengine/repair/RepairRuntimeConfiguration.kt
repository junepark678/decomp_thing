package decompengine.repair

import java.nio.file.FileSystems
import java.nio.file.Path

/**
 * Data-only configuration accepted by [SecureRepairRuntime].
 *
 * Executable profiles, transports, validation strategies, staging authorities, callbacks, and
 * filesystem implementations are deliberately absent. Production implementations are selected
 * from the application-owned registry inside the Java gate.
 */
class RepairRuntimeConfiguration(
    profileId: String,
    historyPath: Path,
    val resourceBudget: RepairResourceBudget = RepairResourceBudget(),
    harnessOverride: String? = null,
    val usageWorkflow: String? = null,
    usageProtectedRoots: List<Path> = emptyList(),
) {
    val profileId: String = profileId.also {
        require(it.matches(Regex("[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}"))) { "invalid repair profile ID" }
    }

    val historyPath: Path = historyPath.also {
        require(it.fileSystem == FileSystems.getDefault()) {
            "secure repair history requires the default filesystem provider"
        }
    }.toAbsolutePath().normalize()

    /** Exact data-only override; the Java gate still performs the sole factory selection. */
    val harnessOverride: String? = harnessOverride.also { selected ->
        require(selected == null || selected in setOf("builtin", "acp", "legacy-openai")) {
            "repair harness must be exactly builtin, acp or legacy-openai"
        }
    }

    val usageProtectedRoots: List<Path> = usageProtectedRoots.map { it.toAbsolutePath().normalize() }.distinct()
    init {
        require(usageWorkflow == null || usageWorkflow in setOf("repair", "web")) { "invalid usage workflow" }
        require(usageWorkflow == null || this.usageProtectedRoots.isNotEmpty()) {
            "usage workflow requires protected project or output folders"
        }
    }
}
