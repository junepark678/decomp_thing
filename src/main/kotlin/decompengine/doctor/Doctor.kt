package decompengine.doctor

import decompengine.acp.AcpHarnessFactory
import decompengine.acp.AcpHarnessSelection
import decompengine.acp.AcpInvocationEvidenceSnapshot
import decompengine.acp.AcpMountEventWitness
import decompengine.acp.validatedAcpMountTiming
import decompengine.acp.AuthenticationPreviewFragments
import decompengine.agent.AgentExecutionException
import decompengine.analysis.BundledGhidra
import decompengine.jobs.ProgressRedactor
import decompengine.project.ReconstructionAdapters
import decompengine.project.ReconstructionHostSafetyLimits
import decompengine.project.ReconstructionProfile
import decompengine.project.ReconstructionProfiles
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale
import java.util.concurrent.CancellationException
import kotlin.io.path.createDirectories
import kotlin.io.path.isDirectory
import kotlin.io.path.pathString

data class DoctorOptions(
    val outputDir: Path,
    val toolsOnly: Boolean = false,
) {
}

data class DoctorCheck(
    val name: String,
    val passed: Boolean,
    val detail: String,
) {
    internal var toolsOnlyKind: DoctorToolKind? = null
        private set

    internal fun withToolsOnlyKind(kind: DoctorToolKind?): DoctorCheck =
        copy().also { it.toolsOnlyKind = kind }
}

/** Compiled display facts attached by check producers, independent of private diagnostic text. */
internal enum class DoctorToolKind(val label: String, val remediation: String) {
    JAVA("Java", "Install a Java 21 runtime and ensure java is on PATH."),
    C_COMPILER("C compiler", "Install the selected C compiler and ensure it is executable."),
    MAKE("Make", "Install Make and ensure it is executable."),
    NINJA("Ninja", "Install Ninja and ensure it is executable."),
    READELF("binutils/readelf", "Install binutils and ensure readelf is on PATH."),
    STRINGS("binutils/strings", "Install binutils and ensure strings is on PATH."),
    PYTHON("Python", "Install Python 3 and ensure python3 is on PATH."),
    ANGR("angr", "Install angr for the selected Python interpreter or set ANGR_PYTHON."),
    GHIDRA("Ghidra", "Reinstall the complete application distribution and verify its Java runtime."),
    SANITIZERS("C sanitizers", "Verify writable temporary storage, the selected compiler, sanitizer runtimes and probe cleanup."),
    BUBBLEWRAP("bubblewrap", "Install bubblewrap; analyzed binary execution requires a sandbox boundary."),
    OUTPUT("output directory", "Choose an existing writable directory with --output."),
    PROFILE("reconstruction profile", "Select a supported reconstruction profile with --profile."),
    LIMITS("diagnostic limits", "Verify the selected profile and host diagnostic limits."),
    UNKNOWN("tool check", "Verify the selected profile's toolchain and output settings."),
}

data class DoctorReport(val checks: List<DoctorCheck>) {
    val passed: Boolean = checks.all(DoctorCheck::passed)
}

fun interface CommandProbe {
    fun run(command: List<String>, workingDirectory: Path?): CommandProbeResult
}

data class CommandProbeResult(val exitCode: Int, val output: String)

class Doctor(
    private val environment: Map<String, String> = System.getenv(),
    private val commandProbe: CommandProbe = SystemCommandProbe,
    private val sensitiveValues: Collection<String> = emptyList(),
) {
    fun inspect(options: DoctorOptions): DoctorReport = inspect(options, ReconstructionProfiles.default)

    fun inspect(
        options: DoctorOptions,
        profile: ReconstructionProfile,
        hostSafetyLimits: ReconstructionHostSafetyLimits = ReconstructionHostSafetyLimits.DEFAULT,
    ): DoctorReport {
        AcpHarnessFactory.rejectObsoleteSettings(environment)
        requireDoctorActive()
        val diagnostic = DoctorDiagnostics(sensitiveValues)
        val harnessSelection = if (options.toolsOnly) null else runCatching {
            AcpHarnessFactory.fromEnvironment(environment)
        }.onFailure { requireDoctorActive(it) }
        hostSafetyLimits.requireAllows(profile.budgets)
        val diagnostics = ReconstructionAdapters.resolve(profile).diagnostics.prepare(profile)
        val hostProbeLimits = CommandProbeLimits()
        val toolchainLimits = hostProbeLimits.copy(
            maximumWallClockMillis = minOf(hostProbeLimits.maximumWallClockMillis, profile.budgets.buildWallClockMillis),
            maximumOutputBytes = minOf(hostProbeLimits.maximumOutputBytes.toLong(), profile.budgets.buildMaximumOutputBytes).toInt(),
        )
        val exportLimits = hostProbeLimits.copy(
            maximumWallClockMillis = minOf(hostProbeLimits.maximumWallClockMillis, profile.budgets.exportWallClockMillis),
        )
        val checks = mutableListOf<DoctorCheck>()
        checks += executableCheck("Java", listOf("java", "-version"), "Install a Java 21 runtime and ensure java is on PATH.",
            toolsOnlyKind = DoctorToolKind.JAVA)
        val toolchainBudget = CommandProbeBudget(toolchainLimits)
        val toolchainProbe = boundedProbe(toolchainBudget)
        for (probe in diagnostics.versionProbes) {
            checks += executableCheck(probe.name, probe.command, probe.remediation, toolchainProbe, probe.toolsOnlyKind)
        }
        // Run the adapter's compiler/sanitizer capability probe before unrelated host checks
        // can consume the selected profile's contiguous toolchain budget. Keep its authored
        // report position below Ghidra for compatibility with the doctor output contract.
        val capabilityChecks = diagnostics.checkCapabilities(toolchainProbe, toolchainBudget::checkpoint)
        checks += executableCheck("binutils/readelf", listOf("readelf", "--version"), "Install binutils and ensure readelf is on PATH.",
            toolsOnlyKind = DoctorToolKind.READELF)
        checks += executableCheck("binutils/strings", listOf("strings", "--version"), "Install binutils and ensure strings is on PATH.",
            toolsOnlyKind = DoctorToolKind.STRINGS)
        checks += executableCheck("Python", listOf("python3", "--version"), "Install Python 3 and ensure python3 is on PATH.",
            toolsOnlyKind = DoctorToolKind.PYTHON)
        val angrPython = environment["ANGR_PYTHON"]?.takeIf(String::isNotBlank) ?: "python3"
        checks += executableCheck("angr", listOf(angrPython, "-c", "import angr"), "Install angr for the configured Python interpreter or set ANGR_PYTHON.",
            toolsOnlyKind = DoctorToolKind.ANGR)
        checks += ghidraCheck(exportLimits).withToolsOnlyKind(DoctorToolKind.GHIDRA)
        checks += capabilityChecks
        requireDoctorActive()
        checks += bubblewrapCheck().withToolsOnlyKind(DoctorToolKind.BUBBLEWRAP)
        checks += outputCheck(options.outputDir, harnessSelection?.isFailure != true).withToolsOnlyKind(DoctorToolKind.OUTPUT)
        checks += DoctorCheck("reconstruction profile", true, "Selected ${profile.id}; sha256=${profile.sha256}")
            .withToolsOnlyKind(DoctorToolKind.PROFILE)
        checks += DoctorCheck("diagnostic limits", true,
            "Local command ceiling: ${hostProbeLimits.maximumWallClockMillis} ms and ${hostProbeLimits.maximumOutputBytes} combined output bytes; " +
                "toolchain group: ${toolchainLimits.maximumWallClockMillis} ms and ${toolchainLimits.maximumOutputBytes} combined output bytes; " +
                "bundled Ghidra preparation/probe: ${exportLimits.maximumWallClockMillis} ms; " +
                "command cleanup allowance: ${hostProbeLimits.cleanupMillis} ms. " +
                if (commandProbe is BudgetedCommandProbe) "Owned command execution enforces these limits."
                else "Injected command callbacks receive cooperative before/after checks only.")
            .withToolsOnlyKind(DoctorToolKind.LIMITS)
        if (!options.toolsOnly) {
            val selection = checkNotNull(harnessSelection)
            checks += agentHarnessChecks(selection)
        }
        requireDoctorActive()
        return diagnostic.report(DoctorReport(checks))
    }

    private fun executableCheck(
        name: String,
        command: List<String>,
        remediation: String,
        probe: CommandProbe = boundedProbe(CommandProbeBudget(CommandProbeLimits())),
        toolsOnlyKind: DoctorToolKind? = null,
    ): DoctorCheck = (try {
        requireDoctorActive()
        val result = probe.run(command, null)
        if (result.exitCode == 0) DoctorCheck(name, true, result.output.firstLineOr("available"))
        else DoctorCheck(name, false, "$remediation Probe exited ${result.exitCode}: ${result.output.firstLineOr("no output")}")
    } catch (failure: Exception) {
        requireDoctorActive(failure)
        DoctorCheck(name, false, "$remediation ${failure.message.orEmpty()}".trim())
    }).withToolsOnlyKind(toolsOnlyKind)

    private fun boundedProbe(budget: CommandProbeBudget): CommandProbe = CommandProbe { command, directory ->
        budget.checkpoint("before command probe")
        val result = if (commandProbe is BudgetedCommandProbe) {
            commandProbe.run(command, directory, budget)
        } else {
            commandProbe.run(command, directory).also {
                budget.checkpoint("after injected command probe")
                chargeInjectedOutput(it.output, budget)
            }
        }
        budget.checkpoint("after command probe")
        result
    }

    private fun agentHarnessChecks(selection: Result<AcpHarnessSelection>): List<DoctorCheck> = selection.fold(
        onSuccess = { resolved ->
            val limits = checkNotNull(resolved.builtinLimits)
            val reasoning = resolved.reasoningEffort?.let { "; reasoning effort=$it" }.orEmpty()
            val usage = resolved.usageLabel?.let { "; usage recording enabled for $it" }
                ?: "; usage recording disabled"
            val route = DoctorCheck(
                "agent harness",
                true,
                "Selected builtin model ${resolved.model}$reasoning; context=${limits.maxContextBytes} bytes, " +
                    "tool result=${limits.maxToolResultBytes} bytes, input=${limits.maxInputTokens} tokens, " +
                    "output=${limits.maxOutputTokens} tokens, request timeout=${limits.provider.requestTimeout.toMillis()} ms, " +
                    "stream idle=${limits.provider.streamIdleTimeout.toMillis()} ms, " +
                    "overall timeout=${limits.provider.overallTimeout.toMillis()} ms$usage.",
            )
            val noRequest = DoctorCheck("model preflight", true, "Configuration is valid; no model request was sent.")
            listOf(route, noRequest)
        },
        onFailure = { failure ->
            requireDoctorActive(failure)
            listOf(
                DoctorCheck(
                    "agent harness",
                    false,
                    "Agent harness configuration is invalid: ${failure.message.orEmpty()}",
                ),
            )
        },
    )

    private fun ghidraCheck(limits: CommandProbeLimits): DoctorCheck = try {
        val budget = CommandProbeBudget(limits)
        budget.checkpoint("before bundled Ghidra preparation")
        val command = BundledGhidra.locate().probeCommand(budget::checkpoint)
        val result = boundedProbe(budget).run(command, null)
        if (result.exitCode == 0) {
            DoctorCheck("Ghidra", true, "Bundled Ghidra ${BundledGhidra.VERSION} direct API initialized successfully")
        } else {
            DoctorCheck("Ghidra", false, "Bundled Ghidra could not initialize; verify the application JDK and bundle. ${result.output.firstLineOr("exit ${result.exitCode}")}")
        }
    } catch (failure: Exception) {
        requireDoctorActive(failure)
        DoctorCheck("Ghidra", false, "Bundled Ghidra is unavailable; reinstall the complete application distribution. ${failure.message}")
    }

    private fun bubblewrapCheck(): DoctorCheck {
        val executable = Path.of("/usr/bin/bwrap")
        return if (Files.isExecutable(executable)) {
            DoctorCheck("bubblewrap", true, "executable at ${executable.pathString}; runtime isolation is verified again before binary execution")
        } else {
            DoctorCheck("bubblewrap", false, "Install bubblewrap at ${executable.pathString}; analyzed binary execution requires a sandbox boundary.")
        }
    }

    /** Refused agent settings must not have a workspace effect, so [mayWrite] is false and nothing is created. */
    private fun outputCheck(output: Path, mayWrite: Boolean): DoctorCheck {
        requireDoctorActive()
        val normalized = output.toAbsolutePath().normalize()
        if (!mayWrite) {
            val usable = normalized.isDirectory() && Files.isWritable(normalized)
            return DoctorCheck("output directory", usable,
                if (usable) "writable at ${normalized.pathString}"
                else "Not created at ${normalized.pathString} because the agent settings were refused; fix them and run doctor again.")
        }
        return try {
            normalized.createDirectories()
            require(normalized.isDirectory()) { "path is not a directory" }
            val probe = Files.createTempFile(normalized, ".doctor-", ".tmp")
            Files.delete(probe)
            requireDoctorActive()
            DoctorCheck("output directory", true, "writable at ${normalized.pathString}")
        } catch (failure: Exception) {
            requireDoctorActive(failure)
            DoctorCheck("output directory", false, "Make ${normalized.pathString} an existing writable directory: ${failure.message}")
        }
    }

}

private object SystemCommandProbe : BudgetedCommandProbe by BoundedSystemCommandProbe()

internal fun requireDoctorActive(failure: Throwable? = null) {
    if (failure is InterruptedException || failure is CancellationException || failure is Error) throw failure
    if (Thread.currentThread().isInterrupted) {
        throw InterruptedException("Doctor inspection cancelled").also { if (failure != null) it.initCause(failure) }
    }
}

internal class DoctorDiagnosticAdmissionException : IllegalArgumentException("doctor diagnostic configuration is not admitted")

/** The configuration map may be opaque; callers supply display secrets through a separate inventory. */
internal class DoctorDiagnostics(values: Collection<String>) {
    private var admitted = admit(values)
    private var redactor = ProgressRedactor(admitted)
    private var fragments = AuthenticationPreviewFragments(admitted)

    fun include(value: String) {
        requireDoctorActive()
        if (value.length > 1024 * 1024) throw DoctorDiagnosticAdmissionException()
        if (value.isBlank() || value in admitted) return
        val next = admit(admitted + value)
        val nextRedactor = ProgressRedactor(next)
        val nextFragments = AuthenticationPreviewFragments(next)
        admitted = next
        redactor = nextRedactor
        fragments = nextFragments
    }

    fun text(value: String, maximumCharacters: Int = 4096): String = redactor.text(value, maximumCharacters)

    fun preview(value: String, maximumCharacters: Int = 4096): String = fragments.conceal(text(value, maximumCharacters))

    /** Check raw configuration before whitespace normalization or extracting a destination host. */
    fun projected(source: String, projected: String): String =
        if (text(source, source.length) == source) preview(projected)
        else text("[redacted]")

    fun report(report: DoctorReport): DoctorReport = DoctorReport(report.checks.map { check ->
        requireDoctorActive()
        check.copy(name = preview(check.name), detail = preview(check.detail)).withToolsOnlyKind(check.toolsOnlyKind)
    })

    private fun admit(values: Collection<String>): List<String> = try {
        requireDoctorActive()
        require(values.size in 0..4096)
        val snapshot = ArrayList<String>()
        var characters = 0L
        for (value in values) {
            requireDoctorActive()
            require(snapshot.size < 4096 && value.length.toLong() <= 1024 * 1024 - characters)
            characters += value.length
            snapshot += value
        }
        snapshot
    } catch (failure: Exception) {
        requireDoctorActive(failure)
        throw DoctorDiagnosticAdmissionException()
    }
}

/** Legacy injected callbacks own their allocation; count UTF-8 without making another full output copy. */
private fun chargeInjectedOutput(output: String, budget: CommandProbeBudget) {
    var offset = 0
    while (offset < output.length) {
        budget.checkpoint("while checking injected command output")
        var bytes = 0
        val end = minOf(output.length, offset + 1024)
        while (offset < end) {
            val character = output[offset++]
            bytes += when {
                character.code < 0x80 -> 1
                character.code < 0x800 -> 2
                character.isHighSurrogate() && offset < output.length && output[offset].isLowSurrogate() -> {
                    offset++
                    4
                }
                character.isSurrogate() -> 1 // Charset UTF-8's replacement for an unpaired UTF-16 code unit.
                else -> 3
            }
        }
        budget.consumeOutputBytes(bytes)
    }
}

/** Already-captured, failure-only scalars. Missing records never mean successful cleanup or process absence. */
internal fun acpDoctorFailureContext(failure: AgentExecutionException): String = try {
    val evidence = failure.receipt?.providerEvidence as? AcpInvocationEvidenceSnapshot
    val diagnostics = evidence?.diagnostics
    val pending = java.util.ArrayDeque<Throwable>()
    val seen = ArrayList<Throwable>(8)
    var mountRecord: String? = null
    var mountAdmissionRecord: String? = null
    var mountTimingRecord: String? = null
    pending.add(failure)
    failure.receipt?.failureCause?.let { pending.add(it) }
    while (pending.isNotEmpty() && seen.size < 8) {
        val current = pending.removeFirst()
        if (seen.any { it === current }) continue
        seen.add(current)
        val record = (current as? AcpMountEventWitness)?.diagnosticRecord
        if (record != null && record.length <= 512 && DOCTOR_MOUNT_WITNESS.matches(record)) {
            mountRecord = record
            val admission = (current as AcpMountEventWitness).admissionRecord
            if (admission != null && admission.length <= 192 && DOCTOR_MOUNT_ADMISSION.matches(admission)) {
                mountAdmissionRecord = admission
            }
            mountTimingRecord = validatedAcpMountTiming(current.timingRecord)
            break
        }
        // getSuppressed() clones the complete array. Only bounded cause links are inspected.
        current.cause?.let { if (pending.size < 16) pending.add(it) }
    }
    ("recordedPhase=${evidence?.phaseReached?.name ?: "MISSING"} " +
        "recordedCleanup=${evidence?.cleanupDisposition?.name ?: "MISSING"} " +
        "recordedDiagnostics=${if (diagnostics == null) "MISSING" else "PRESENT"} " +
        "recordedRemainingProcessCount=${diagnostics?.remainingProcessIds?.size ?: "MISSING"} " +
        "recordedOutputOverflow=${diagnostics?.outputLimitExceeded ?: "MISSING"} " +
        "mountEventRecord=${mountRecord ?: "MISSING"} " +
        "mountAdmissionRecord=${mountAdmissionRecord ?: "MISSING"}" +
        (mountTimingRecord?.let { " mountTimingRecord=$it" } ?: "")).take(1024)
} catch (contextFailure: Throwable) {
    requireDoctorActive(contextFailure)
    "recordedContext=UNAVAILABLE"
}

private val DOCTOR_MOUNT_WITNESS = Regex(
    "mount-event-v1 phase=(CHECKPOINT|CONTROL_ADMISSION|REFRESH) " +
        "generation=(NOT_EVALUATED|MISMATCH_ALREADY_OBSERVED) outcome=(EVENT|INVALID_DESCRIPTOR|SYSCALL_ERROR) " +
        "rc=(NA|-?[0-9]{1,10}) revents=(NA|[0-9]{1,5}) errno=(NA|-?[0-9]{1,10})",
)

private val DOCTOR_MOUNT_ADMISSION = Regex(
    "mount-admission-v1 stage=(CONSTRUCTING|ADMITTED) " +
        "initialMounts=(0|[1-9][0-9]{0,9}) initialControls=(0|[1-9][0-9]{0,9}) " +
        "owner=(true|false) initialFast=(true|false)",
)

private fun String.firstLineOr(fallback: String): String = lineSequence().firstOrNull { it.isNotBlank() }?.trim() ?: fallback

private val PREFLIGHT_DIAGNOSTIC_FIELDS = setOf(
    "exitCode",
    "missingCapabilities",
    "offeredVersion",
    "remainingPids",
    "requestedVersion",
    "sandboxCleanupVerified",
    "supportedVersions",
)

/** Preserve JSON quoting while making terminal-active Unicode visible as escapes. */
internal fun quoteTerminalPreview(value: String): String = buildString {
    kotlinx.serialization.json.JsonPrimitive(value).toString().forEach { character ->
        when (Character.getType(character)) {
            Character.CONTROL.toInt(), Character.FORMAT.toInt(), Character.SURROGATE.toInt(),
            Character.LINE_SEPARATOR.toInt(), Character.PARAGRAPH_SEPARATOR.toInt() ->
                append("\\u").append(character.code.toString(16).padStart(4, '0'))
            else -> append(character)
        }
    }
}
