package decompengine.acp

import decompengine.agent.AGENT_EXECUTION_CONTRACT_VERSION
import decompengine.agent.AgentHarness
import decompengine.builtin.BuiltinLoopLimits
import decompengine.builtin.ModelUsageAccountingConfiguration
import decompengine.builtin.defaultModelUsageAccountingPath
import decompengine.builtin.modelUsageAccountingObserver
import decompengine.builtin.BuiltinProductionHarness
import decompengine.builtin.MAXIMUM_BUILTIN_SECRET_LENGTH
import decompengine.builtin.MINIMUM_BUILTIN_SECRET_LENGTH
import decompengine.builtin.admitBuiltinSecrets
import decompengine.builtin.provider.OpenAiCompatibleConfiguration
import decompengine.builtin.provider.OpenAiCompatibleModelProvider
import decompengine.builtin.provider.ModelCallLimits
import decompengine.builtin.provider.ModelProvider
import decompengine.repair.HttpOpenAiCompatibleRepairClient
import decompengine.repair.RepairClientAgentHarness
import java.net.URI
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardOpenOption.READ
import java.nio.file.attribute.PosixFilePermission
import java.security.MessageDigest
import java.time.Duration
import java.util.Collections
import java.util.UUID

enum class AcpHarnessKind { BUILTIN, ACP, LEGACY_OPENAI }

/** Stable, non-secret identity for the selected agent-execution boundary. */
data class AcpHarnessProvenance(
    val harness: String,
    val implementationId: String,
    val agentExecutionContractVersion: Int,
    val acpProtocolVersion: Int?,
    val acpSdkVersion: String?,
    val configurationSha256: String?,
    val deprecated: Boolean,
    val model: String? = null,
    val reasoningEffort: String? = null,
) {
    init {
        require(harness in setOf(BUILTIN_HARNESS_NAME, ACP_HARNESS_NAME, LEGACY_OPENAI_HARNESS_NAME)) {
            "unknown harness provenance: $harness"
        }
        require(implementationId.matches(Regex("[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}"))) {
            "harness implementation id is invalid"
        }
        require(agentExecutionContractVersion == AGENT_EXECUTION_CONTRACT_VERSION) {
            "unsupported agent execution contract version"
        }
        require(acpProtocolVersion == null || acpProtocolVersion == ACP_STABLE_PROTOCOL_VERSION) {
            "unsupported ACP protocol provenance"
        }
        require(acpSdkVersion == null || acpSdkVersion == ACP_KOTLIN_SDK_VERSION) {
            "unsupported ACP SDK provenance"
        }
        require(configurationSha256 == null || configurationSha256.matches(Regex("[0-9a-f]{64}"))) {
            "harness configuration digest must be lowercase SHA-256"
        }
        require(model == null || model.matches(BUILTIN_MODEL_ID)) { "harness model identifier is invalid" }
        require(reasoningEffort == null || reasoningEffort in REASONING_EFFORTS) {
            "harness reasoning effort is invalid"
        }
        when (harness) {
            BUILTIN_HARNESS_NAME -> require(
                !deprecated && acpProtocolVersion == null && acpSdkVersion == null &&
                    configurationSha256 != null && model != null
            ) { "built-in harness provenance must bind its model and configuration without ACP metadata" }
            ACP_HARNESS_NAME -> require(
                !deprecated &&
                    acpProtocolVersion == ACP_STABLE_PROTOCOL_VERSION &&
                    acpSdkVersion == ACP_KOTLIN_SDK_VERSION &&
                    configurationSha256 != null && model == null && reasoningEffort == null
            ) { "ACP harness provenance must bind its protocol, SDK, and configuration" }
            LEGACY_OPENAI_HARNESS_NAME -> require(
                deprecated &&
                    acpProtocolVersion == null &&
                    acpSdkVersion == null &&
                    configurationSha256 == null && model == null && reasoningEffort == null
            ) { "legacy OpenAI harness provenance must be deprecated and must not claim ACP metadata" }
        }
    }

    /** A canonical identifier suitable for checkpoints and archive metadata. */
    val stableDescriptor: String = if (harness == BUILTIN_HARNESS_NAME) {
        listOf(
            "agent-harness-v1",
            harness,
            "contract-$agentExecutionContractVersion",
            "provider-contract-$MODEL_PROVIDER_CONTRACT_VERSION",
            "model-${sha256(checkNotNull(model))}",
            reasoningEffort?.let { "reasoning-$it" } ?: "reasoning-default",
            "implementation-$implementationId",
            "configuration-${checkNotNull(configurationSha256)}",
            "supported",
        ).joinToString(":")
    } else {
        listOf(
            "agent-harness-v1",
            harness,
            "contract-$agentExecutionContractVersion",
            acpProtocolVersion?.let { "acp-$it" } ?: "acp-none",
            acpSdkVersion?.let { "sdk-$it" } ?: "sdk-none",
            "implementation-$implementationId",
            configurationSha256?.let { "configuration-$it" } ?: "configuration-none",
            if (deprecated) "deprecated" else "supported",
        ).joinToString(":")
    }
}

/**
 * Immutable harness resolution. [createHarness] creates a fresh execution adapter so callers do
 * not accidentally share sticky cleanup state between unrelated workflows.
 */
class AcpHarnessSelection internal constructor(
    val kind: AcpHarnessKind,
    val configuration: AcpProcessConfiguration?,
    val provenance: AcpHarnessProvenance,
    private val configurationValidation: () -> Unit = {},
    internal val builtinConfiguration: BuiltinHarnessConfiguration? = null,
    val builtinLimits: BuiltinLoopLimits? = null,
    private val repairHarnessProvider: ((BuiltinUsageContext?) -> AgentHarness)? = null,
    val usageLabel: String? = null,
    private val harnessProvider: (BuiltinUsageContext?) -> AgentHarness,
) {
    val model: String? get() = builtinConfiguration?.model
    val reasoningEffort: String? get() = builtinConfiguration?.reasoningEffort

    /** Validate frozen settings without constructing an execution adapter. */
    fun validateConfiguration() = configurationValidation()

    fun createHarness(usageContext: BuiltinUsageContext? = null): AgentHarness = harnessProvider(usageContext)

    /** Repair owns a captured staging authority and needs its matching harness adapter. */
    fun createRepairHarness(usageContext: BuiltinUsageContext? = null): AgentHarness =
        repairHarnessProvider?.invoke(usageContext) ?: createHarness(usageContext)
}

/** Workflow and protected publication folders required for optional local usage recording. */
class BuiltinUsageContext(workflow: String, protectedRoots: List<Path>) {
    val workflow: String = workflow.also { require(it in setOf("reconstruct", "repair", "patch", "web")) }
    val protectedRoots: List<Path> = protectedRoots.map { it.toAbsolutePath().normalize() }.distinct().also {
        require(it.isNotEmpty()) { "usage recording requires protected project or output folders" }
    }
    override fun toString() = "BuiltinUsageContext(redacted)"
}

/** Frozen provider settings. Its key and base URL are never rendered or included in provenance. */
internal class BuiltinHarnessConfiguration(
    internal val baseUrl: String,
    internal val apiKey: String,
    val model: String,
    val reasoningEffort: String?,
) {
    override fun toString(): String = "BuiltinHarnessConfiguration(redacted)"
}

/**
 * Application-owned harness resolver.
 *
 * The built-in OpenAI-compatible model route is the default. ACP retains its bounded, strict JSON
 * provisioning through `ACP_CONFIG_FILE`; the legacy HTTP adapter remains an explicit compatibility
 * selection.
 */
object AcpHarnessFactory {
    fun fromEnvironment(environment: Map<String, String> = System.getenv()): AcpHarnessSelection {
        val selected = environment[ACP_HARNESS_ENVIRONMENT] ?: BUILTIN_HARNESS_NAME
        require(selected.isNotBlank()) { "$ACP_HARNESS_ENVIRONMENT must not be blank" }

        return when (selected) {
            BUILTIN_HARNESS_NAME -> builtinSelection(environment)
            ACP_HARNESS_NAME -> acpSelection(environment)
            LEGACY_OPENAI_HARNESS_NAME -> legacySelection(environment)
            else -> throw IllegalArgumentException(
                "unknown $ACP_HARNESS_ENVIRONMENT value " +
                    "(expected exactly $BUILTIN_HARNESS_NAME, $ACP_HARNESS_NAME or $LEGACY_OPENAI_HARNESS_NAME; " +
                    "direct is no longer supported)",
            )
        }
    }

    fun requireAcp(environment: Map<String, String> = System.getenv()): AcpProcessConfiguration {
        val selection = fromEnvironment(environment)
        require(selection.kind == AcpHarnessKind.ACP && selection.configuration != null) {
            "ACP harness required; remove $ACP_HARNESS_ENVIRONMENT or set it to $ACP_HARNESS_NAME"
        }
        return selection.configuration
    }

    private fun builtinSelection(environment: Map<String, String>): AcpHarnessSelection {
        require(!environment.containsKey("API_KEY")) {
            "API_KEY is not supported for the built-in harness; use API_KEY_FILE"
        }
        val baseUrl = requiredSetting(environment, "BASE_URL")
        val model = requiredSetting(environment, "MODEL")
        require(model.matches(BUILTIN_MODEL_ID)) { "MODEL must be a valid model identifier" }
        val reasoningEffort = environment["REASONING_EFFORT"]
        require(reasoningEffort == null || reasoningEffort in REASONING_EFFORTS) {
            "REASONING_EFFORT must be one of low, medium, high, xhigh or max"
        }
        val usageLabel = environment["API_USER_LABEL"]
        require(usageLabel == null || usageLabel.matches(Regex("[A-Za-z0-9][A-Za-z0-9_.-]{0,63}"))) {
            "API_USER_LABEL is invalid"
        }
        val requestedRunId = environment["API_RUN_ID"]
        require(requestedRunId == null || requestedRunId.matches(Regex("[A-Za-z0-9][A-Za-z0-9_.-]{0,127}"))) {
            "API_RUN_ID is invalid"
        }
        val configuration = BuiltinHarnessConfiguration(
            baseUrl = validateBaseUrl(baseUrl),
            apiKey = readApiKeyFile(requiredSetting(environment, "API_KEY_FILE")),
            model = model,
            reasoningEffort = reasoningEffort,
        )
        val limits = BuiltinLoopLimits(
            provider = ModelCallLimits(
                requestTimeout = Duration.ofMinutes(10),
                streamIdleTimeout = Duration.ofMinutes(10),
                overallTimeout = Duration.ofMinutes(20),
                maxOutputTokens = 128_000,
            ),
        )
        val configurationSha256 = sha256(
            listOf(
                "builtin-route-v1",
                configuration.baseUrl,
                configuration.model,
                configuration.reasoningEffort.orEmpty(),
                limits.toString(),
            )
                .joinToString("\u0000"),
        )
        val provenance = AcpHarnessProvenance(
            harness = BUILTIN_HARNESS_NAME,
            implementationId = BUILTIN_IMPLEMENTATION_ID,
            agentExecutionContractVersion = AGENT_EXECUTION_CONTRACT_VERSION,
            acpProtocolVersion = null,
            acpSdkVersion = null,
            configurationSha256 = configurationSha256,
            deprecated = false,
            model = configuration.model,
            reasoningEffort = configuration.reasoningEffort,
        )
        fun provider(context: BuiltinUsageContext?): ModelProvider = createBuiltinProvider(
            configuration,
            usageLabel,
            requestedRunId,
            context,
        )
        return AcpHarnessSelection(
            kind = AcpHarnessKind.BUILTIN,
            configuration = null,
            provenance = provenance,
            builtinConfiguration = configuration,
            builtinLimits = limits,
            usageLabel = usageLabel,
            repairHarnessProvider = { context ->
                BuiltinProductionHarness.createCapturedRepair(provider(context), limits, listOf(configuration.apiKey), provenance)
            },
        ) {
            context -> BuiltinProductionHarness.create(provider(context), limits, listOf(configuration.apiKey), provenance)
        }
    }

    /** Provider instrumentation belongs here so accounting can wrap or observe the adapter in one place. */
    private fun createBuiltinProvider(
        configuration: BuiltinHarnessConfiguration,
        usageLabel: String?,
        requestedRunId: String?,
        context: BuiltinUsageContext?,
    ): ModelProvider {
        val observer = usageLabel?.let { label ->
            val workflow = context ?: throw IllegalArgumentException(
                "API_USER_LABEL requires workflow and protected folder context",
            )
            modelUsageAccountingObserver(
                ModelUsageAccountingConfiguration(
                    defaultModelUsageAccountingPath(),
                    label,
                    workflow.workflow,
                    requestedRunId ?: UUID.randomUUID().toString(),
                    configuration.reasoningEffort ?: "default",
                    workflow.protectedRoots,
                ),
                configuration.model,
            )
        }
        return OpenAiCompatibleModelProvider(
            OpenAiCompatibleConfiguration(
                baseUrl = configuration.baseUrl,
                model = configuration.model,
                apiKey = configuration.apiKey,
                reasoningEffort = configuration.reasoningEffort,
            ),
            attemptObserver = observer,
        )
    }

    private fun acpSelection(environment: Map<String, String>): AcpHarnessSelection {
        val obsolete = OBSOLETE_ACP_ENVIRONMENT.firstOrNull(environment::containsKey)
        require(obsolete == null) {
            "$obsolete is obsolete; provision ACP through the bounded $ACP_CONFIG_FILE_ENVIRONMENT document"
        }
        val configuredPath = environment[ACP_CONFIG_FILE_ENVIRONMENT]
            ?: throw IllegalArgumentException(
                "$ACP_CONFIG_FILE_ENVIRONMENT is required when ACP is selected",
            )
        require(configuredPath.isNotBlank()) { "$ACP_CONFIG_FILE_ENVIRONMENT must not be blank" }
        val provisioned = AcpHarnessProvisioning.load(configuredPath, environment)
        val configuration = provisioned.configuration
        val provenance = AcpHarnessProvenance(
            harness = ACP_HARNESS_NAME,
            implementationId = configuration.implementationId,
            agentExecutionContractVersion = AGENT_EXECUTION_CONTRACT_VERSION,
            acpProtocolVersion = ACP_STABLE_PROTOCOL_VERSION,
            acpSdkVersion = ACP_KOTLIN_SDK_VERSION,
            configurationSha256 = provisioned.canonicalSha256,
            deprecated = false,
        )
        return AcpHarnessSelection(AcpHarnessKind.ACP, configuration, provenance) {
            _ -> AcpAgentHarness(configuration).bindFactoryProvenance(provenance)
        }
    }

    private fun legacySelection(environment: Map<String, String>): AcpHarnessSelection {
        val selectedEnvironment = LinkedHashMap<String, String>()
        LEGACY_OPENAI_ENVIRONMENT.forEach { name ->
            environment[name]?.let { selectedEnvironment[name] = it }
        }
        val frozenEnvironment = Collections.unmodifiableMap(selectedEnvironment)
        val provenance = AcpHarnessProvenance(
            harness = LEGACY_OPENAI_HARNESS_NAME,
            implementationId = "legacy-openai-compatible",
            agentExecutionContractVersion = AGENT_EXECUTION_CONTRACT_VERSION,
            acpProtocolVersion = null,
            acpSdkVersion = null,
            configurationSha256 = null,
            deprecated = true,
        )
        return AcpHarnessSelection(AcpHarnessKind.LEGACY_OPENAI, null, provenance,
            configurationValidation = { HttpOpenAiCompatibleRepairClient.validateEnvironment(frozenEnvironment) },
        ) {
            _ -> RepairClientAgentHarness(HttpOpenAiCompatibleRepairClient.fromEnvironment(frozenEnvironment))
        }
    }
}

private const val ACP_HARNESS_ENVIRONMENT = "ACP_HARNESS"
private const val ACP_CONFIG_FILE_ENVIRONMENT = "ACP_CONFIG_FILE"
private const val BUILTIN_HARNESS_NAME = "builtin"
private const val ACP_HARNESS_NAME = "acp"
private const val LEGACY_OPENAI_HARNESS_NAME = "legacy-openai"
private const val BUILTIN_IMPLEMENTATION_ID = "builtin-loop-v1"
private const val MODEL_PROVIDER_CONTRACT_VERSION = 1
private const val MAXIMUM_API_KEY_FILE_BYTES = 8 * 1024
private val BUILTIN_MODEL_ID = Regex("[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}")
private val REASONING_EFFORTS = setOf("low", "medium", "high", "xhigh", "max")
private val LEGACY_OPENAI_ENVIRONMENT = listOf("BASE_URL", "API_KEY", "MODEL", "REASONING_EFFORT")
private val OBSOLETE_ACP_ENVIRONMENT = listOf(
    "ACP_AGENT_EXECUTABLE",
    "ACP_AGENT_ARGS",
    "ACP_PERMISSION_MODE",
    "ACP_TIMEOUT_SECONDS",
)

private fun requiredSetting(environment: Map<String, String>, name: String): String =
    environment[name]?.takeIf(String::isNotBlank)
        ?: throw IllegalArgumentException("$name is required and must not be blank")

private fun validateBaseUrl(value: String): String {
    val uri = try { URI(value) } catch (_: Exception) {
        throw IllegalArgumentException("BASE_URL must be a valid HTTPS URL")
    }
    require(value == value.trim() && uri.scheme == "https" && !uri.host.isNullOrBlank() &&
        uri.userInfo == null && uri.query == null && uri.fragment == null &&
        (uri.port == -1 || uri.port in 1..65535)
    ) { "BASE_URL must be a valid HTTPS URL without credentials, query or fragment" }
    return uri.normalize().toASCIIString().trimEnd('/')
}

private fun readApiKeyFile(rawPath: String): String {
    val path = try { Path.of(rawPath) } catch (_: Exception) {
        throw IllegalArgumentException("API_KEY_FILE must be an absolute private regular file")
    }
    require(path.isAbsolute) { "API_KEY_FILE must be an absolute private regular file" }
    val normalized = path.normalize()
    val before = try { Files.readAttributes(normalized, java.nio.file.attribute.BasicFileAttributes::class.java, NOFOLLOW_LINKS) }
    catch (_: Exception) { throw IllegalArgumentException("API_KEY_FILE must be an absolute private regular file") }
    require(before.isRegularFile && !before.isSymbolicLink && before.size() in 1..MAXIMUM_API_KEY_FILE_BYTES.toLong() &&
        before.fileKey() != null
    ) { "API_KEY_FILE must be a regular file no larger than 8192 bytes" }
    val owner = try { Files.getOwner(normalized, NOFOLLOW_LINKS) } catch (_: Exception) {
        throw IllegalArgumentException("API_KEY_FILE ownership could not be verified")
    }
    val currentUser = try {
        val name = System.getProperty("user.name")?.takeIf(String::isNotBlank)
            ?: throw IllegalStateException()
        java.nio.file.FileSystems.getDefault().userPrincipalLookupService.lookupPrincipalByName(name)
    } catch (_: Exception) { throw IllegalArgumentException("API_KEY_FILE ownership could not be verified") }
    require(owner == currentUser) { "API_KEY_FILE must be owned by the current user" }
    val permissions = try { Files.getPosixFilePermissions(normalized, NOFOLLOW_LINKS) } catch (_: Exception) {
        throw IllegalArgumentException("API_KEY_FILE permissions could not be verified")
    }
    val nonPrivatePermissions = setOf(
        PosixFilePermission.GROUP_READ, PosixFilePermission.GROUP_WRITE, PosixFilePermission.GROUP_EXECUTE,
        PosixFilePermission.OTHERS_READ, PosixFilePermission.OTHERS_WRITE, PosixFilePermission.OTHERS_EXECUTE,
    )
    require(permissions.none { it in nonPrivatePermissions }) {
        "API_KEY_FILE must not grant group or other access"
    }
    val bytes = try {
        FileChannel.open(normalized, READ, NOFOLLOW_LINKS).use { channel ->
            val buffer = ByteBuffer.allocate(MAXIMUM_API_KEY_FILE_BYTES + 1)
            while (buffer.hasRemaining()) {
                val count = channel.read(buffer)
                if (count < 0) break
            }
            require(buffer.position() <= MAXIMUM_API_KEY_FILE_BYTES) {
                "API_KEY_FILE must be no larger than 8192 bytes"
            }
            buffer.array().copyOf(buffer.position())
        }
    } catch (failure: IllegalArgumentException) {
        throw failure
    } catch (_: Exception) {
        throw IllegalArgumentException("API_KEY_FILE could not be read safely")
    }
    val after = try {
        Files.readAttributes(normalized, java.nio.file.attribute.BasicFileAttributes::class.java, NOFOLLOW_LINKS)
    } catch (_: Exception) { throw IllegalArgumentException("API_KEY_FILE changed while being read") }
    val afterOwner = try { Files.getOwner(normalized, NOFOLLOW_LINKS) } catch (_: Exception) {
        throw IllegalArgumentException("API_KEY_FILE changed while being read")
    }
    val afterPermissions = try { Files.getPosixFilePermissions(normalized, NOFOLLOW_LINKS) } catch (_: Exception) {
        throw IllegalArgumentException("API_KEY_FILE changed while being read")
    }
    require(after.isRegularFile && !after.isSymbolicLink && after.fileKey() == before.fileKey() &&
        after.size() == before.size() && after.lastModifiedTime() == before.lastModifiedTime() &&
        afterOwner == owner && afterPermissions == permissions
    ) { "API_KEY_FILE changed while being read" }
    val key = try {
        StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString().trimEnd('\r', '\n')
    } catch (_: Exception) { throw IllegalArgumentException("API_KEY_FILE must contain a valid API key") }
    require(key.isNotBlank() && key.length <= MAXIMUM_API_KEY_FILE_BYTES && key.all { it.code in 33..126 }) {
        "API_KEY_FILE must contain a valid API key"
    }
    // The run refuses keys it cannot tell apart from its own records; say so before any work starts.
    try { admitBuiltinSecrets(listOf(key)) } catch (_: IllegalArgumentException) {
        throw IllegalArgumentException("API_KEY_FILE holds a key that cannot be hidden safely in run records; " +
            "use a key of $MINIMUM_BUILTIN_SECRET_LENGTH to $MAXIMUM_BUILTIN_SECRET_LENGTH characters that is not a number or a common word")
    }
    return key
}

private fun sha256(value: String): String = MessageDigest.getInstance("SHA-256")
    .digest(value.toByteArray(StandardCharsets.UTF_8)).joinToString("") { "%02x".format(it) }
