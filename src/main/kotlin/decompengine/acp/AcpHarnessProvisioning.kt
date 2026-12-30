package decompengine.acp

import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.nio.file.InvalidPathException
import java.nio.file.Path
import java.security.MessageDigest

internal data class ProvisionedAcpSandbox(
    val configuration: AcpLinuxSandboxConfiguration,
    val canonicalSha256: String,
)

/** Strict, bounded parsing of the operator-owned sandbox document. No agent process is configured here. */
internal object AcpHarnessProvisioning {
    /**
     * Reads only the operator-owned containment configuration. Validation providers share the
     * audited Linux boundary, but must not resolve agent secrets or create an agent transport.
     * This returns policy data; [LinuxBubblewrapBoundary.prepare] still authenticates authority.
     */
    fun parseSandboxConfiguration(bytes: ByteArray): ProvisionedAcpSandbox {
        require(bytes.size in 1..MAXIMUM_ACP_CONFIG_BYTES) { "ACP containment configuration exceeds its byte bound" }
        val text = StandardCharsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes)).toString()
        val root = BoundedProvisioningJsonParser(text).parse().requireObject("ACP configuration")
        root.requireExactKeys(ROOT_KEYS, "ACP configuration")
        require(root.requiredInt("schemaVersion", 1..Int.MAX_VALUE, "ACP configuration") == CONFIG_SCHEMA_VERSION) {
            "unsupported ACP containment configuration schemaVersion"
        }
        val executable = root.requiredObject("agent", "ACP configuration")
            .requiredPath("executable", "ACP agent configuration")
        return ProvisionedAcpSandbox(
            parseSandbox(root.requiredObject("sandbox", "ACP configuration"), executable),
            sha256(root.canonicalJson().toByteArray(StandardCharsets.UTF_8)),
        )
    }

    private fun parseSandbox(
        value: ProvisioningJsonObject,
        agentExecutable: Path,
    ): AcpLinuxSandboxConfiguration {
        value.requireExactKeys(SANDBOX_KEYS, "ACP sandbox configuration")
        val launcherMounts = parseMounts(value.requiredArray(
            "launcherRuntimeMounts",
            MAXIMUM_SANDBOX_MOUNTS,
            "ACP sandbox configuration",
        ), "launcher")
        val agentMounts = parseMounts(value.requiredArray(
            "agentRuntimeMounts",
            MAXIMUM_SANDBOX_MOUNTS,
            "ACP sandbox configuration",
        ), "agent")
        // The static policy owns at most MAXIMUM_SANDBOX_MOUNTS entries. The outer launch's
        // separately authenticated agent executable is the one additional mount accepted by the
        // boundary, matching AcpLinuxSandboxConfiguration and buildBubblewrapCommand.
        require(launcherMounts.size + agentMounts.size <= MAXIMUM_SANDBOX_MOUNTS) {
            "combined ACP runtime mounts exceed the authenticated count limit"
        }
        require((launcherMounts + agentMounts).none { mount ->
            mount.destination == agentExecutable ||
                mount.destination.startsWith(agentExecutable) ||
                agentExecutable.startsWith(mount.destination)
        }) { "ACP runtime mount destinations must not overlap the agent executable" }
        val resources = value.requiredObject("agentResourceLimits", "ACP sandbox configuration")
        resources.requireExactKeys(RESOURCE_LIMIT_KEYS, "ACP agent resource limits")
        val closure = value.requiredObject("runtimeClosureLimits", "ACP sandbox configuration")
        closure.requireExactKeys(CLOSURE_LIMIT_KEYS, "ACP runtime closure limits")
        return AcpLinuxSandboxConfiguration(
            bubblewrapExecutable = value.requiredPath("bubblewrapExecutable", "ACP sandbox configuration"),
            resourceLimiterExecutable = value.requiredPath("resourceLimiterExecutable", "ACP sandbox configuration"),
            scopeSupervisorExecutable = value.requiredPath("scopeSupervisorExecutable", "ACP sandbox configuration"),
            scopeInspectorExecutable = value.requiredPath("scopeInspectorExecutable", "ACP sandbox configuration"),
            environmentFdOpenerExecutable = value.requiredPath("environmentFdOpenerExecutable", "ACP sandbox configuration"),
            sandboxGateHelperExecutable = value.requiredPath("sandboxGateHelperExecutable", "ACP sandbox configuration"),
            launcherRuntimeMounts = launcherMounts,
            agentRuntimeMounts = agentMounts,
            systemdUserRuntimeDirectory = value.requiredPath("systemdUserRuntimeDirectory", "ACP sandbox configuration"),
            agentWorkingDirectory = value.requiredPath("agentWorkingDirectory", "ACP sandbox configuration"),
            agentResourceLimits = AcpSandboxResourceLimits(
                maximumProcesses = resources.requiredInt(
                    "maximumProcesses", 6..MAXIMUM_CONFIGURED_PROCESSES, "ACP agent resource limits",
                ),
                maximumOpenFiles = resources.requiredInt(
                    "maximumOpenFiles", 16..MAXIMUM_CONFIGURED_OPEN_FILES, "ACP agent resource limits",
                ),
                maximumFileBytes = resources.requiredLong(
                    "maximumFileBytes", 1L..MAXIMUM_CONFIGURED_FILE_BYTES, "ACP agent resource limits",
                ),
                maximumAddressSpaceBytes = resources.requiredLong(
                    "maximumAddressSpaceBytes",
                    MINIMUM_CONFIGURED_ADDRESS_SPACE_BYTES..MAXIMUM_CONFIGURED_ADDRESS_SPACE_BYTES,
                    "ACP agent resource limits",
                ),
                maximumCpuSeconds = resources.requiredInt(
                    "maximumCpuSeconds", 1..MAXIMUM_CONFIGURED_CPU_SECONDS, "ACP agent resource limits",
                ),
            ),
            runtimeClosureLimits = AcpRuntimeClosureLimits(
                maximumEntries = closure.requiredInt(
                    "maximumEntries", 1..MAXIMUM_CONFIGURED_CLOSURE_ENTRIES, "ACP runtime closure limits",
                ),
                maximumUserOwnedFileBytes = closure.requiredLong(
                    "maximumUserOwnedFileBytes",
                    1L..MAXIMUM_CONFIGURED_CLOSURE_BYTES,
                    "ACP runtime closure limits",
                ),
                maximumDepth = closure.requiredInt(
                    "maximumDepth", 1..MAXIMUM_CONFIGURED_CLOSURE_DEPTH, "ACP runtime closure limits",
                ),
            ),
            expectedBubblewrapSha256 = value.requiredSha256("expectedBubblewrapSha256", "ACP sandbox configuration"),
            expectedResourceLimiterSha256 = value.requiredSha256(
                "expectedResourceLimiterSha256", "ACP sandbox configuration",
            ),
            expectedScopeSupervisorSha256 = value.requiredSha256(
                "expectedScopeSupervisorSha256", "ACP sandbox configuration",
            ),
            expectedScopeInspectorSha256 = value.requiredSha256(
                "expectedScopeInspectorSha256", "ACP sandbox configuration",
            ),
            expectedEnvironmentFdOpenerSha256 = value.requiredSha256(
                "expectedEnvironmentFdOpenerSha256", "ACP sandbox configuration",
            ),
            expectedSandboxGateHelperSha256 = value.requiredSha256(
                "expectedSandboxGateHelperSha256", "ACP sandbox configuration",
            ),
            expectedSandboxGateHelperManifestSha256 = value.requiredSha256(
                "expectedSandboxGateHelperManifestSha256", "ACP sandbox configuration",
            ),
        )
    }

    private fun parseMounts(
        values: List<ProvisioningJsonValue>,
        group: String,
    ): List<AcpSandboxReadOnlyMount> = values.mapIndexed { index, value ->
        val mount = value.requireObject("ACP $group runtime mount $index")
        mount.requireExactKeys(MOUNT_KEYS, "ACP $group runtime mount $index")
        val source = mount.requiredPath("source", "ACP $group runtime mount $index")
        val destination = mount.requiredPath("destination", "ACP $group runtime mount $index")
        val expectedManifestSha256 = mount.requiredSha256("expectedManifestSha256", "ACP $group runtime mount $index")
        // The mount policy decides exactly as before. Its own message names the refused path, which is document
        // content here, so this boundary reports the entry and the fixed rule only and attaches nothing.
        try {
            AcpSandboxReadOnlyMount(source, destination, expectedManifestSha256)
        } catch (refusal: AcpSandboxMountRefusal) {
            throw IllegalArgumentException("ACP $group runtime mount $index: ${refusal.rule}")
        } catch (_: IllegalArgumentException) {
            throw IllegalArgumentException("ACP $group runtime mount $index is not an admissible sandbox mount")
        }
    }
}

private sealed interface ProvisioningJsonValue {
    fun canonicalJson(): String = buildString { appendCanonical(this@ProvisioningJsonValue) }
}

private data class ProvisioningJsonObject(val values: Map<String, ProvisioningJsonValue>) : ProvisioningJsonValue
private data class ProvisioningJsonArray(val values: List<ProvisioningJsonValue>) : ProvisioningJsonValue
private data class ProvisioningJsonString(val value: String) : ProvisioningJsonValue
private data class ProvisioningJsonNumber(val token: String) : ProvisioningJsonValue
private data class ProvisioningJsonBoolean(val value: Boolean) : ProvisioningJsonValue
private data object ProvisioningJsonNull : ProvisioningJsonValue

/** Small strict parser: duplicate names, excess depth/nodes, malformed Unicode, and trailing data fail. */
private class BoundedProvisioningJsonParser(private val source: String) {
    private var position = 0
    private var nodes = 0

    fun parse(): ProvisioningJsonValue {
        skipWhitespace()
        val result = parseValue(0)
        skipWhitespace()
        require(position == source.length) { "ACP configuration has trailing JSON data" }
        return result
    }

    private fun parseValue(depth: Int): ProvisioningJsonValue {
        require(depth <= MAXIMUM_CONFIG_JSON_DEPTH) { "ACP configuration exceeds the JSON depth limit" }
        nodes++
        require(nodes <= MAXIMUM_CONFIG_JSON_NODES) { "ACP configuration exceeds the JSON node limit" }
        require(position < source.length) { "ACP configuration JSON ended unexpectedly" }
        return when (source[position]) {
            '{' -> parseObject(depth)
            '[' -> parseArray(depth)
            '"' -> ProvisioningJsonString(parseString())
            't' -> parseLiteral("true", ProvisioningJsonBoolean(true))
            'f' -> parseLiteral("false", ProvisioningJsonBoolean(false))
            'n' -> parseLiteral("null", ProvisioningJsonNull)
            '-', in '0'..'9' -> ProvisioningJsonNumber(parseNumber())
            else -> throw IllegalArgumentException("ACP configuration contains invalid JSON at byte-character $position")
        }
    }

    private fun parseObject(depth: Int): ProvisioningJsonObject {
        position++
        skipWhitespace()
        val values = LinkedHashMap<String, ProvisioningJsonValue>()
        if (consume('}')) return ProvisioningJsonObject(values)
        while (true) {
            require(position < source.length && source[position] == '"') {
                "ACP configuration object key must be a string"
            }
            val name = parseString()
            require(name !in values) { "ACP configuration contains a duplicate JSON key" }
            skipWhitespace()
            require(consume(':')) { "ACP configuration object key is missing ':'" }
            skipWhitespace()
            values[name] = parseValue(depth + 1)
            skipWhitespace()
            if (consume('}')) break
            require(consume(',')) { "ACP configuration object is missing ','" }
            skipWhitespace()
        }
        return ProvisioningJsonObject(values)
    }

    private fun parseArray(depth: Int): ProvisioningJsonArray {
        position++
        skipWhitespace()
        val values = ArrayList<ProvisioningJsonValue>()
        if (consume(']')) return ProvisioningJsonArray(values)
        while (true) {
            values += parseValue(depth + 1)
            skipWhitespace()
            if (consume(']')) break
            require(consume(',')) { "ACP configuration array is missing ','" }
            skipWhitespace()
        }
        return ProvisioningJsonArray(values)
    }

    private fun parseString(): String {
        require(consume('"')) { "ACP configuration string is missing its opening quote" }
        val result = StringBuilder()
        while (position < source.length) {
            when (val character = source[position++]) {
                '"' -> {
                    require(utf8Length(result.toString()) <= MAXIMUM_CONFIG_STRING_BYTES) {
                        "ACP configuration string exceeds the byte limit"
                    }
                    return result.toString()
                }
                '\\' -> appendEscape(result)
                else -> {
                    require(character.code >= 0x20) { "ACP configuration string contains a control character" }
                    when {
                        Character.isHighSurrogate(character) -> {
                            require(position < source.length && Character.isLowSurrogate(source[position])) {
                                "ACP configuration string contains malformed Unicode"
                            }
                            result.append(character).append(source[position++])
                        }
                        Character.isLowSurrogate(character) -> throw IllegalArgumentException(
                            "ACP configuration string contains malformed Unicode",
                        )
                        else -> result.append(character)
                    }
                }
            }
            require(result.length <= MAXIMUM_CONFIG_STRING_CHARACTERS) {
                "ACP configuration string exceeds the character limit"
            }
        }
        throw IllegalArgumentException("ACP configuration string is unterminated")
    }

    private fun appendEscape(result: StringBuilder) {
        require(position < source.length) { "ACP configuration JSON escape is incomplete" }
        when (val escaped = source[position++]) {
            '"', '\\', '/' -> result.append(escaped)
            'b' -> result.append('\b')
            'f' -> result.append('\u000c')
            'n' -> result.append('\n')
            'r' -> result.append('\r')
            't' -> result.append('\t')
            'u' -> {
                val first = readUnicodeEscape()
                when {
                    Character.isHighSurrogate(first) -> {
                        require(position + 1 < source.length && source[position] == '\\' && source[position + 1] == 'u') {
                            "ACP configuration string contains an unpaired high surrogate"
                        }
                        position += 2
                        val second = readUnicodeEscape()
                        require(Character.isLowSurrogate(second)) {
                            "ACP configuration string contains an unpaired high surrogate"
                        }
                        result.append(first).append(second)
                    }
                    Character.isLowSurrogate(first) -> throw IllegalArgumentException(
                        "ACP configuration string contains an unpaired low surrogate",
                    )
                    else -> result.append(first)
                }
            }
            else -> throw IllegalArgumentException("ACP configuration contains invalid JSON escape: \\$escaped")
        }
    }

    private fun readUnicodeEscape(): Char {
        require(position + 4 <= source.length) { "ACP configuration Unicode escape is incomplete" }
        var value = 0
        repeat(4) {
            val digit = when (val character = source[position++]) {
                in '0'..'9' -> character.code - '0'.code
                in 'a'..'f' -> character.code - 'a'.code + 10
                in 'A'..'F' -> character.code - 'A'.code + 10
                else -> throw IllegalArgumentException("ACP configuration Unicode escape is malformed")
            }
            value = value * 16 + digit
        }
        return value.toChar()
    }

    private fun parseNumber(): String {
        val start = position
        consume('-')
        require(position < source.length) { "ACP configuration number is incomplete" }
        if (consume('0')) {
            require(position >= source.length || source[position] !in '0'..'9') {
                "ACP configuration number has a leading zero"
            }
        } else {
            require(position < source.length && source[position] in '1'..'9') {
                "ACP configuration number is malformed"
            }
            while (position < source.length && source[position] in '0'..'9') position++
        }
        if (consume('.')) {
            require(position < source.length && source[position] in '0'..'9') {
                "ACP configuration fraction is malformed"
            }
            while (position < source.length && source[position] in '0'..'9') position++
        }
        if (position < source.length && source[position] in setOf('e', 'E')) {
            position++
            if (position < source.length && source[position] in setOf('+', '-')) position++
            require(position < source.length && source[position] in '0'..'9') {
                "ACP configuration exponent is malformed"
            }
            while (position < source.length && source[position] in '0'..'9') position++
        }
        return source.substring(start, position)
    }

    private fun <T : ProvisioningJsonValue> parseLiteral(token: String, value: T): T {
        require(source.regionMatches(position, token, 0, token.length)) {
            "ACP configuration contains malformed JSON literal"
        }
        position += token.length
        return value
    }

    private fun skipWhitespace() {
        while (position < source.length && source[position] in JSON_WHITESPACE) position++
    }

    private fun consume(expected: Char): Boolean {
        if (position >= source.length || source[position] != expected) return false
        position++
        return true
    }
}

private fun ProvisioningJsonValue.requireObject(label: String): ProvisioningJsonObject =
    this as? ProvisioningJsonObject ?: throw IllegalArgumentException("$label must be a JSON object")

private fun ProvisioningJsonValue.requireString(label: String, maximumBytes: Int): String {
    val value = (this as? ProvisioningJsonString)?.value
        ?: throw IllegalArgumentException("$label must be a JSON string")
    require(utf8Length(value) <= maximumBytes.toLong()) { "$label exceeds the $maximumBytes-byte limit" }
    return value
}

private fun ProvisioningJsonObject.requireExactKeys(expected: Set<String>, label: String) {
    val missing = expected - values.keys
    require(missing.isEmpty()) { "$label is missing required field ${missing.sorted().first()}" }
    val unknown = values.keys - expected
    require(unknown.isEmpty()) { "$label contains an unknown field" }
}

private fun ProvisioningJsonObject.requiredValue(name: String, label: String): ProvisioningJsonValue =
    values[name] ?: throw IllegalArgumentException("$label is missing required field $name")

private fun ProvisioningJsonObject.requiredObject(name: String, label: String): ProvisioningJsonObject =
    requiredValue(name, label).requireObject("$label.$name")

private fun ProvisioningJsonObject.requiredArray(
    name: String,
    maximumEntries: Int,
    label: String,
): List<ProvisioningJsonValue> {
    val array = requiredValue(name, label) as? ProvisioningJsonArray
        ?: throw IllegalArgumentException("$label.$name must be a JSON array")
    require(array.values.size <= maximumEntries) {
        "$label.$name exceeds the $maximumEntries-entry limit"
    }
    return array.values
}

private fun ProvisioningJsonObject.requiredString(
    name: String,
    maximumBytes: Int,
    label: String,
): String = requiredValue(name, label).requireString("$label.$name", maximumBytes)

private fun ProvisioningJsonObject.requiredInt(
    name: String,
    range: IntRange,
    label: String,
): Int {
    val value = requiredLong(name, range.first.toLong()..range.last.toLong(), label)
    return value.toInt()
}

private fun ProvisioningJsonObject.requiredLong(
    name: String,
    range: LongRange,
    label: String,
): Long {
    val token = (requiredValue(name, label) as? ProvisioningJsonNumber)?.token
        ?: throw IllegalArgumentException("$label.$name must be a JSON integer")
    require('.' !in token && 'e' !in token.lowercase()) { "$label.$name must be a JSON integer" }
    val value = token.toLongOrNull() ?: throw IllegalArgumentException("$label.$name is outside the integer range")
    require(value in range) { "$label.$name must be in ${range.first}..${range.last}" }
    return value
}

private fun ProvisioningJsonObject.requiredPath(name: String, label: String): Path {
    val text = requiredString(name, MAXIMUM_SANDBOX_PATH_BYTES.toInt(), label)
    val path = try {
        Path.of(text)
    } catch (_: InvalidPathException) {
        // The platform failure repeats the whole input, so it is not kept as a cause.
        throw IllegalArgumentException("$label.$name is not a valid path")
    }
    require(path.isAbsolute && path == path.normalize()) { "$label.$name must be an absolute normalized path" }
    return path
}

private fun ProvisioningJsonObject.requiredSha256(name: String, label: String): String {
    val digest = requiredString(name, 64, label)
    require(digest.matches(Regex("[0-9a-f]{64}"))) { "$label.$name must be lowercase SHA-256" }
    return digest
}

private fun StringBuilder.appendCanonical(value: ProvisioningJsonValue) {
    when (value) {
        is ProvisioningJsonObject -> {
            append('{')
            value.values.toSortedMap().entries.forEachIndexed { index, (name, child) ->
                if (index > 0) append(',')
                appendCanonicalString(name)
                append(':')
                appendCanonical(child)
            }
            append('}')
        }
        is ProvisioningJsonArray -> {
            append('[')
            value.values.forEachIndexed { index, child ->
                if (index > 0) append(',')
                appendCanonical(child)
            }
            append(']')
        }
        is ProvisioningJsonString -> appendCanonicalString(value.value)
        is ProvisioningJsonNumber -> append(value.token)
        is ProvisioningJsonBoolean -> append(if (value.value) "true" else "false")
        ProvisioningJsonNull -> append("null")
    }
}

private fun StringBuilder.appendCanonicalString(value: String) {
    append('"')
    value.forEach { character ->
        when (character) {
            '"' -> append("\\\"")
            '\\' -> append("\\\\")
            '\b' -> append("\\b")
            '\u000c' -> append("\\f")
            '\n' -> append("\\n")
            '\r' -> append("\\r")
            '\t' -> append("\\t")
            else -> if (character.code < 0x20) {
                append("\\u").append(character.code.toString(16).padStart(4, '0'))
            } else append(character)
        }
    }
    append('"')
}

private fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256")
    .digest(bytes)
    .joinToString("") { "%02x".format(it) }

private const val CONFIG_SCHEMA_VERSION = 2
private const val MAXIMUM_ACP_CONFIG_BYTES = 4 * 1024 * 1024
private const val MAXIMUM_CONFIG_JSON_DEPTH = 16
private const val MAXIMUM_CONFIG_JSON_NODES = 16_384
private const val MAXIMUM_CONFIG_STRING_BYTES = 1024 * 1024
private const val MAXIMUM_CONFIG_STRING_CHARACTERS = 1024 * 1024
private const val MAXIMUM_CONFIGURED_PROCESSES = 32
private const val MAXIMUM_CONFIGURED_OPEN_FILES = 256
private const val MAXIMUM_CONFIGURED_FILE_BYTES = 64L * 1024 * 1024
private const val MINIMUM_CONFIGURED_ADDRESS_SPACE_BYTES = 64L * 1024 * 1024
private const val MAXIMUM_CONFIGURED_ADDRESS_SPACE_BYTES = 2L * 1024 * 1024 * 1024
private const val MAXIMUM_CONFIGURED_CPU_SECONDS = 120
private const val MAXIMUM_CONFIGURED_CLOSURE_ENTRIES = 100_000
private const val MAXIMUM_CONFIGURED_CLOSURE_BYTES = 2L * 1024 * 1024 * 1024
private const val MAXIMUM_CONFIGURED_CLOSURE_DEPTH = 64

private val JSON_WHITESPACE = setOf(' ', '\t', '\r', '\n')
private val ROOT_KEYS = setOf("schemaVersion", "implementationId", "agent", "session", "sandbox")
private val MOUNT_KEYS = setOf("source", "destination", "expectedManifestSha256")
private val RESOURCE_LIMIT_KEYS = setOf(
    "maximumProcesses",
    "maximumOpenFiles",
    "maximumFileBytes",
    "maximumAddressSpaceBytes",
    "maximumCpuSeconds",
)
private val CLOSURE_LIMIT_KEYS = setOf("maximumEntries", "maximumUserOwnedFileBytes", "maximumDepth")
private val SANDBOX_KEYS = setOf(
    "bubblewrapExecutable",
    "resourceLimiterExecutable",
    "scopeSupervisorExecutable",
    "scopeInspectorExecutable",
    "environmentFdOpenerExecutable",
    "sandboxGateHelperExecutable",
    "systemdUserRuntimeDirectory",
    "agentWorkingDirectory",
    "launcherRuntimeMounts",
    "agentRuntimeMounts",
    "agentResourceLimits",
    "runtimeClosureLimits",
    "expectedBubblewrapSha256",
    "expectedResourceLimiterSha256",
    "expectedScopeSupervisorSha256",
    "expectedScopeInspectorSha256",
    "expectedEnvironmentFdOpenerSha256",
    "expectedSandboxGateHelperSha256",
    "expectedSandboxGateHelperManifestSha256",
)
