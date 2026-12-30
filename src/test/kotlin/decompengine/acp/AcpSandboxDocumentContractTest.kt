package decompengine.acp

import decompengine.oracle.core.OracleJson
import java.nio.charset.CharacterCodingException
import java.nio.charset.StandardCharsets
import java.nio.file.Path
import java.security.MessageDigest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Pins the sandbox document that generated-C validation reads through
 * `GeneratedCRepairRuntimeConfiguration`. The fixture has the exact shape and byte form that the
 * qualification writer installs as `sandbox.json`; every digest in it is synthetic.
 *
 * Operators keep such documents on disk, so the accepted input, its canonical form and its digest
 * must not change. The parser reads `agent.executable` and the whole `sandbox` object. It requires
 * the other root fields to be present but does not interpret them; they only enter the digest.
 */
class AcpSandboxDocumentContractTest {
    @Test
    fun `the installed document is accepted and yields every sandbox setting`() {
        val provisioned = AcpHarnessProvisioning.parseSandboxConfiguration(documentBytes())
        val sandbox = provisioned.configuration

        assertEquals(Path.of("/usr/bin/bwrap"), sandbox.bubblewrapExecutable)
        assertEquals(Path.of("/usr/bin/prlimit"), sandbox.resourceLimiterExecutable)
        assertEquals(Path.of("/usr/bin/systemd-run"), sandbox.scopeSupervisorExecutable)
        assertEquals(Path.of("/usr/bin/systemctl"), sandbox.scopeInspectorExecutable)
        assertEquals(Path.of("/usr/bin/bash"), sandbox.environmentFdOpenerExecutable)
        assertEquals(Path.of("/opt/decomp-generated-c-validation-ci/gate-helper"), sandbox.sandboxGateHelperExecutable)
        assertEquals(Path.of("/run/user/1001"), sandbox.systemdUserRuntimeDirectory)
        assertEquals(Path.of("/tmp"), sandbox.agentWorkingDirectory)
        assertEquals(emptyList<AcpSandboxReadOnlyMount>(), sandbox.launcherRuntimeMounts)
        assertEquals(emptyList<AcpSandboxReadOnlyMount>(), sandbox.agentRuntimeMounts)
        assertEquals(emptyList<AcpSandboxReadOnlyMount>(), sandbox.ninjaCompdbRuntimeMounts)
        assertEquals(emptyList<AcpSandboxReadOnlyMount>(), sandbox.validationRuntimeMounts)
        assertEquals(
            AcpSandboxResourceLimits(
                maximumProcesses = 32,
                maximumOpenFiles = 256,
                maximumFileBytes = 67_108_864,
                maximumAddressSpaceBytes = 2_147_483_648,
                maximumCpuSeconds = 120,
            ),
            sandbox.agentResourceLimits,
        )
        assertEquals(
            AcpRuntimeClosureLimits(
                maximumEntries = 100_000,
                maximumUserOwnedFileBytes = 2_147_483_648,
                maximumDepth = 64,
            ),
            sandbox.runtimeClosureLimits,
        )
        assertEquals("e2310730f3a7a99b2442f2fd053ee11a3d124a3ba0e95ee0474678448f1fbbcb", sandbox.expectedBubblewrapSha256)
        assertEquals("7c6248397660686c558e2e3a3c1aee1730faf693fd6c4550ff24da74a0aa5d56", sandbox.expectedResourceLimiterSha256)
        assertEquals("13f20257b486b738282c01cc8284fd96d226c038afe2e3baf3b56d0a3b107ccf", sandbox.expectedScopeSupervisorSha256)
        assertEquals("e0fa6fe75795a842253186b3f7271cb53f6c286364fad3a769f13ae966451517", sandbox.expectedScopeInspectorSha256)
        assertEquals("cf9cc7277db60aaff6c131d0ec279642e6e38ccf4defc961e8c76ed8149136e5", sandbox.expectedEnvironmentFdOpenerSha256)
        assertEquals("1a5f27ebe3982ad65d802b96ae790180d81586aa2693115eb58cd23413fce165", sandbox.expectedSandboxGateHelperSha256)
        assertEquals(
            "e6acd7136c6f8eeb2cfebd174a00ef2bf1c90859d0841e772ffe84d9885cd430",
            sandbox.expectedSandboxGateHelperManifestSha256,
        )
        assertEquals(DOCUMENT_CANONICAL_SHA256, provisioned.canonicalSha256)
    }

    @Test
    fun `the fixture has the byte form of the qualification writer and a pinned canonical form`() {
        val bytes = documentBytes()
        assertEquals(2480, bytes.size)
        assertEquals(DOCUMENT_FILE_SHA256, sha256(bytes))
        // The writer emits the strict canonical encoding, so re-encoding the fixture is the identity.
        assertContentEquals(bytes, OracleJson.canonicalBytes(OracleJson.parse(bytes)))

        // The digest covers the compact form with sorted names, which is checked in next to the fixture.
        val canonical = canonicalText()
        assertEquals(2100, canonical.length)
        assertFalse(canonical.any { it == ' ' || it == '\n' })
        assertEquals(DOCUMENT_CANONICAL_SHA256, sha256(canonical.toByteArray(StandardCharsets.UTF_8)))
        assertEquals(DOCUMENT_CANONICAL_SHA256, AcpHarnessProvisioning.parseSandboxConfiguration(bytes).canonicalSha256)
        // The compact form is itself an accepted document with the same identity.
        assertEquals(
            DOCUMENT_CANONICAL_SHA256,
            AcpHarnessProvisioning.parseSandboxConfiguration(canonical.toByteArray(StandardCharsets.UTF_8)).canonicalSha256,
        )
    }

    @Test
    fun `layout does not change the digest and content does`() {
        val reordered = """{"session":{"configOptions":[]},""" + "\r\n\t " +
            documentText().trim().removePrefix("{").replace(",\n  \"session\": {\n    \"configOptions\": []\n  }\n}", "\n}")
        assertNotEquals(documentText(), reordered)
        assertEquals(DOCUMENT_CANONICAL_SHA256, digestOf(reordered))
        assertEquals(DOCUMENT_CANONICAL_SHA256, digestOf(documentText().replace("\"/usr/bin/bwrap\"", "\"\\/usr\\u002fbin/bwr\\u0061p\"")))

        val changed = mapOf(
            "implementationId" to documentText().replace("generated-c-public-factory-qualification", "another-profile"),
            "agent.executable" to documentText().replace("\"/usr/bin/true\"", "\"/usr/bin/false\""),
            "agent.arguments" to documentText().replace("\"arguments\": []", "\"arguments\": [\"--flag\"]"),
            "session" to documentText().replace("\"configOptions\": []", "\"configOptions\": [], \"modelId\": null"),
            "sandbox limit" to documentText().replace("\"maximumProcesses\": 32", "\"maximumProcesses\": 31"),
            "sandbox digest" to documentText().replace("e2310730f3a7", "e2310730f3a8"),
        )
        val digests = changed.mapValues { (_, text) -> digestOf(text) }
        digests.forEach { (label, digest) -> assertNotEquals(DOCUMENT_CANONICAL_SHA256, digest, label) }
        assertEquals(changed.size, digests.values.toSet().size)
    }

    @Test
    fun `canonical form sorts names keeps number tokens and escapes only what JSON requires`() {
        // `session` is carried into the digest without interpretation, so it can hold every value kind.
        val session = """{ "b" : [1, 2.50, -0e1, 1E+2, true, false, null], "a" : "é\/\u0001😀\"\\\b\f\n\r\t", "A": {} }"""
        val expectedSession = "{\"A\":{},\"a\":\"é/\\u0001😀\\\"\\\\\\b\\f\\n\\r\\t\",\"b\":[1,2.50,-0e1,1E+2,true,false,null]}"
        val input = documentText().replace("{\n    \"configOptions\": []\n  }", session)
        assertTrue(input.contains(session))
        val expectedCanonical = canonicalText().replace("\"session\":{\"configOptions\":[]}", "\"session\":$expectedSession")
        assertTrue(expectedCanonical.contains(expectedSession))

        val digest = digestOf(input)
        assertEquals(sha256(expectedCanonical.toByteArray(StandardCharsets.UTF_8)), digest)
        assertNotEquals(DOCUMENT_CANONICAL_SHA256, digest)
    }

    @Test
    fun `only the agent executable and the sandbox object are interpreted`() {
        val minimalAgent = withAgent("""{"executable": "/usr/bin/true"}""")
        val unknownAgentField = withAgent("""{"executable": "/usr/bin/true", "futureField": [1, {"nested": null}]}""")
        val untypedRest = documentText()
            .replace("\"generated-c-public-factory-qualification\"", "17")
            .replace("{\n    \"configOptions\": []\n  }", "null")

        val expected = AcpHarnessProvisioning.parseSandboxConfiguration(documentBytes()).configuration
        listOf(minimalAgent, unknownAgentField, untypedRest).forEach { text ->
            val accepted = AcpHarnessProvisioning.parseSandboxConfiguration(text.toByteArray(StandardCharsets.UTF_8))
            assertNotEquals(DOCUMENT_CANONICAL_SHA256, accepted.canonicalSha256)
            assertEquals(expected.bubblewrapExecutable, accepted.configuration.bubblewrapExecutable)
            assertEquals(expected.agentResourceLimits, accepted.configuration.agentResourceLimits)
            assertEquals(expected.expectedSandboxGateHelperSha256, accepted.configuration.expectedSandboxGateHelperSha256)
        }
    }

    @Test
    fun `runtime mounts are parsed in order with their pinned manifests`() {
        val launcher = """[{"source":"/usr/lib/liblauncher.so","destination":"/runtime/launcher/liblauncher.so","expectedManifestSha256":"${"2".repeat(64)}"}]"""
        val agent = """[
            {"source":"/opt/decomp/runtime-a","destination":"/runtime/a","expectedManifestSha256":"${"3".repeat(64)}"},
            {"destination":"/runtime/b","expectedManifestSha256":"${"4".repeat(64)}","source":"/opt/decomp/runtime-b"}
        ]"""
        val sandbox = AcpHarnessProvisioning.parseSandboxConfiguration(
            withMounts(launcher = launcher, agent = agent).toByteArray(StandardCharsets.UTF_8),
        ).configuration

        val launcherMount = sandbox.launcherRuntimeMounts.single()
        assertEquals(Path.of("/usr/lib/liblauncher.so"), launcherMount.source)
        assertEquals(Path.of("/runtime/launcher/liblauncher.so"), launcherMount.destination)
        assertEquals("2".repeat(64), launcherMount.expectedManifestSha256)
        assertEquals(listOf(Path.of("/opt/decomp/runtime-a"), Path.of("/opt/decomp/runtime-b")), sandbox.agentRuntimeMounts.map { it.source })
        assertEquals(listOf(Path.of("/runtime/a"), Path.of("/runtime/b")), sandbox.agentRuntimeMounts.map { it.destination })
        assertEquals(listOf("3".repeat(64), "4".repeat(64)), sandbox.agentRuntimeMounts.map { it.expectedManifestSha256 })
    }

    @Test
    fun `unknown fields are rejected at every interpreted level without naming them`() {
        val marker = "privateUnknownFieldName"
        val mount = """{"source":"/opt/decomp/runtime-a","destination":"/runtime/a","expectedManifestSha256":"${"3".repeat(64)}","$marker":1}"""
        val cases = mapOf(
            "ACP configuration contains an unknown field" to
                documentText().replace("\"schemaVersion\": 2,", "\"schemaVersion\": 2,\n  \"$marker\": true,"),
            "ACP sandbox configuration contains an unknown field" to
                documentText().replace("\"agentWorkingDirectory\": \"/tmp\",", "\"agentWorkingDirectory\": \"/tmp\", \"$marker\": 1,"),
            "ACP agent resource limits contains an unknown field" to
                documentText().replace("\"maximumCpuSeconds\": 120,", "\"maximumCpuSeconds\": 120, \"$marker\": 1,"),
            "ACP runtime closure limits contains an unknown field" to
                documentText().replace("\"maximumDepth\": 64,", "\"maximumDepth\": 64, \"$marker\": 1,"),
            "ACP launcher runtime mount 0 contains an unknown field" to withMounts(launcher = "[$mount]"),
            "ACP agent runtime mount 0 contains an unknown field" to withMounts(agent = "[$mount]"),
        )
        cases.forEach { (expected, text) ->
            assertTrue(text.contains(marker), expected)
            val failure = rejected(text)
            assertEquals(expected, failure.message)
            assertNull(failure.cause)
        }
    }

    @Test
    fun `every required field is required by name`() {
        val rootFields = listOf("agent", "implementationId", "sandbox", "schemaVersion", "session")
        rootFields.forEach { field ->
            assertEquals(
                "ACP configuration is missing required field $field",
                rejected(withoutField(documentText(), indentation = 2, field = field)).message,
                field,
            )
        }

        assertEquals(
            "ACP agent configuration is missing required field executable",
            rejected(documentText().replace("    \"executable\": \"/usr/bin/true\",\n", "")).message,
        )
        assertEquals(
            "ACP agent configuration is missing required field executable",
            rejected(withAgent("{}")).message,
        )

        val sandboxFields = listOf(
            "agentResourceLimits", "agentRuntimeMounts", "agentWorkingDirectory", "bubblewrapExecutable",
            "environmentFdOpenerExecutable", "expectedBubblewrapSha256", "expectedEnvironmentFdOpenerSha256",
            "expectedResourceLimiterSha256", "expectedSandboxGateHelperManifestSha256", "expectedSandboxGateHelperSha256",
            "expectedScopeInspectorSha256", "expectedScopeSupervisorSha256", "launcherRuntimeMounts",
            "resourceLimiterExecutable", "runtimeClosureLimits", "sandboxGateHelperExecutable", "scopeInspectorExecutable",
            "scopeSupervisorExecutable", "systemdUserRuntimeDirectory",
        )
        assertEquals(19, sandboxFields.size)
        sandboxFields.forEach { field ->
            assertEquals(
                "ACP sandbox configuration is missing required field $field",
                rejected(withoutField(documentText(), indentation = 4, field = field)).message,
                field,
            )
        }

        listOf("maximumAddressSpaceBytes", "maximumCpuSeconds", "maximumFileBytes", "maximumOpenFiles", "maximumProcesses")
            .forEach { field ->
                assertEquals(
                    "ACP agent resource limits is missing required field $field",
                    rejected(withoutField(documentText(), indentation = 6, field = field)).message,
                    field,
                )
            }
        listOf("maximumDepth", "maximumEntries", "maximumUserOwnedFileBytes").forEach { field ->
            assertEquals(
                "ACP runtime closure limits is missing required field $field",
                rejected(withoutField(documentText(), indentation = 6, field = field)).message,
                field,
            )
        }

        val mountFields = mapOf(
            "source" to "\"source\":\"/opt/decomp/runtime-a\"",
            "destination" to "\"destination\":\"/runtime/a\"",
            "expectedManifestSha256" to "\"expectedManifestSha256\":\"${"3".repeat(64)}\"",
        )
        mountFields.keys.forEach { missing ->
            val mount = mountFields.filterKeys { it != missing }.values.joinToString(",", "{", "}")
            assertEquals(
                "ACP agent runtime mount 0 is missing required field $missing",
                rejected(withMounts(agent = "[$mount]")).message,
                missing,
            )
        }
    }

    @Test
    fun `wrong types versions and values are rejected`() {
        val cases = listOf(
            documentText().replace("\"schemaVersion\": 2", "\"schemaVersion\": \"2\"") to
                "ACP configuration.schemaVersion must be a JSON integer",
            documentText().replace("\"schemaVersion\": 2", "\"schemaVersion\": 2.0") to
                "ACP configuration.schemaVersion must be a JSON integer",
            documentText().replace("\"schemaVersion\": 2", "\"schemaVersion\": 0") to
                "ACP configuration.schemaVersion must be in 1..2147483647",
            documentText().replace("\"schemaVersion\": 2", "\"schemaVersion\": 1") to
                "unsupported ACP containment configuration schemaVersion",
            documentText().replace("\"schemaVersion\": 2", "\"schemaVersion\": 3") to
                "unsupported ACP containment configuration schemaVersion",
            "[${documentText()}]" to "ACP configuration must be a JSON object",
            withAgent("[]") to "ACP configuration.agent must be a JSON object",
            withAgent("""{"executable": 7}""") to "ACP agent configuration.executable must be a JSON string",
            withAgent("""{"executable": "usr/bin/true"}""") to
                "ACP agent configuration.executable must be an absolute normalized path",
            withAgent("""{"executable": "/usr/bin/../bin/true"}""") to
                "ACP agent configuration.executable must be an absolute normalized path",
            documentText().replace("\"bubblewrapExecutable\": \"/usr/bin/bwrap\"", "\"bubblewrapExecutable\": [\"/usr/bin/bwrap\"]") to
                "ACP sandbox configuration.bubblewrapExecutable must be a JSON string",
            documentText().replace("\"/usr/bin/prlimit\"", "\"prlimit\"") to
                "ACP sandbox configuration.resourceLimiterExecutable must be an absolute normalized path",
            documentText().replace("\"agentWorkingDirectory\": \"/tmp\"", "\"agentWorkingDirectory\": \"/var/tmp\"") to
                "the outer ACP agent must start in the private sandbox /tmp",
            documentText().replace("\"launcherRuntimeMounts\": []", "\"launcherRuntimeMounts\": {}") to
                "ACP sandbox configuration.launcherRuntimeMounts must be a JSON array",
            withMounts(agent = "[\"/opt/decomp/runtime-a\"]") to "ACP agent runtime mount 0 must be a JSON object",
            documentText().replace("\"maximumProcesses\": 32", "\"maximumProcesses\": \"32\"") to
                "ACP agent resource limits.maximumProcesses must be a JSON integer",
            documentText().replace("\"maximumProcesses\": 32", "\"maximumProcesses\": 3.2e1") to
                "ACP agent resource limits.maximumProcesses must be a JSON integer",
            documentText().replace("\"maximumProcesses\": 32", "\"maximumProcesses\": 33") to
                "ACP agent resource limits.maximumProcesses must be in 6..32",
            documentText().replace("\"maximumProcesses\": 32", "\"maximumProcesses\": 5") to
                "ACP agent resource limits.maximumProcesses must be in 6..32",
            documentText().replace("\"maximumOpenFiles\": 256", "\"maximumOpenFiles\": 257") to
                "ACP agent resource limits.maximumOpenFiles must be in 16..256",
            documentText().replace("\"maximumFileBytes\": 67108864", "\"maximumFileBytes\": 67108865") to
                "ACP agent resource limits.maximumFileBytes must be in 1..67108864",
            documentText().replace("\"maximumAddressSpaceBytes\": 2147483648", "\"maximumAddressSpaceBytes\": 2147483649") to
                "ACP agent resource limits.maximumAddressSpaceBytes must be in 67108864..2147483648",
            documentText().replace("\"maximumAddressSpaceBytes\": 2147483648", "\"maximumAddressSpaceBytes\": 99999999999999999999") to
                "ACP agent resource limits.maximumAddressSpaceBytes is outside the integer range",
            documentText().replace("\"maximumCpuSeconds\": 120", "\"maximumCpuSeconds\": 121") to
                "ACP agent resource limits.maximumCpuSeconds must be in 1..120",
            documentText().replace("\"maximumEntries\": 100000", "\"maximumEntries\": 100001") to
                "ACP runtime closure limits.maximumEntries must be in 1..100000",
            documentText().replace("\"maximumUserOwnedFileBytes\": 2147483648", "\"maximumUserOwnedFileBytes\": 0") to
                "ACP runtime closure limits.maximumUserOwnedFileBytes must be in 1..2147483648",
            documentText().replace("\"maximumDepth\": 64", "\"maximumDepth\": 65") to
                "ACP runtime closure limits.maximumDepth must be in 1..64",
            documentText().replace("e2310730f3a7", "E2310730F3A7") to
                "ACP sandbox configuration.expectedBubblewrapSha256 must be lowercase SHA-256",
            documentText().replace("\"1a5f27ebe3982ad65d802b96ae790180d81586aa2693115eb58cd23413fce165\"", "\"1a5f27eb\"") to
                "ACP sandbox configuration.expectedSandboxGateHelperSha256 must be lowercase SHA-256",
            documentText().replace("\"e6acd7136c6f8eeb2cfebd174a00ef2bf1c90859d0841e772ffe84d9885cd430\"", "null") to
                "ACP sandbox configuration.expectedSandboxGateHelperManifestSha256 must be a JSON string",
        )
        assertEquals(30, cases.size)
        cases.forEach { (text, expected) ->
            assertNotEquals(documentText(), text, expected)
            assertEquals(expected, rejected(text).message)
        }
    }

    @Test
    fun `runtime mounts cannot overlap the agent executable or exceed the boundary count`() {
        fun mount(source: String, destination: String) =
            """{"source":"$source","destination":"$destination","expectedManifestSha256":"${"2".repeat(64)}"}"""
        listOf("/usr/bin/true", "/usr/bin", "/usr/bin/true/child").forEach { destination ->
            assertEquals(
                "ACP runtime mount destinations must not overlap the agent executable",
                rejected(withMounts(agent = "[${mount("/opt/decomp/runtime-a", destination)}]")).message,
                destination,
            )
        }

        val full = (0 until MAXIMUM_SANDBOX_MOUNTS).joinToString(",") { index ->
            mount("/opt/decomp/runtime-$index", "/runtime/mount-$index")
        }
        val atLimit = AcpHarnessProvisioning.parseSandboxConfiguration(
            withMounts(launcher = "[$full]").toByteArray(StandardCharsets.UTF_8),
        ).configuration
        assertEquals(MAXIMUM_SANDBOX_MOUNTS, atLimit.launcherRuntimeMounts.size)
        assertEquals(
            "combined ACP runtime mounts exceed the authenticated count limit",
            rejected(withMounts(launcher = "[$full]", agent = "[${mount("/opt/decomp/extra", "/runtime/extra")}]")).message,
        )
        assertEquals(
            "ACP sandbox configuration.launcherRuntimeMounts exceeds the $MAXIMUM_SANDBOX_MOUNTS-entry limit",
            rejected(withMounts(launcher = "[$full,${mount("/opt/decomp/extra", "/runtime/extra")}]")).message,
        )
    }

    @Test
    fun `malformed duplicate and trailing JSON is rejected`() {
        val cases = listOf(
            documentText().replace("\"schemaVersion\": 2,", "\"schemaVersion\": 2,\n  \"schemaVersion\": 2,") to
                "ACP configuration contains a duplicate JSON key",
            documentText().replace("\"maximumDepth\": 64,", "\"maximumDepth\": 64, \"maximumDepth\": 64,") to
                "ACP configuration contains a duplicate JSON key",
            documentText() + "false" to "ACP configuration has trailing JSON data",
            documentText() + "{}" to "ACP configuration has trailing JSON data",
            documentText().replace("\"schemaVersion\": 2", "\"schemaVersion\": 02") to
                "ACP configuration number has a leading zero",
            documentText().replace("\"/usr/bin/bash\"", "\"/usr/bin/b\\u٠٠٤١sh\"") to
                "ACP configuration Unicode escape is malformed",
            documentText().replace("\"/usr/bin/bash\"", "\"/usr/bin/b\\ud83dsh\"") to
                "ACP configuration string contains an unpaired high surrogate",
            documentText().replace("\"/usr/bin/bash\"", "\"/usr/bin/b\\xsh\"") to
                "ACP configuration contains invalid JSON escape: \\x",
            documentText().replace("\"/usr/bin/bash\"", "\"/usr/bin/b\u0001sh\"") to
                "ACP configuration string contains a control character",
            "﻿" + documentText() to "ACP configuration contains invalid JSON at byte-character 0",
            documentText().trimEnd().removeSuffix("}") to "ACP configuration object is missing ','",
            " \n" to "ACP configuration JSON ended unexpectedly",
        )
        cases.forEach { (text, expected) -> assertEquals(expected, rejected(text).message) }

        // Escapes are decoded before validation, so an escaped path is the same path.
        val escaped = AcpHarnessProvisioning.parseSandboxConfiguration(
            documentText().replace("\"/usr/bin/bash\"", "\"/usr/bin/b\\u0061sh\"").toByteArray(StandardCharsets.UTF_8),
        )
        assertEquals(Path.of("/usr/bin/bash"), escaped.configuration.environmentFdOpenerExecutable)
        assertEquals(DOCUMENT_CANONICAL_SHA256, escaped.canonicalSha256)
    }

    @Test
    fun `input size depth node and string bounds hold at their exact limits`() {
        val maximumBytes = 4 * 1024 * 1024
        val document = documentBytes()
        val padded = document + ByteArray(maximumBytes - document.size) { ' '.code.toByte() }
        assertEquals(maximumBytes, padded.size)
        assertEquals(DOCUMENT_CANONICAL_SHA256, AcpHarnessProvisioning.parseSandboxConfiguration(padded).canonicalSha256)

        val oversized = assertFailsWith<IllegalArgumentException> {
            AcpHarnessProvisioning.parseSandboxConfiguration(padded + ' '.code.toByte())
        }
        assertEquals("ACP containment configuration exceeds its byte bound", oversized.message)
        val empty = assertFailsWith<IllegalArgumentException> {
            AcpHarnessProvisioning.parseSandboxConfiguration(ByteArray(0))
        }
        assertEquals("ACP containment configuration exceeds its byte bound", empty.message)

        // The root is depth 0 and the `session` value depth 1, so sixteen nested arrays reach the limit of 16.
        fun nestedSession(arrays: Int) = withSession("[".repeat(arrays) + "]".repeat(arrays))
        assertAcceptedWithOwnDigest(nestedSession(16))
        assertEquals("ACP configuration exceeds the JSON depth limit", rejected(nestedSession(17)).message)

        // The fixture holds 54 values, 2 of them in `session`; an array of n - 1 numbers holds n values.
        val valuesOutsideSession = 52
        fun sessionWithValues(total: Int) = withSession((1 until total).joinToString(",", "[", "]") { "0" })
        assertAcceptedWithOwnDigest(sessionWithValues(16_384 - valuesOutsideSession))
        assertEquals(
            "ACP configuration exceeds the JSON node limit",
            rejected(sessionWithValues(16_384 - valuesOutsideSession + 1)).message,
        )

        val megabyte = 1024 * 1024
        assertAcceptedWithOwnDigest(withSession("\"" + "s".repeat(megabyte) + "\""))
        assertEquals(
            "ACP configuration string exceeds the character limit",
            rejected(withSession("\"" + "s".repeat(megabyte + 1) + "\"")).message,
        )
        assertEquals(
            "ACP configuration string exceeds the byte limit",
            rejected(withSession("\"" + "é".repeat(megabyte / 2 + 1) + "\"")).message,
        )
        val longPath = "/" + "p".repeat(MAXIMUM_SANDBOX_PATH_BYTES.toInt())
        assertEquals(
            "ACP sandbox configuration.bubblewrapExecutable exceeds the ${MAXIMUM_SANDBOX_PATH_BYTES}-byte limit",
            rejected(documentText().replace("\"/usr/bin/bwrap\"", "\"$longPath\"")).message,
        )
    }

    @Test
    fun `input that is not strict UTF-8 is rejected before parsing`() {
        val document = documentBytes()
        val index = document.indexOf('/'.code.toByte())
        val malformed = document.copyOf().also { it[index + 1] = 0xc3.toByte(); it[index + 2] = 0x28 }
        assertFailsWith<CharacterCodingException> { AcpHarnessProvisioning.parseSandboxConfiguration(malformed) }
        assertFailsWith<CharacterCodingException> {
            AcpHarnessProvisioning.parseSandboxConfiguration(byteArrayOf(0xff.toByte(), 0xfe.toByte()))
        }
    }

    @Test
    fun `rejections never repeat document content`() {
        val canary = "PRIVATE-DOCUMENT-CANARY"
        val texts = listOf(
            documentText().replace("\"schemaVersion\": 2,", "\"schemaVersion\": 2, \"$canary\": \"$canary\","),
            documentText().replace("\"/usr/bin/prlimit\"", "\"$canary\""),
            documentText().replace("e2310730f3a7a99b2442f2fd053ee11a3d124a3ba0e95ee0474678448f1fbbcb", canary),
            documentText().replace("\"maximumProcesses\": 32", "\"maximumProcesses\": \"$canary\""),
            withAgent("""{"executable": "$canary"}"""),
            documentText() + canary,
        )
        texts.forEach { text ->
            assertTrue(text.contains(canary))
            val failure = rejected(text)
            assertFalse(failure.message.orEmpty().contains(canary), failure.message)
            assertNull(failure.cause)
        }
    }

    @Test
    fun `refused mounts and paths never repeat document content anywhere in the exception chain`() {
        val canary = "PRIVATE-DOCUMENT-CANARY"
        fun mount(source: String, destination: String) =
            """[{"source": "$source", "destination": "$destination", "expectedManifestSha256": "${"5".repeat(64)}"}]"""
        // Each pair is a document and the fixed refusal it must produce. The canary sits in the refused value.
        val cases = listOf(
            withMounts(launcher = mount("/etc/$canary/lib", "/runtime/lib")) to
                "ACP launcher runtime mount 0: sandbox runtime mounts may not expose host configuration, secret, or kernel trees",
            withMounts(agent = mount("/sys/$canary", "/runtime/lib")) to
                "ACP agent runtime mount 0: sandbox runtime mounts may not expose host configuration, secret, or kernel trees",
            withMounts(launcher = mount("/opt/$canary/.ssh/lib", "/runtime/lib")) to
                "ACP launcher runtime mount 0: sandbox runtime mount source looks like a configuration or credential path",
            withMounts(agent = mount("/opt/$canary/api-key.d", "/runtime/lib")) to
                "ACP agent runtime mount 0: sandbox runtime mount source looks like a configuration or credential path",
            withMounts(launcher = mount("/opt/runtime/lib", "/proc/$canary")) to
                "ACP launcher runtime mount 0: sandbox runtime mounts may not replace private proc, dev, tmp, or helper paths",
            withMounts(agent = mount("/opt/runtime/lib", "/tmp/$canary")) to
                "ACP agent runtime mount 0: sandbox runtime mounts may not replace private proc, dev, tmp, or helper paths",
            withMounts(launcher = mount("/opt/runtime/lib", "/")) to
                "ACP launcher runtime mount 0: the host root may never be mounted into an ACP sandbox",
            // An escaped NUL is valid JSON and reaches path construction, whose own failure names the whole path.
            withAgent("""{"executable": "/opt/$canary\u0000/agent"}""") to
                "ACP agent configuration.executable is not a valid path",
            withMounts(launcher = mount("/opt/$canary\\u0000/lib", "/runtime/lib")) to
                "ACP launcher runtime mount 0.source is not a valid path",
            withMounts(agent = mount("/opt/runtime/lib", "/runtime/$canary\\u0000")) to
                "ACP agent runtime mount 0.destination is not a valid path",
            documentText().replace("\"/usr/bin/prlimit\"", "\"/usr/bin/$canary\\u0000\"") to
                "ACP sandbox configuration.resourceLimiterExecutable is not a valid path",
        )
        cases.forEachIndexed { index, (text, expected) ->
            assertTrue(index == 6 || text.contains(canary), "case $index does not carry the canary")
            val failure = rejected(text)
            assertEquals(expected, failure.message, "case $index")
            assertNull(failure.cause, "case $index")
            // Message, rendering and stack of the failure and of everything attached to it.
            val seen = java.util.IdentityHashMap<Throwable, Boolean>()
            val pending = ArrayDeque<Throwable>(listOf(failure))
            while (pending.isNotEmpty()) {
                val current = pending.removeFirst()
                if (seen.put(current, true) != null) continue
                assertFalse(current.message.orEmpty().contains(canary), "case $index message")
                assertFalse(current.toString().contains(canary), "case $index rendering")
                assertFalse(current.stackTraceToString().contains(canary), "case $index stack")
                current.cause?.let(pending::addLast)
                current.suppressed.forEach(pending::addLast)
            }
            assertEquals(1, seen.size, "case $index: nothing may be attached to a refusal")
        }
    }

    private fun rejected(text: String): IllegalArgumentException = assertFailsWith<IllegalArgumentException> {
        AcpHarnessProvisioning.parseSandboxConfiguration(text.toByteArray(StandardCharsets.UTF_8))
    }

    private fun digestOf(text: String): String =
        AcpHarnessProvisioning.parseSandboxConfiguration(text.toByteArray(StandardCharsets.UTF_8)).canonicalSha256

    /** A changed `session` is accepted, leaves the sandbox settings alone and changes only the digest. */
    private fun assertAcceptedWithOwnDigest(text: String) {
        val accepted = AcpHarnessProvisioning.parseSandboxConfiguration(text.toByteArray(StandardCharsets.UTF_8))
        assertTrue(accepted.canonicalSha256.matches(Regex("[0-9a-f]{64}")))
        assertNotEquals(DOCUMENT_CANONICAL_SHA256, accepted.canonicalSha256)
        assertEquals(Path.of("/usr/bin/bwrap"), accepted.configuration.bubblewrapExecutable)
    }

    private fun withAgent(agent: String): String {
        val text = documentText()
        val start = text.indexOf("  \"agent\": {")
        val end = text.indexOf("  \"implementationId\"")
        require(start == 2 && end > start)
        return text.substring(0, start) + "  \"agent\": $agent,\n" + text.substring(end)
    }

    private fun withSession(session: String): String {
        val original = "{\n    \"configOptions\": []\n  }"
        require(documentText().contains(original))
        return documentText().replace(original, session)
    }

    private fun withMounts(launcher: String = "[]", agent: String = "[]"): String = documentText()
        .replace("\"launcherRuntimeMounts\": []", "\"launcherRuntimeMounts\": $launcher")
        .replace("\"agentRuntimeMounts\": []", "\"agentRuntimeMounts\": $agent")

    /** Removes one field, with its whole value, at the given indentation of the pretty-printed fixture. */
    private fun withoutField(text: String, indentation: Int, field: String): String {
        val lines = text.lines()
        val prefix = " ".repeat(indentation) + "\"$field\": "
        val start = lines.indexOfFirst { it.startsWith(prefix) }
        require(start >= 0 && lines.count { it.startsWith(prefix) } == 1) { "fixture field $field is not unique" }
        val opening = lines[start].removePrefix(prefix)
        val end = if (opening == "{" || opening == "[") {
            val closing = " ".repeat(indentation) + if (opening == "{") "}" else "]"
            (start + 1 until lines.size).first { lines[it] == closing || lines[it] == "$closing," }
        } else start
        val kept = (lines.subList(0, start) + lines.subList(end + 1, lines.size)).toMutableList()
        // The field before a removed last field must lose its comma.
        if (!lines[end].endsWith(",")) kept[start - 1] = kept[start - 1].removeSuffix(",")
        return kept.joinToString("\n")
    }

    private fun documentText(): String = documentBytes().toString(StandardCharsets.UTF_8)

    private fun documentBytes(): ByteArray = resource("/acp/sandbox-document-v2.json")

    private fun canonicalText(): String = resource("/acp/sandbox-document-v2.canonical.json")
        .toString(StandardCharsets.UTF_8)
        .also { require(it.endsWith("}\n") && !it.endsWith("\n\n")) }
        .removeSuffix("\n")

    private fun resource(name: String): ByteArray =
        requireNotNull(javaClass.getResourceAsStream(name)) { "missing fixture $name" }.use { it.readBytes() }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private companion object {
        const val DOCUMENT_FILE_SHA256 = "4ecf6ffb0a02c5835e02203283ce95f0f7b187f260bfcbb8913494fd9d468424"
        const val DOCUMENT_CANONICAL_SHA256 = "b4c9f120a03cc8ff94f37f615cb6f94eb58d99cfe609a2ab9907429c1bcbf583"
    }
}
