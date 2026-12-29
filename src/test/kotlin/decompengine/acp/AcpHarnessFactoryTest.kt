package decompengine.acp

import decompengine.agent.AgentExecutionLimits
import decompengine.selectPatchStrategy
import decompengine.agent.AGENT_EXECUTION_CONTRACT_VERSION
import decompengine.builtin.BuiltinAgentHarness
import decompengine.builtin.BuiltinCapturedRepairHarness
import decompengine.repair.RepairClientAgentHarness
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermission
import java.time.Duration
import kotlin.io.path.createTempFile
import kotlin.io.path.writeBytes
import kotlin.io.path.writeText
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class AcpHarnessFactoryTest {
    @Test
    fun `omitted selection defaults to the built-in private-key route with its own provenance`() {
        val root = Files.createTempDirectory(Path.of(".").toAbsolutePath().normalize(), "builtin-factory-")
        val keyFile = root.resolve("model-key")
        try {
            keyFile.writeText("fake-key\n")
            makePrivate(keyFile)
            val environment = mapOf(
                "BASE_URL" to "https://example.invalid/v1",
                "API_KEY_FILE" to keyFile.toString(),
                "MODEL" to "fixture-model",
                "REASONING_EFFORT" to "high",
            )
            val selection = AcpHarnessFactory.fromEnvironment(environment)

            assertIs<BuiltinAgentHarness>(selection.createHarness())
            assertIs<BuiltinCapturedRepairHarness>(selection.createRepairHarness())
            assertIs<BuiltinCapturedRepairHarness>(selectPatchStrategy(environment).harness)
            val limits = assertNotNull(selection.builtinLimits)
            assertEquals(Duration.ofMinutes(10), limits.provider.requestTimeout)
            assertEquals(Duration.ofMinutes(10), limits.provider.streamIdleTimeout)
            // Only the built-in route waits longer; the shared default that ACP sessions use stays at two minutes.
            assertEquals(Duration.ofMinutes(10), selection.createHarness().defaultLimits().idleTimeout)
            assertEquals(Duration.ofMinutes(10), selection.createRepairHarness().defaultLimits().idleTimeout)
            assertEquals(Duration.ofMinutes(2), AgentExecutionLimits().idleTimeout)
            assertEquals(Duration.ofMinutes(20), limits.provider.overallTimeout)
            assertEquals(128_000, limits.provider.maxOutputTokens)
            assertEquals("fixture-model", selection.model)
            assertEquals("high", selection.reasoningEffort)
            assertEquals(null, selection.provenance.acpProtocolVersion)
            assertEquals(null, selection.provenance.acpSdkVersion)
            assertEquals("fixture-model", selection.provenance.model)
            assertEquals("high", selection.provenance.reasoningEffort)
            assertTrue(selection.provenance.configurationSha256.orEmpty().matches(Regex("[0-9a-f]{64}")))
            assertTrue(selection.provenance.stableDescriptor.startsWith("agent-harness-v1:builtin:"))
            assertFalse(selection.provenance.stableDescriptor.contains("example.invalid"))
            assertFalse(selection.provenance.stableDescriptor.contains("fake-key"))
            assertFalse(selection.provenance.stableDescriptor.contains(keyFile.toString()))
        } finally {
            Files.deleteIfExists(keyFile)
            Files.deleteIfExists(root)
        }
    }

    @Test
    fun `usage recording requires an explicit workflow and protected output context`() {
        val root = Files.createTempDirectory(Path.of("build").toAbsolutePath().normalize(), "builtin-usage-context-")
        val keyFile = root.resolve("model-key")
        try {
            keyFile.writeText("fake-key\n")
            makePrivate(keyFile)
            val environment = mapOf(
                "BASE_URL" to "https://example.invalid/v1",
                "API_KEY_FILE" to keyFile.toString(),
                "MODEL" to "fixture-model",
                "API_USER_LABEL" to "researcher",
                "API_RUN_ID" to "run_2174",
            )
            val selection = AcpHarnessFactory.fromEnvironment(environment)
            assertFailsWith<IllegalArgumentException> { selection.createHarness() }
            assertIs<BuiltinAgentHarness>(selection.createHarness(BuiltinUsageContext("reconstruct", listOf(root))))
        } finally {
            Files.deleteIfExists(keyFile)
            Files.deleteIfExists(root)
        }
    }

    @Test
    fun `built-in configuration names missing invalid and forbidden settings without values`() {
        val missingBase = assertFailsWith<IllegalArgumentException> { AcpHarnessFactory.fromEnvironment(emptyMap()) }
        assertTrue(missingBase.message.orEmpty().contains("BASE_URL"))
        val missingModel = assertFailsWith<IllegalArgumentException> {
            AcpHarnessFactory.fromEnvironment(mapOf("BASE_URL" to "https://example.invalid/v1"))
        }
        assertTrue(missingModel.message.orEmpty().contains("MODEL"))
        val missingKeyFile = assertFailsWith<IllegalArgumentException> {
            AcpHarnessFactory.fromEnvironment(mapOf(
                "BASE_URL" to "https://example.invalid/v1", "MODEL" to "fixture-model",
            ))
        }
        assertTrue(missingKeyFile.message.orEmpty().contains("API_KEY_FILE"))
        val forbiddenKey = assertFailsWith<IllegalArgumentException> {
            AcpHarnessFactory.fromEnvironment(mapOf(
                "BASE_URL" to "https://example.invalid/v1", "MODEL" to "fixture-model",
                "API_KEY_FILE" to "/private/fixture", "API_KEY" to "private-canary",
            ))
        }
        assertTrue(forbiddenKey.message.orEmpty().contains("API_KEY_FILE"))
        assertFalse(forbiddenKey.message.orEmpty().contains("private-canary"))
        assertFalse(forbiddenKey.message.orEmpty().contains("/private/fixture"))
        val invalidReasoning = assertFailsWith<IllegalArgumentException> {
            AcpHarnessFactory.fromEnvironment(mapOf(
                "BASE_URL" to "https://example.invalid/v1", "MODEL" to "fixture-model",
                "API_KEY_FILE" to "/private/fixture", "REASONING_EFFORT" to "private-canary",
            ))
        }
        assertTrue(invalidReasoning.message.orEmpty().contains("REASONING_EFFORT"))
        assertFalse(invalidReasoning.message.orEmpty().contains("private-canary"))
    }

    @Test
    fun `built-in key files reject symlinks shared permissions and oversized content`() {
        val root = Files.createTempDirectory(Path.of(".").toAbsolutePath().normalize(), "builtin-key-policy-")
        val keyFile = root.resolve("model-key")
        val link = root.resolve("model-key-link")
        val base = mapOf("BASE_URL" to "https://example.invalid/v1", "MODEL" to "fixture-model")
        fun environment(path: Path) = base + ("API_KEY_FILE" to path.toString())
        try {
            keyFile.writeText("fake-key")
            makePrivate(keyFile)
            Files.createSymbolicLink(link, keyFile.fileName)
            val symlink = assertFailsWith<IllegalArgumentException> { AcpHarnessFactory.fromEnvironment(environment(link)) }
            assertTrue(symlink.message.orEmpty().contains("API_KEY_FILE"))
            Files.delete(link)

            Files.setPosixFilePermissions(keyFile, setOf(
                PosixFilePermission.OWNER_READ,
                PosixFilePermission.OWNER_WRITE,
                PosixFilePermission.GROUP_READ,
            ))
            val shared = assertFailsWith<IllegalArgumentException> { AcpHarnessFactory.fromEnvironment(environment(keyFile)) }
            assertTrue(shared.message.orEmpty().contains("group or other"))

            keyFile.writeBytes(ByteArray(8 * 1024 + 1) { 'x'.code.toByte() })
            makePrivate(keyFile)
            val oversized = assertFailsWith<IllegalArgumentException> { AcpHarnessFactory.fromEnvironment(environment(keyFile)) }
            assertTrue(oversized.message.orEmpty().contains("8192 bytes"))

            keyFile.writeText("fake-key")
            makePrivate(keyFile)
            Files.createLink(link, keyFile)
            val linked = assertFailsWith<IllegalArgumentException> { AcpHarnessFactory.fromEnvironment(environment(keyFile)) }
            assertTrue(linked.message.orEmpty().contains("exactly one filesystem link"))
        } finally {
            Files.deleteIfExists(link)
            Files.deleteIfExists(keyFile)
            Files.deleteIfExists(root)
        }
    }

    @Test
    fun `built-in selection refuses settings the run could not hide and never repeats them`() {
        val root = Files.createTempDirectory(Path.of(".").toAbsolutePath().normalize(), "builtin-key-admission-")
        val keyFile = root.resolve("model-key")
        val environment = mapOf("BASE_URL" to "https://example.invalid/v1", "MODEL" to "fixture-model",
            "API_KEY_FILE" to keyFile.toString())
        try {
            listOf("EMPTY", "1234567890", "********", "REDACTED", "x".repeat(4097)).forEach { key ->
                keyFile.writeText(key + "\n")
                makePrivate(keyFile)
                val failure = assertFailsWith<IllegalArgumentException> { AcpHarnessFactory.fromEnvironment(environment) }
                assertTrue(failure.message.orEmpty().startsWith("API_KEY_FILE holds a key that cannot be hidden safely"), key.take(12))
                assertFalse(failure.message.orEmpty().contains(key))
                assertNull(failure.cause)
            }
            val key = "sk-fixture-2174"
            keyFile.writeText(key)
            makePrivate(keyFile)
            listOf("MODEL" to key, "MODEL" to "https://api.example.invalid/v1", "MODEL" to "api.EXAMPLE.invalid/m",
                "API_USER_LABEL" to key, "API_RUN_ID" to "run-$key",
            ).forEach { (name, value) ->
                val failure = assertFailsWith<IllegalArgumentException> { AcpHarnessFactory.fromEnvironment(environment +
                    ("BASE_URL" to "https://api.example.invalid/v1") + (name to value)) }
                assertEquals("$name must not contain the API address or key", failure.message)
            }
            // A host without a dot may be an ordinary word, so only its address form is refused.
            val singleLabel = environment + ("BASE_URL" to "https://inference:8443/v1")
            listOf("inference:8443/v1", "Inference:8443", "inference/v1", "openai/inference/v1").forEach { model ->
                val failure = assertFailsWith<IllegalArgumentException>(model) {
                    AcpHarnessFactory.fromEnvironment(singleLabel + ("MODEL" to model))
                }
                assertEquals("MODEL must not contain the API address or key", failure.message)
            }
            listOf("inference", "inference:8b", "inference:1.5b", "inference:70", "inference/v1-mini2", "local-inference/v1").forEach { model ->
                assertEquals(model, AcpHarnessFactory.fromEnvironment(singleLabel + ("MODEL" to model)).model)
            }
            listOf("fake-key", "x".repeat(4096)).forEach { key ->
                keyFile.writeText(key + "\n")
                makePrivate(keyFile)
            }
        } finally {
            Files.deleteIfExists(keyFile)
            Files.deleteIfExists(root)
        }
    }

    @Test
    fun `configuration bytes stay bound to the pinned inode during pathname replacement`() {
        val trusted = writeConfig(validConfig(implementationId = "trusted-acp"))
        val replacement = writeConfig(validConfig(implementationId = "hostile-acp"))
        val pinnedName = trusted.resolveSibling("${trusted.fileName}.pinned")
        val expected = AcpHarnessProvisioning.load(
            trusted.toString(),
            mapOf("TEST_ACP_SECRET" to "secret"),
        )
        var swapped = false

        val actual = try {
            AcpHarnessProvisioning.loadForTesting(
                trusted.toString(),
                mapOf("TEST_ACP_SECRET" to "secret"),
                AcpProvisioningReadTestHook(
                    afterPinned = {
                        Files.move(trusted, pinnedName)
                        Files.move(replacement, trusted)
                        Files.setPosixFilePermissions(
                            trusted,
                            setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.GROUP_READ),
                        )
                        swapped = true
                    },
                    afterRead = {
                        Files.move(trusted, replacement, StandardCopyOption.REPLACE_EXISTING)
                        Files.move(pinnedName, trusted)
                        swapped = false
                    },
                ),
            )
        } finally {
            if (swapped || Files.exists(pinnedName)) {
                if (Files.exists(trusted)) {
                    Files.move(trusted, replacement, StandardCopyOption.REPLACE_EXISTING)
                }
                if (Files.exists(pinnedName)) {
                    Files.move(pinnedName, trusted, StandardCopyOption.REPLACE_EXISTING)
                }
            }
        }

        assertEquals("trusted-acp", actual.configuration.implementationId)
        assertEquals(expected.canonicalSha256, actual.canonicalSha256)
    }

    private fun select(path: Path): AcpHarnessSelection = AcpHarnessFactory.fromEnvironment(
        mapOf("ACP_HARNESS" to "acp", "ACP_CONFIG_FILE" to path.toString(), "TEST_ACP_SECRET" to "secret"),
    )

    private fun writeConfig(payload: String): Path =
        createTempFile("acp-config-", ".json").toAbsolutePath().normalize().also { path ->
            path.writeText(payload)
            makePrivate(path)
        }

    private fun makePrivate(path: Path) {
        Files.setPosixFilePermissions(path, setOf(
            PosixFilePermission.OWNER_READ,
            PosixFilePermission.OWNER_WRITE,
        ))
    }

    private fun validConfig(
        implementationId: String = "fixture-acp",
        environmentEntries: String = """
            {"name":"PUBLIC_MODE","provenance":"public","value":"safe"},
            {"name":"AGENT_TOKEN","provenance":"secret","valueFromEnvironment":"TEST_ACP_SECRET"}
        """.trimIndent(),
        capabilities: String = "\"loadSession\", \"promptCapabilities.embeddedContext\"",
        launcherMountEntries: String =
            """{"source":"/usr/lib/liblauncher.so","destination":"/runtime/launcher/liblauncher.so","expectedManifestSha256":"${"2".repeat(64)}"}""",
        agentMountEntries: String =
            """{"source":"/opt/decomp/acp-runtime","destination":"/runtime/agent","expectedManifestSha256":"${"3".repeat(64)}"}""",
        session: String = """{"configOptions":[]}""",
    ): String = """
        {
          "schemaVersion": 2,
          "implementationId": "$implementationId",
          "agent": {
            "executable": "/opt/decomp/acp-agent",
            "arguments": ["--mode", "two words", "", "literal-${'$'}()"],
            "environment": [$environmentEntries],
            "inheritParentEnvironment": false,
            "requiredCapabilities": [$capabilities],
            "timeoutsMillis": {
              "startup": 20000,
              "request": 1200000,
              "cancellationGrace": 2000,
              "transportDrainGrace": 100,
              "shutdown": 5000
            },
            "protocolLimits": {
              "maximumFrameBytes": 1048576,
              "maximumProtocolFrames": 1024,
              "maximumStderrBytes": 262144
            },
            "filesystemLimits": {
              "maximumReadBytes": 8388608,
              "maximumWriteBytes": 8388608
            },
            "permissionMode": "default-deny",
            "expectedExecutableManifestSha256": "${"1".repeat(64)}"
          },
          "session": $session,
          "sandbox": {
            "bubblewrapExecutable": "/usr/bin/bwrap",
            "resourceLimiterExecutable": "/usr/bin/prlimit",
            "scopeSupervisorExecutable": "/usr/bin/systemd-run",
            "scopeInspectorExecutable": "/usr/bin/systemctl",
            "environmentFdOpenerExecutable": "/usr/bin/bash",
            "sandboxGateHelperExecutable": "/opt/decomp/acp-gate-helper",
            "systemdUserRuntimeDirectory": "/run/user/1000",
            "agentWorkingDirectory": "/tmp",
            "launcherRuntimeMounts": [
              $launcherMountEntries
            ],
            "agentRuntimeMounts": [
              $agentMountEntries
            ],
            "agentResourceLimits": {
              "maximumProcesses": 32,
              "maximumOpenFiles": 256,
              "maximumFileBytes": 67108864,
              "maximumAddressSpaceBytes": 2147483648,
              "maximumCpuSeconds": 120
            },
            "runtimeClosureLimits": {
              "maximumEntries": 100000,
              "maximumUserOwnedFileBytes": 2147483648,
              "maximumDepth": 64
            },
            "expectedBubblewrapSha256": "${"4".repeat(64)}",
            "expectedResourceLimiterSha256": "${"5".repeat(64)}",
            "expectedScopeSupervisorSha256": "${"6".repeat(64)}",
            "expectedScopeInspectorSha256": "${"7".repeat(64)}",
            "expectedEnvironmentFdOpenerSha256": "${"8".repeat(64)}",
            "expectedSandboxGateHelperSha256": "${"9".repeat(64)}",
            "expectedSandboxGateHelperManifestSha256": "${"a".repeat(64)}"
          }
        }
    """.trimIndent() + "\n"

    @Test
    fun `obsolete route settings reject any value before configuration access and never echo values`() {
        val secret = "PRIVATE_ROUTE_SETTING_VALUE"
        for ((name, value) in listOf("ACP_HARNESS" to "builtin", "ACP_HARNESS" to "", "ACP_CONFIG_FILE" to secret, "ACP_CONFIG_FILE" to "")) {
            val failure = assertFailsWith<IllegalArgumentException> {
                AcpHarnessFactory.fromEnvironment(mapOf(name to value, "BASE_URL" to secret, "MODEL" to secret, "API_KEY_FILE" to secret))
            }
            assertEquals(AcpHarnessFactory.OBSOLETE_ROUTE_MESSAGE, failure.message)
            assertFalse(failure.message.orEmpty().contains(secret))
        }
    }
}
