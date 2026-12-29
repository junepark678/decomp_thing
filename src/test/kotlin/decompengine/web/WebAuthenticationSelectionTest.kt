package decompengine.web

import decompengine.acp.AcpAgentHarness
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermission
import kotlin.test.*

class WebAuthenticationSelectionTest {
    @Test fun `built-in web inspection reports route and limits without a model request`() {
        val root = Files.createTempDirectory(Path.of("build"), "web-builtin-route-")
        val keyFile = root.resolve("model-key")
        try {
            Files.writeString(keyFile, "fixture-key")
            Files.setPosixFilePermissions(keyFile, setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE))
            val inspector = defaultWebAuthenticationInspector(environment = mapOf(
                "BASE_URL" to "https://example.invalid/v1",
                "MODEL" to "fixture-model",
                "API_KEY_FILE" to keyFile.toAbsolutePath().normalize().toString(),
                "REASONING_EFFORT" to "high",
            ))

            val inventory = inspector(decompengine.agent.AgentCancellation.NONE)
            assertTrue(inventory.methods.isEmpty())
            val summary = assertNotNull(inspector.routeSummary())
            assertEquals("builtin", summary.route)
            assertEquals("fixture-model", summary.model)
            assertEquals("high", summary.reasoningEffort)
            assertEquals(2 * 1024 * 1024, summary.limits?.maxContextBytes)
            assertEquals(256 * 1024, summary.limits?.maxToolResultBytes)
            assertEquals(1_000_000, summary.limits?.maxInputTokens)
            assertEquals(128_000, summary.limits?.maxOutputTokens)
            assertFalse(inspector.configurationIdentity().orEmpty().contains("example.invalid"))
            assertFalse(inspector.configurationIdentity().orEmpty().contains("fixture-key"))
        } finally {
            Files.deleteIfExists(keyFile)
            Files.deleteIfExists(root)
        }
    }

    @Test fun `failed selection stays frozen until a new inspector is created`() {
        for (failure in listOf(java.io.IOException("missing configuration"),
            IllegalArgumentException("malformed configuration"),
            IllegalStateException("non-ACP selection"))) {
            var selections = 0
            var currentFailure: Exception = failure
            val select: () -> AcpAgentHarness = { selections++; throw currentFailure }
            val inspector = defaultWebAuthenticationInspector(select)
            assertEquals(0, selections, "construction remains lazy")
            assertSame(failure, assertFails { inspector(decompengine.agent.AgentCancellation.NONE) })
            currentFailure = IllegalArgumentException("changed configuration")
            repeat(2) { assertSame(failure, assertFails { inspector(decompengine.agent.AgentCancellation.NONE) }) }
            assertEquals(1, selections, "failed selection must not reread changed configuration")
            val restarted = defaultWebAuthenticationInspector(select)
            assertSame(currentFailure, assertFails { restarted(decompengine.agent.AgentCancellation.NONE) })
            assertEquals(2, selections, "a new inspector may select configuration again")
        }
    }
}
