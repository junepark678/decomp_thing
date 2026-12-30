package decompengine.web

import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class WebHarnessReadinessTest {
    @Test
    fun `web startup rejects obsolete setting presence before creating job storage`() {
        val secret = "PRIVATE_WEB_ROUTE_SETTING"
        for ((name, value) in listOf("ACP_HARNESS" to "builtin", "ACP_HARNESS" to "", "ACP_CONFIG_FILE" to secret, "ACP_CONFIG_FILE" to "")) {
            val root = java.nio.file.Files.createTempDirectory(java.nio.file.Path.of("build"), "web-obsolete-route-")
            try {
                val dataDir = root.resolve("not-created")
                val failure = assertFailsWith<IllegalArgumentException> {
                    UploadServer("127.0.0.1", 0, dataDir, environment = mapOf(name to value))
                }
                assertEquals(decompengine.acp.AcpHarnessFactory.OBSOLETE_ROUTE_MESSAGE, failure.message)
                assertFalse(failure.message.orEmpty().contains(secret))
                assertFalse(java.nio.file.Files.exists(dataDir))
            } finally { root.toFile().deleteRecursively() }
        }
    }

    @Test
    fun `one server environment decides startup and readiness`() {
        // The process running this test has no model route; the server reports the one it was given.
        val directory = java.nio.file.Files.createTempDirectory(java.nio.file.Path.of("build").toAbsolutePath(), "web-one-environment-")
        try {
            val environment = mapOf("BASE_URL" to "https://example.invalid/v1", "MODEL" to "fixture-model",
                "API_KEY_FILE" to directory.resolve("absent").toString())
            for ((settings, expected) in listOf(emptyMap<String, String>() to "HARNESS_NOT_CONFIGURED",
                environment to "HARNESS_CONFIGURATION_INVALID", mapOf("ACP_HARNESS" to "acp") to "HARNESS_UNSUPPORTED")) {
                val projector = WebHarnessReadinessProjector(settings)
                try {
                    assertEquals(expected, projector.current().reasonCode)
                    assertEquals(expected, projector.inspect().reasonCode)
                } finally { projector.close() }
            }
        } finally { directory.toFile().deleteRecursively() }
    }

    @Test
    fun `default built-in config is unavailable with a fixed reason and unknown selection is unsupported`() {
        val missing = WebHarnessReadinessProjector.probeEnvironment(emptyMap())
        assertEquals("unavailable", missing.state)
        assertEquals("HARNESS_NOT_CONFIGURED", missing.reasonCode)
        assertEquals("HARNESS_CONFIGURATION_INVALID", WebHarnessReadinessProjector.probeEnvironment(
            mapOf("MODEL" to "fixture-model"),
        ).reasonCode)
        assertEquals("HARNESS_CONFIGURATION_INVALID", WebHarnessReadinessProjector.probeEnvironment(
            mapOf("BASE_URL" to "https://example.invalid/v1", "MODEL" to "fixture-model"),
        ).reasonCode)
        val unconfiguredAcp = WebHarnessReadinessProjector.probeEnvironment(mapOf("ACP_HARNESS" to "acp"))
        assertEquals("HARNESS_UNSUPPORTED", unconfiguredAcp.reasonCode)
        val unknown = WebHarnessReadinessProjector.probeEnvironment(mapOf("ACP_HARNESS" to "direct"))
        assertEquals("unsupported", unknown.state)
        assertEquals("HARNESS_UNSUPPORTED", unknown.reasonCode)
    }

    @Test
    fun `invalid configuration never discloses environment or exception text`() {
        val secret = "sk-secret-value-123"
        val result = WebHarnessReadinessProjector.probeEnvironment(
            mapOf("ACP_HARNESS" to "acp", "ACP_CONFIG_FILE" to "/nonexistent/$secret.json", "API_KEY" to secret),
        )
        assertEquals("unsupported", result.state)
        assertEquals("HARNESS_UNSUPPORTED", result.reasonCode)
        assertFalse(result.toString().contains(secret))
        assertFalse(result.toString().contains("/nonexistent"))
    }

    @Test
    fun `a configured harness is ready only when every sandbox prerequisite is available`() {
        val directory = java.nio.file.Files.createTempDirectory(java.nio.file.Path.of("build").toAbsolutePath(), "readiness")
        try {
            val keyFile = directory.resolve("key")
            java.nio.file.Files.writeString(keyFile, "fake-key")
            java.nio.file.Files.setPosixFilePermissions(keyFile, java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"))
            val environment = mapOf("BASE_URL" to "https://example.invalid/v1", "API_KEY_FILE" to keyFile.toString(), "MODEL" to "fixture-model")
            val bwrap = directory.resolve("bwrap")
            val timeout = directory.resolve("timeout")
            fun probe(json: Boolean, ghidra: Boolean = true) =
                WebHarnessReadinessProjector.probeEnvironment(environment, bwrap, timeout, { json }, { ghidra })
            val missing = probe(true)
            assertEquals("SANDBOX_HELPER_MISSING", missing.reasonCode)
            assertFalse(missing.toString().contains("fake-key"))
            java.nio.file.Files.createFile(bwrap).toFile().setExecutable(true)
            assertEquals("SANDBOX_HELPER_MISSING", probe(true).reasonCode)
            java.nio.file.Files.createFile(timeout).toFile().setExecutable(true)
            assertEquals("SANDBOX_HELPER_MISSING", probe(false).reasonCode)
            assertEquals("GHIDRA_MISSING", probe(true, ghidra = false).reasonCode)
            val ready = probe(true)
            assertEquals("supported", ready.state)
            assertNull(ready.reasonCode)
        } finally { directory.toFile().deleteRecursively() }
    }

    @Test
    fun `a hung probe is bounded by the deadline and reported as a timeout`() {
        val release = CountDownLatch(1)
        val projector = WebHarnessReadinessProjector(probe = { release.await(); WebHarnessReadiness("supported", null, "") }, timeoutMillis = 100)
        try {
            val started = System.nanoTime()
            val result = projector.current()
            assertTrue((System.nanoTime() - started) < 5_000_000_000L)
            assertEquals("unavailable", result.state)
            assertEquals("PROBE_TIMEOUT", result.reasonCode)
        } finally { release.countDown() }
    }

    @Test
    fun `obsolete selection is unsupported even when it names the built in route`() {
        for (selected in listOf("builtin", "legacy-openai", "")) {
            val result = WebHarnessReadinessProjector.probeEnvironment(mapOf("ACP_HARNESS" to selected))
            assertEquals("HARNESS_UNSUPPORTED", result.reasonCode, selected)
        }
    }

    @Test
    fun `an abandoned probe is not multiplied and readiness recovers once it ends`() {
        val calls = AtomicInteger()
        val release = CountDownLatch(1)
        var now = 0L
        val projector = WebHarnessReadinessProjector(
            probe = {
                if (calls.incrementAndGet() == 1) {
                    while (release.count > 0) { try { release.await() } catch (_: InterruptedException) { /* ignore */ } }
                }
                WebHarnessReadiness("supported", null, "ok")
            },
            timeoutMillis = 100, ttlNanos = 1_000, nanoTime = { now },
        )
        assertEquals("PROBE_TIMEOUT", projector.current().reasonCode)
        now = 1_000
        assertEquals("PROBE_TIMEOUT", projector.current().reasonCode)
        assertEquals(1, calls.get(), "no second probe may start while the abandoned one still runs")
        release.countDown()
        val deadline = System.nanoTime() + 5_000_000_000L
        var state = ""
        while (state != "supported" && System.nanoTime() < deadline) {
            now += 1_000
            state = projector.current().state
            if (state != "supported") Thread.sleep(20)
        }
        assertEquals("supported", state)
        projector.close()
        now += 1_000
        assertEquals("PROBE_FAILED", projector.current().reasonCode)
    }

    @Test
    fun `results are cached within the ttl and refreshed after it`() {
        val calls = AtomicInteger()
        var now = 0L
        val projector = WebHarnessReadinessProjector(
            probe = { calls.incrementAndGet(); WebHarnessReadiness("supported", null, "ok") },
            ttlNanos = 1_000, nanoTime = { now },
        )
        assertNull(projector.current().reasonCode)
        now = 999
        projector.current()
        assertEquals(1, calls.get())
        now = 1_000
        projector.current()
        assertEquals(2, calls.get())
    }

    @Test
    fun `a throwing probe is reported without its message`() {
        val result = WebHarnessReadinessProjector(probe = { error("token=abc") }).current()
        assertEquals("PROBE_FAILED", result.reasonCode)
        assertFalse(result.message.contains("abc"))
    }
}
