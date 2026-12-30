package decompengine.web

import decompengine.agent.AgentCancellation
import decompengine.builtin.BuiltinLoopLimits
import decompengine.builtin.provider.ModelCallLimits
import com.sun.net.httpserver.HttpServer
import decompengine.jobs.JobStore
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.int
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.net.InetSocketAddress
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class WebAgentPreflightTest {
    private val secret = "sk-private-agent-secret-123"
    private val calls = AtomicInteger()
    private val release = CountDownLatch(1)
    @Volatile private var behavior: () -> Unit = {}
    private val closeables = mutableListOf<AutoCloseable>()
    private val root: Path = Files.createTempDirectory(Path.of("build"), "agent-preflight-http")

    @AfterTest fun cleanup() {
        release.countDown()
        closeables.reversed().forEach { runCatching { it.close() } }
        root.toFile().deleteRecursively()
    }

    private inner class Harness(
        readiness: WebHarnessReadinessProjector = WebHarnessReadinessProjector(),
        storage: Path = root,
        selectionSummary: WebAgentRouteSummary? = null,
    ) {
        val service = WebJobService(JobStore(storage), JobAnalyzer { _, _ -> error("unused") }, JobReconstructor { _, _ -> error("unused") })
            .also { it.initializeExistingStorage(); closeables += it }
        val server: HttpServer = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val origin = "http://127.0.0.1:${server.address.port}"
        val access = LocalWebAccess(LocalWebAccessConfiguration(origin, basePath = "/w/"))
        val preflight = WebAgentPreflight(
            configurationIdentity = { null },
            routeSummary = { selectionSummary },
            inspect = { calls.incrementAndGet(); behavior() },
        ).also { closeables += it }
        val api = WebApiController(access, EmbeddedWebAssets.load(basePath = "/w/"), service,
            WebJobMutationBoundary(access, service), WebStreamResources().also { closeables += it }, harnessReadiness = readiness.also { closeables += AutoCloseable { it.close() } },
            agentPreflight = preflight)
        val http: HttpClient = HttpClient.newHttpClient()
        val cookie: String
        val csrf: String

        init {
            server.executor = Executors.newFixedThreadPool(4).also { pool -> closeables += AutoCloseable { pool.shutdownNow() } }
            server.createContext("/") { check(api.route(it)) }
            server.start(); closeables += AutoCloseable { server.stop(0) }
            val login = send("/w/api/v1/session", "POST", """{"token":"${access.issueBootstrap().token}"}""",
                mapOf("Origin" to origin, "Content-Type" to "application/json"))
            cookie = login.headers().firstValue("Set-Cookie").orElseThrow().substringBefore(';')
            csrf = Json.parseToJsonElement(login.body()).jsonObject.getValue("data").jsonObject.getValue("csrfToken").jsonPrimitive.content
        }

        fun send(path: String, method: String, body: String?, headers: Map<String, String>): HttpResponse<String> {
            val request = HttpRequest.newBuilder(URI(origin + path)).timeout(Duration.ofSeconds(5)).method(method,
                body?.let { HttpRequest.BodyPublishers.ofString(it) } ?: HttpRequest.BodyPublishers.noBody())
            request.header("Accept", "application/json")
            headers.forEach { (k, v) -> request.header(k, v) }
            return http.send(request.build(), HttpResponse.BodyHandlers.ofString())
        }
        fun get(authed: Boolean = true) = send("/w/api/v1/agent/preflight", "GET", null, if (authed) mapOf("Cookie" to cookie) else emptyMap())
        fun post(body: String = """{"action":"inspect"}""", csrfToken: String? = csrf) = send("/w/api/v1/agent/preflight", "POST", body,
            buildMap { put("Cookie", cookie); put("Origin", origin); put("Content-Type", "application/json"); csrfToken?.let { put("X-CSRF-Token", it) } })
        fun data(response: HttpResponse<String>) = Json.parseToJsonElement(response.body()).jsonObject.getValue("data").jsonObject
        fun status() = data(get()).getValue("status").jsonPrimitive.content
        fun awaitStatus(expected: String) {
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
            while (status() != expected && System.nanoTime() < deadline) Thread.sleep(20)
            assertEquals(expected, status())
        }
        fun harnessCapability(): kotlinx.serialization.json.JsonObject {
            val response = send("/w/api/v1/bootstrap", "GET", null, mapOf("Cookie" to cookie))
            return data(response).getValue("capabilities").jsonArray.map { it.jsonObject }
                .single { it.getValue("id").jsonPrimitive.content == "harness" }
        }
    }

    @Test
    fun `reading requires a session and reports idle without starting the agent`() {
        val h = Harness()
        assertEquals(401, h.get(authed = false).statusCode())
        val idle = h.get()
        assertEquals(200, idle.statusCode())
        assertEquals("agentPreflight", Json.parseToJsonElement(idle.body()).jsonObject.getValue("kind").jsonPrimitive.content)
        assertEquals("idle", h.data(idle).getValue("status").jsonPrimitive.content)
        assertEquals(0, calls.get())
    }

    @Test
    fun `starting requires csrf and the exact inspect action before any agent work`() {
        val h = Harness()
        assertTrue(h.post(csrfToken = null).statusCode() in 400..499)
        assertEquals(422, h.post(body = """{"action":"login"}""").statusCode())
        assertEquals(422, h.post(body = """{"action":"inspect","extra":true}""").statusCode())
        assertEquals(400, h.post(body = "not json").statusCode())
        assertEquals(0, calls.get())
        assertEquals("idle", h.status())
    }

    @Test
    fun `an explicit start is single flight and its result is readable`() {
        val h = Harness()
        behavior = { release.await() }
        val started = h.post()
        assertEquals(202, started.statusCode())
        assertEquals("/w/api/v1/agent/preflight", started.headers().firstValue("Location").orElseThrow())
        assertEquals("inspecting", h.data(started).getValue("status").jsonPrimitive.content)
        val busy = h.post()
        assertEquals(409, busy.statusCode())
        assertTrue(busy.body().contains("AGENT_PREFLIGHT_IN_PROGRESS"))
        assertEquals(1, calls.get())
        release.countDown()
        h.awaitStatus("ready")
        assertEquals(1, calls.get())
        behavior = {}
        assertEquals(202, h.post().statusCode())
        h.awaitStatus("ready")
        assertEquals(2, calls.get())
    }

    @Test
    fun `preflight result includes selected route model and limits`() {
        val h = Harness(selectionSummary = WebAgentRouteSummary(
            route = "builtin", model = "fixture-model", reasoningEffort = "high",
            limits = BuiltinLoopLimits(provider = ModelCallLimits(
                requestTimeout = Duration.ofMinutes(10), streamIdleTimeout = Duration.ofMinutes(10),
                overallTimeout = Duration.ofMinutes(20),
            )),
        ))
        assertEquals(202, h.post().statusCode())
        h.awaitStatus("ready")
        val selection = h.data(h.get()).getValue("selection").jsonObject
        assertEquals("builtin", selection.getValue("route").jsonPrimitive.content)
        assertEquals("fixture-model", selection.getValue("model").jsonPrimitive.content)
        assertEquals("high", selection.getValue("reasoningEffort").jsonPrimitive.content)
        val limits = selection.getValue("limits").jsonObject
        assertEquals(2 * 1024 * 1024, limits.getValue("maxContextBytes").jsonPrimitive.int)
        assertEquals(128_000, limits.getValue("maxOutputTokens").jsonPrimitive.int)
        assertEquals(600_000L, limits.getValue("requestTimeoutMillis").jsonPrimitive.longOrNull)
        assertEquals(600_000L, limits.getValue("streamIdleTimeoutMillis").jsonPrimitive.longOrNull)
        assertEquals(1_200_000L, limits.getValue("overallTimeoutMillis").jsonPrimitive.longOrNull)
        assertEquals(1, calls.get())
    }

    @Test
    fun `a failing agent is a fixed code that never discloses exception text or configuration`() {
        val h = Harness()
        behavior = { throw IllegalStateException("token=$secret path=$root") }
        assertEquals(202, h.post().statusCode())
        h.awaitStatus("failed")
        val body = h.get().body()
        assertTrue(body.contains("AGENT_PREFLIGHT_FAILED"))
        assertFalse(body.contains(secret)); assertFalse(body.contains(root.toString())); assertFalse(body.contains("token="))
        val harness = h.harnessCapability()
        assertFalse(harness.toString().contains(secret))
    }

    @Test
    fun `the last explicit preflight is folded into the bootstrap harness capability without starting anything`() {
        val h = Harness()
        val before = h.harnessCapability()
        assertEquals(0, calls.get())
        behavior = { throw IllegalStateException("x") }
        assertEquals(202, h.post().statusCode())
        h.awaitStatus("failed")
        val after = h.harnessCapability()
        // Bootstrap reflects the failure only when the environment's harness is otherwise configured.
        if (before.getValue("state").jsonPrimitive.content == "supported") {
            assertEquals("unavailable", after.getValue("state").jsonPrimitive.content)
            assertEquals("AGENT_PREFLIGHT_FAILED", after.getValue("reasonCode").jsonPrimitive.content)
        } else assertEquals(before, after)
        assertEquals(1, calls.get())
    }

    @Test
    fun `public bootstrap and preflight responses never contain configured paths, hosts, keys or models`() {
        val sentinels = listOf("sentinel-key-9f31", "sentinel-host-9f31.invalid", "sentinel-model-9f31", "/sentinel-dir-9f31/acp.json")
        val helper = Files.createFile(root.resolve("sentinel-helper"))
        helper.toFile().setExecutable(true)
        val keyFile = privateKeyFile(sentinels[0])
        val environments = listOf(
            // Obsolete selector settings: neither the path nor the key may be echoed.
            mapOf("ACP_HARNESS" to "acp", "ACP_CONFIG_FILE" to sentinels[3], "API_KEY" to sentinels[0]),
            // A valid selection: support is reported without its address, key, key file or model.
            mapOf("BASE_URL" to "https://${sentinels[1]}/v1", "API_KEY_FILE" to keyFile.toString(), "MODEL" to sentinels[2]),
            // An unreadable key file is a fixed configuration failure.
            mapOf("BASE_URL" to "https://${sentinels[1]}/v1", "API_KEY_FILE" to sentinels[3], "MODEL" to sentinels[2]),
        )
        // Expected (state, reason) before any inspection, then after one failed explicit inspection.
        val expected = listOf(
            ("unsupported" to "HARNESS_UNSUPPORTED") to ("unsupported" to "HARNESS_UNSUPPORTED"),
            ("supported" to null) to ("unavailable" to "AGENT_PREFLIGHT_FAILED"),
            ("unavailable" to "HARNESS_CONFIGURATION_INVALID") to ("unavailable" to "HARNESS_CONFIGURATION_INVALID"),
        )
        for ((index, environment) in environments.withIndex()) {
            val readiness = WebHarnessReadinessProjector(probe = {
                WebHarnessReadinessProjector.probeEnvironment(environment, helper, helper, { true }, { true })
            })
            val h = Harness(readiness, Files.createDirectory(root.resolve("storage-$index")))
            behavior = { throw IllegalStateException(environment.values.joinToString(" ")) }
            fun assertCapability(expectedPair: Pair<String, String?>, label: String) {
                val capability = h.harnessCapability()
                assertEquals(expectedPair.first, capability.getValue("state").jsonPrimitive.content, "state $label, case $index")
                val reason = capability.getValue("reasonCode").let { if (it is kotlinx.serialization.json.JsonNull) null else it.jsonPrimitive.content }
                assertEquals(expectedPair.second, reason, "reason $label, case $index")
            }
            val bootstrap = h.send("/w/api/v1/bootstrap", "GET", null, mapOf("Cookie" to h.cookie))
            assertEquals(200, bootstrap.statusCode())
            assertCapability(expected[index].first, "before inspection")
            val started = h.post()
            assertEquals(202, started.statusCode())
            h.awaitStatus("failed")
            assertCapability(expected[index].second, "after inspection")
            val bodies = listOf(bootstrap.body(), started.body(), h.get().body(), h.harnessCapability().toString(),
                h.send("/w/api/v1/bootstrap", "GET", null, mapOf("Cookie" to h.cookie)).body())
            // Name positions only: a failure message must not print the value that leaked.
            for ((response, body) in bodies.withIndex()) {
                for ((position, sentinel) in (sentinels + root.toString() + "ACP_CONFIG_FILE").withIndex()) {
                    assertFalse(body.contains(sentinel), "response $response disclosed private value $position in case $index")
                }
            }
        }
    }

    @Test
    fun `route inspection fails on invalid settings and otherwise checks readiness without contacting the model`() {
        val valid = mapOf("BASE_URL" to "https://example.invalid/v1", "MODEL" to "fixture-model",
            "API_KEY_FILE" to privateKeyFile("fake-key").toString())
        var readinessChecks = 0
        val readiness = WebHarnessReadinessProjector(inspectionProbe = {
            readinessChecks++
            WebHarnessReadiness("supported", null, "")
        }).also { closeables += AutoCloseable { it.close() } }
        for (invalid in listOf(emptyMap(), valid - "MODEL", valid + ("API_KEY_FILE" to root.resolve("absent").toString()),
            valid + ("API_KEY" to "fake-key"))) {
            val inspection = WebAgentRouteInspection(invalid, readiness)
            assertFailsWith<IllegalArgumentException> { inspection(AgentCancellation { false }) }
            assertEquals(null, inspection.configurationIdentity()); assertEquals(null, inspection.routeSummary())
        }
        assertEquals(0, readinessChecks)
        val inspection = WebAgentRouteInspection(valid, readiness)
        assertEquals(null, inspection.routeSummary(), "nothing is read before an explicit inspection")
        inspection(AgentCancellation { true })
        assertEquals(0, readinessChecks)
        inspection(AgentCancellation { false })
        assertEquals(1, readinessChecks)
        assertEquals("fixture-model", inspection.routeSummary()?.model)
        assertTrue(inspection.configurationIdentity().orEmpty().startsWith("agent-harness-v1:builtin:"))
    }

    @Test
    fun `a failed inspection withdraws the readiness an earlier inspection confirmed`() {
        val keyFile = privateKeyFile("fake-key-0123456789")
        val environment = mapOf("BASE_URL" to "https://example.invalid/v1", "MODEL" to "fixture-model",
            "API_KEY_FILE" to keyFile.toString())
        val helper = Files.createFile(root.resolve("helper")).also { it.toFile().setExecutable(true) }
        fun passive() = WebHarnessReadinessProjector.passiveReadiness(environment, helper, helper, { true })
        // The clock stands still, so only the failed inspection can end the earlier observation.
        val readiness = WebHarnessReadinessProjector(probe = { passive() }, nanoTime = { 0L },
            inspectionProbe = { passive().copy(state = "supported", reasonCode = null) })
        val inspection = WebAgentRouteInspection(environment, readiness)
        behavior = { inspection(AgentCancellation { false }) }
        val h = Harness(readiness)
        fun inspected(status: String): Pair<String, String?> {
            assertEquals(202, h.post().statusCode())
            h.awaitStatus(status)
            val capability = h.harnessCapability()
            return capability.getValue("state").jsonPrimitive.content to capability.getValue("reasonCode").let {
                if (it is kotlinx.serialization.json.JsonNull) null else it.jsonPrimitive.content
            }
        }
        assertEquals("SANDBOX_HELPER_UNCHECKED", h.harnessCapability().getValue("reasonCode").jsonPrimitive.content)
        assertEquals("supported" to null, inspected("ready"))
        Files.delete(keyFile)
        assertEquals("unavailable" to "HARNESS_CONFIGURATION_INVALID", inspected("failed"))
    }

    private fun privateKeyFile(key: String): Path = Files.createTempFile(root.toRealPath(), "model-", "-file").also {
        Files.writeString(it, key)
        Files.setPosixFilePermissions(it, java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"))
    }

    @Test
    fun `an inspection that reports cancellation ends cancelled without a reason identity or route`() {
        val preflight = WebAgentPreflight(
            configurationIdentity = { "identity-of-a-cancelled-inspection" },
            routeSummary = { WebAgentRouteSummary("builtin", "fixture-model", null, BuiltinLoopLimits()) },
            inspect = { throw WebAgentPreflightCancelled() },
        ).also { closeables += it }

        val started = assertIs<WebAgentPreflight.Start.Started>(preflight.start())
        assertEquals("inspecting", started.snapshot.status)
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (preflight.snapshot().status == "inspecting" && System.nanoTime() < deadline) Thread.sleep(10)

        // Unlike a failure, a cancelled inspection publishes neither a reason code nor what was selected.
        assertEquals(WebAgentPreflightSnapshot("cancelled", started.snapshot.inspectionId, null), preflight.snapshot())
    }

    @Test
    fun `a stop requested during an inspection replaces its result with cancelled`() {
        val entered = CountDownLatch(1)
        val observed = java.util.concurrent.atomic.AtomicReference<Boolean>()
        val preflight = WebAgentPreflight(
            configurationIdentity = { "identity-of-a-stopped-inspection" },
            routeSummary = { null },
            inspect = { cancellation ->
                entered.countDown()
                release.await()
                observed.set(cancellation.isCancellationRequested())
            },
        ).also { closeables += it }

        val started = assertIs<WebAgentPreflight.Start.Started>(preflight.start())
        assertTrue(entered.await(5, TimeUnit.SECONDS))
        preflight.requestStop()
        release.countDown()
        preflight.close()

        assertEquals(true, observed.get(), "the inspection must see the requested cancellation")
        assertEquals(WebAgentPreflightSnapshot("cancelled", started.snapshot.inspectionId, null), preflight.snapshot())
        assertEquals(WebAgentPreflight.Start.Closed, preflight.start())
    }

    @Test
    fun `closing refuses new inspections`() {
        val preflight = WebAgentPreflight { }
        preflight.close()
        assertEquals(WebAgentPreflight.Start.Closed, preflight.start())
    }

    @Test
    fun `agent inspection can only demote or annotate a configured harness`() {
        val supported = WebHarnessReadiness("supported", null, "base")
        val failed = supported.withAgentInspection("failed")
        assertEquals("unavailable", failed.state)
        assertEquals("AGENT_PREFLIGHT_FAILED", failed.reasonCode)
        for (status in listOf(null, "idle", "inspecting", "cancelled")) {
            val result = supported.withAgentInspection(status)
            assertEquals("supported", result.state)
            assertTrue(result.message.contains("unproven"), "unstarted agent readiness must not be implied: $status")
        }
        val ready = supported.withAgentInspection("ready")
        assertEquals("supported", ready.state)
        assertTrue(ready.message.contains("last operator inspection"))
        val missing = WebHarnessReadiness("unavailable", "GHIDRA_MISSING", "missing")
        assertEquals(missing, missing.withAgentInspection("ready"))
        assertEquals(missing, missing.withAgentInspection("failed"))
    }
}
