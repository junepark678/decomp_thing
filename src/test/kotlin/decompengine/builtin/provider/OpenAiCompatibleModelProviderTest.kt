package decompengine.builtin.provider

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import decompengine.agent.AgentCancellationSource
import decompengine.builtin.ModelUsageAccountingConfiguration
import decompengine.builtin.modelUsageAccountingObserver
import kotlinx.serialization.json.*
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.time.Duration
import java.nio.file.Files
import java.nio.file.Path
import java.time.ZoneOffset
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import org.junit.jupiter.api.io.TempDir
import kotlin.test.*

class OpenAiCompatibleModelProviderTest {
    @TempDir lateinit var temp: Path
    private val key = "fixture-secret-not-a-credential"
    private fun accounting(path: Path) = modelUsageAccountingObserver(
        ModelUsageAccountingConfiguration(path, "test-user", "repair", "run-1", "high", emptyList()), "fixture-model")
    private fun request(limits: ModelCallLimits = ModelCallLimits(), tools: List<ModelToolDefinition> = emptyList()) =
        ModelRequest(listOf(ModelMessage(ModelRole.USER, "inspect source")), tools, limits)
    private fun tool() = ModelToolDefinition("read_file", "Read authorized source", buildJsonObject {
        put("type", "object"); putJsonObject("properties") { putJsonObject("path") { put("type", "string") } }
    })
    private fun chunk(delta: JsonObject = buildJsonObject {}, finish: String? = null) = buildJsonObject {
        putJsonArray("choices") { add(buildJsonObject {
            put("index", 0); put("delta", delta); put("finish_reason", finish?.let(::JsonPrimitive) ?: JsonNull)
        }) }
    }.toString()
    private fun text(value: String) = chunk(buildJsonObject { put("content", value) })
    private fun usage(input: Long = 5, output: Long = 2, reasoning: Long? = null) = buildJsonObject {
        putJsonArray("choices") {}
        putJsonObject("usage") {
            put("prompt_tokens", input); put("completion_tokens", output)
            reasoning?.let { putJsonObject("completion_tokens_details") { put("reasoning_tokens", it) } }
        }
    }.toString()
    private fun events(vararg data: String) = data.joinToString("") { "data: $it\n\n" }
    private fun success(value: String = "hello") = events(text(value), chunk(finish = "stop"), usage(), "[DONE]")
    private fun call(index: Int = 0, id: String? = "call_1", name: String? = "read_file", args: String) = chunk(buildJsonObject {
        putJsonArray("tool_calls") { add(buildJsonObject {
            put("index", index); id?.let { put("id", it); put("type", "function") }
            putJsonObject("function") { name?.let { put("name", it) }; put("arguments", args) }
        }) }
    })

    @Test fun `streams text before completion and maps measured usage`() = server({ exchange, _ ->
        val body = Json.parseToJsonElement(exchange.requestBody.readAllBytes().decodeToString()).jsonObject
        assertEquals("fixture-model", body["model"]?.jsonPrimitive?.content)
        assertEquals(true, body["stream"]?.jsonPrimitive?.boolean)
        assertEquals(false, body["store"]?.jsonPrimitive?.boolean)
        assertEquals("Bearer $key", exchange.requestHeaders.getFirst("Authorization"))
        exchange.sse(success("안녕"))
    }) { provider, _ ->
        val seen = mutableListOf<ModelEvent>()
        val response = provider.generate(request()) { seen += it }
        assertEquals("안녕", response.text)
        assertEquals(ModelUsage(5, 2, false), response.usage)
        assertEquals(ModelFinishReason.STOP, response.finishReason)
        assertIs<ModelEvent.TextDelta>(seen.first())
        assertIs<ModelEvent.Finished>(seen.last())
        assertEquals(1, response.attempts)
    }

    @Test fun `reasoning effort is optional validated and sent in the request`() {
        server({ exchange, _ ->
            val body = Json.parseToJsonElement(exchange.requestBody.readAllBytes().decodeToString()).jsonObject
            assertEquals("high", body["reasoning_effort"]?.jsonPrimitive?.content)
            exchange.sse(success())
        }, effort = "high") { provider, _ -> provider.generate(request()) {} }
        server({ exchange, _ ->
            val body = Json.parseToJsonElement(exchange.requestBody.readAllBytes().decodeToString()).jsonObject
            assertFalse("reasoning_effort" in body)
            exchange.sse(success())
        }) { provider, _ -> provider.generate(request()) {} }
        for (effort in listOf("", "none", "XHIGH", "extreme")) {
            assertEquals(ModelFailureKind.CONFIGURATION, assertFailsWith<ModelProviderException> {
                OpenAiCompatibleConfiguration("https://example.invalid/v1", "fixture-model", key, reasoningEffort = effort)
            }.kind)
        }
    }

    @Test fun `reasoning tokens are separate and absent usage remains null`() {
        server({ exchange, _ -> exchange.sse(events(text("answer"), chunk(finish = "stop"), usage(reasoning = 17), "[DONE]")) }) { provider, _ ->
            assertEquals(17, provider.generate(request()) {}.usage.reasoningTokens)
        }
        server({ exchange, _ -> exchange.sse(success()) }) { provider, _ ->
            assertNull(provider.generate(request()) {}.usage.reasoningTokens)
        }
    }

    @Test fun `refusals are classified without exposing bodies and are never retried`() {
        server({ exchange, _ -> exchange.replySplit(400,
            "{\"error\":{\"code\":\"cyber_" to "policy\",\"message\":\"$key private prose\"}}") }) { provider, count ->
            val failure = assertFailsWith<ModelProviderException> { provider.generate(request()) {} }
            assertEquals(ModelFailureKind.REFUSAL, failure.kind)
            assertEquals(400, failure.httpStatus)
            assertFalse(failure.stackTraceToString().contains(key))
            assertEquals(1, count.get())
        }
        server({ exchange, _ -> exchange.beginSse(); exchange.responseBody.write(events("{\"error\":{\"type\":\"cyber_policy\"}}").toByteArray()) }) { provider, count ->
            assertEquals(ModelFailureKind.REFUSAL, assertFailsWith<ModelProviderException> { provider.generate(request()) {} }.kind)
            assertEquals(1, count.get())
        }
        server({ exchange, _ ->
            val error = buildJsonObject { put("code", "cyber_policy"); put("message", "x".repeat(5 * 1024)) }
            exchange.reply(429, buildJsonObject { put("error", error) }.toString())
        }) { provider, count ->
            assertEquals(ModelFailureKind.REFUSAL, assertFailsWith<ModelProviderException> { provider.generate(request()) {} }.kind)
            assertEquals(1, count.get())
        }
        server({ exchange, _ -> exchange.sse(events(chunk(buildJsonObject { put("refusal", "private refusal text") }), "[DONE]")) }) { provider, count ->
            assertEquals(ModelFailureKind.REFUSAL, assertFailsWith<ModelProviderException> { provider.generate(request()) {} }.kind)
            assertEquals(1, count.get())
        }
    }

    @Test fun `stalled transient error bodies do not wait for the stream idle limit`() {
        val release = CountDownLatch(1)
        server({ exchange, count ->
            if (count == 1) {
                exchange.responseHeaders.set("Retry-After", "0")
                exchange.responseHeaders.set("Content-Type", "application/json")
                exchange.sendResponseHeaders(429, 0)
                exchange.responseBody.flush()
                release.await(4, TimeUnit.SECONDS)
            } else exchange.sse(success())
        }) { provider, count ->
            val limits = ModelCallLimits(requestTimeout = Duration.ofSeconds(10), overallTimeout = Duration.ofSeconds(15),
                streamIdleTimeout = Duration.ofMinutes(10), retryBaseDelay = Duration.ofMillis(1))
            val started = System.nanoTime()
            try {
                assertEquals("hello", provider.generate(request(limits)) {}.text)
                assertTrue(Duration.ofNanos(System.nanoTime() - started) < Duration.ofSeconds(3))
                assertEquals(2, count.get())
            } finally { release.countDown() }
        }
    }

    @Test fun `refused connection remains a sanitized transport failure`() {
        val port = ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress()).use { it.localPort }
        val provider = OpenAiCompatibleModelProvider(OpenAiCompatibleConfiguration(
            "http://127.0.0.1:$port/v1", "fixture-model", key, allowLoopbackHttp = true))
        val failure = assertFailsWith<ModelProviderException> { provider.generate(request()) {} }
        assertEquals(ModelFailureKind.TRANSPORT, failure.kind)
        assertNull(failure.cause)
        assertFalse(failure.message.orEmpty().contains(port.toString()))
        assertFalse(failure.stackTraceToString().contains(port.toString()))
        assertFalse(failure.stackTraceToString().contains(key))
    }

    @Test fun `error bodies too large to classify keep their status kind and are never retried`() {
        val small = ModelCallLimits(maxResponseBytes = 32, maxEventBytes = 32)
        for ((limits, status, kind) in listOf(Triple(small, 400, ModelFailureKind.INVALID_REQUEST),
            Triple(small, 429, ModelFailureKind.RATE_LIMIT), Triple(ModelCallLimits(), 429, ModelFailureKind.RATE_LIMIT))) {
            val padding = if (limits === small) 100 else 64 * 1024
            server({ exchange, _ ->
                // The client may close the connection before it has read the whole body.
                runCatching { exchange.reply(status, "{\"error\":{\"code\":\"cyber_policy\"}}" + " ".repeat(padding)) }
            }) { provider, count ->
                val failure = assertFailsWith<ModelProviderException> { provider.generate(request(limits)) {} }
                assertEquals(kind, failure.kind)
                assertFalse(failure.retryable)
                assertEquals(1, count.get())
            }
        }
    }

    @Test fun `caller supplied long limits retain bounded output controls`() = server({ exchange, _ ->
        val body = Json.parseToJsonElement(exchange.requestBody.readAllBytes().decodeToString()).jsonObject
        assertEquals(12000, body["max_completion_tokens"]?.jsonPrimitive?.int)
        exchange.sse(success())
    }) { provider, _ ->
        val limits = ModelCallLimits(requestTimeout = Duration.ofMinutes(5), streamIdleTimeout = Duration.ofMinutes(4),
            overallTimeout = Duration.ofMinutes(20), maxOutputTokens = 12000)
        provider.generate(request(limits)) {}
    }

    @Test fun `text callback occurs while server is still generating`() {
        val observed = CountDownLatch(1)
        server({ exchange, _ ->
            exchange.beginSse()
            exchange.responseBody.write(events(text("first")).toByteArray()); exchange.responseBody.flush()
            assertTrue(observed.await(3, TimeUnit.SECONDS))
            exchange.responseBody.write(events(text("second"), chunk(finish = "stop"), "[DONE]").toByteArray())
        }) { provider, _ ->
            val response = provider.generate(request()) { if (it is ModelEvent.TextDelta) observed.countDown() }
            assertEquals("firstsecond", response.text)
            assertTrue(response.usage.estimated)
            assertEquals(11, response.usage.outputTokens)
        }
    }

    @Test fun `assembles interleaved typed tool calls before dispatch`() = server({ exchange, _ ->
        exchange.sse(events(call(args = "{\"path\":"), call(1, "call_2", args = "{\"path\":\"b.c\"}"),
            call(id = null, name = null, args = "\"a.c\"}"), chunk(finish = "tool_calls"), usage(), "[DONE]"))
    }) { provider, _ ->
        val seen = mutableListOf<ModelEvent>()
        val response = provider.generate(request(tools = listOf(tool()))) { seen += it }
        assertEquals(listOf("call_1", "call_2"), response.toolCalls.map { it.id })
        assertEquals("a.c", response.toolCalls.first().arguments["path"]?.jsonPrimitive?.content)
        assertEquals(2, seen.filterIsInstance<ModelEvent.ToolCall>().size)
        assertEquals(ModelFinishReason.TOOL_CALLS, response.finishReason)
    }

    @Test fun `tool history is encoded without provider wire types in the request`() = server({ exchange, _ ->
        val messages = Json.parseToJsonElement(exchange.requestBody.readAllBytes().decodeToString()).jsonObject.getValue("messages").jsonArray
        assertEquals("call_1", messages[1].jsonObject["tool_call_id"]?.jsonPrimitive?.content)
        assertEquals("read_file", messages[0].jsonObject.getValue("tool_calls").jsonArray[0].jsonObject
            .getValue("function").jsonObject["name"]?.jsonPrimitive?.content)
        exchange.sse(success())
    }) { provider, _ ->
        val call = ModelToolCall("call_1", "read_file", buildJsonObject { put("path", "a.c") })
        provider.generate(ModelRequest(listOf(ModelMessage(ModelRole.ASSISTANT, "", listOf(call)),
            ModelMessage(ModelRole.TOOL, "source", toolCallId = "call_1")), listOf(tool()))) {}
    }

    @Test fun `classifies terminal HTTP errors and never echoes response or configuration secrets`() {
        mapOf(400 to ModelFailureKind.INVALID_REQUEST, 401 to ModelFailureKind.AUTHENTICATION,
            403 to ModelFailureKind.AUTHORIZATION, 404 to ModelFailureKind.MODEL_UNAVAILABLE,
            422 to ModelFailureKind.INVALID_REQUEST, 501 to ModelFailureKind.UNSUPPORTED_FEATURE).forEach { (status, kind) ->
            server({ exchange, _ -> exchange.reply(status, key) }) { provider, count ->
                val failure = assertFailsWith<ModelProviderException> { provider.generate(request()) {} }
                assertEquals(kind, failure.kind)
                assertEquals(status, failure.httpStatus)
                assertFalse(failure.stackTraceToString().contains(key))
                assertNull(failure.cause)
                assertEquals(1, count.get())
            }
        }
    }

    @Test fun `bounded transient retries honor retry guidance`() = server({ exchange, count ->
        if (count < 3) { exchange.responseHeaders.set("Retry-After", "0"); exchange.reply(429, key) }
        else exchange.sse(success())
    }) { provider, count ->
        val seen = mutableListOf<ModelEvent>()
        val limits = ModelCallLimits(retryBaseDelay = Duration.ofMillis(2), maxRetryDelay = Duration.ofMillis(10))
        val response = provider.generate(request(limits)) { seen += it }
        assertEquals(3, response.attempts)
        assertEquals(3, count.get())
        assertEquals(listOf(1, 2), seen.filterIsInstance<ModelEvent.Retrying>().map { it.attempt })
    }

    @Test fun `retry exhaustion fails after its bounded final request`() {
        server({ exchange, _ -> exchange.reply(503, key) }) { provider, count ->
            val limits = ModelCallLimits(maxRetries = 1, retryBaseDelay = Duration.ofMillis(1))
            val failure = assertFailsWith<ModelProviderException> { provider.generate(request(limits)) {} }
            assertTrue(failure.retryable); assertEquals(2, count.get())
        }
    }

    @Test fun `excessive retry guidance preserves originating classification and status`() {
        val farFuture = ZonedDateTime.of(9999, 1, 1, 0, 0, 0, 0, ZoneOffset.UTC)
            .format(DateTimeFormatter.RFC_1123_DATE_TIME)
        val cases = listOf(
            Triple(429, "3600", ModelFailureKind.RATE_LIMIT),
            Triple(429, "86401", ModelFailureKind.RATE_LIMIT),
            Triple(503, "86401", ModelFailureKind.TRANSPORT),
            Triple(503, Long.MAX_VALUE.toString(), ModelFailureKind.TRANSPORT),
            Triple(503, "0".repeat(64) + "9223372036854775808", ModelFailureKind.TRANSPORT),
            Triple(504, "99999999999999999999", ModelFailureKind.TIMEOUT),
            Triple(503, farFuture, ModelFailureKind.TRANSPORT),
        )
        val limits = ModelCallLimits(maxRetries = 1, retryBaseDelay = Duration.ofMillis(1), maxRetryDelay = Duration.ofMillis(10))
        cases.forEach { (status, guidance, kind) ->
            server({ exchange, _ -> exchange.responseHeaders.set("Retry-After", guidance); exchange.reply(status, key) }) { provider, count ->
                val seen = mutableListOf<ModelEvent>()
                val failure = assertFailsWith<ModelProviderException> { provider.generate(request(limits)) { seen += it } }
                assertEquals(kind, failure.kind, "HTTP $status Retry-After: $guidance")
                assertTrue(failure.retryable, "HTTP $status Retry-After: $guidance")
                assertEquals(status, failure.httpStatus, "HTTP $status Retry-After: $guidance")
                assertEquals(1, count.get(), "HTTP $status Retry-After: $guidance")
                assertTrue(seen.isEmpty(), "excessive guidance must not emit a retry event")
            }
        }
    }

    @Test fun `valid absent malformed and past retry guidance use bounded retry fallback`() {
        val cases = listOf<String?>("0", "0".repeat(128), null, "soon", "-1", "+1", "Sun, 06 Nov 1994 08:49:37 GMT")
        val limits = ModelCallLimits(maxRetries = 1, retryBaseDelay = Duration.ofMillis(1), maxRetryDelay = Duration.ofMillis(10))
        cases.forEach { guidance ->
            server({ exchange, count ->
                if (count == 1) {
                    guidance?.let { exchange.responseHeaders.set("Retry-After", it) }
                    exchange.reply(429, key)
                } else exchange.sse(success())
            }) { provider, count ->
                val seen = mutableListOf<ModelEvent>()
                val response = provider.generate(request(limits)) { seen += it }
                assertEquals(2, response.attempts, "Retry-After: $guidance")
                assertEquals(2, count.get(), "Retry-After: $guidance")
                val retries = seen.filterIsInstance<ModelEvent.Retrying>()
                assertEquals(1, retries.size, "Retry-After: $guidance")
                val retry = retries.single()
                assertEquals(1, retry.attempt, "Retry-After: $guidance")
                assertEquals(ModelFailureKind.RATE_LIMIT, retry.kind, "Retry-After: $guidance")
                assertTrue(retry.delay >= Duration.ofNanos(limits.retryBaseDelay.toNanos() / 2) &&
                    retry.delay <= limits.retryBaseDelay,
                    "fallback delay should remain bounded by the first retry ceiling")
            }
        }
    }

    @Test fun `positive bounded numeric retry guidance is honored including leading zeros`() {
        val guidance = "0".repeat(64) + "1"
        val limits = ModelCallLimits(maxRetries = 1, retryBaseDelay = Duration.ofMillis(1), maxRetryDelay = Duration.ofSeconds(1))
        server({ exchange, count ->
            if (count == 1) {
                exchange.responseHeaders.set("Retry-After", guidance)
                exchange.reply(429, key)
            } else exchange.sse(success())
        }) { provider, count ->
            val seen = mutableListOf<ModelEvent>()
            val response = provider.generate(request(limits)) { seen += it }
            assertEquals(2, response.attempts)
            assertEquals(2, count.get())
            val retry = seen.filterIsInstance<ModelEvent.Retrying>().single()
            assertEquals(Duration.ofSeconds(1), retry.delay)
            assertEquals(ModelFailureKind.RATE_LIMIT, retry.kind)
        }
    }

    @Test fun `malformed streams and indeterminate partial responses are never retried`() {
        listOf(events("garbage"), events(text("partial")), events("[DONE]"),
            events(chunk(finish = "unknown"), "[DONE]"), events(chunk(finish = "stop"), text("late"), "[DONE]"),
            events(chunk(finish = "stop"), usage(-1), "[DONE]")).forEach { body ->
            server({ exchange, _ -> exchange.sse(body) }) { provider, count ->
                assertFailsWith<ModelProviderException> { provider.generate(request()) {} }
                assertEquals(1, count.get())
            }
        }
    }

    @Test fun `unregistered incomplete duplicate and secret bearing tool calls cannot escape`() {
        val bad = listOf(
            events(call(name = "host_shell", args = "{}"), chunk(finish = "tool_calls"), "[DONE]"),
            events(call(args = "{"), chunk(finish = "tool_calls"), "[DONE]"),
            events(call(args = "{}"), call(1, args = "{}"), chunk(finish = "tool_calls"), "[DONE]"),
            events(call(args = "{\"path\":\"$key\"}"), chunk(finish = "tool_calls"), "[DONE]"),
            events(call(args = "{\"path\":\"" + key.map { "\\u%04x".format(it.code) }.joinToString("") + "\"}"),
                chunk(finish = "tool_calls"), "[DONE]"),
            events(call(args = "{}"), chunk(finish = "stop"), "[DONE]"),
        )
        bad.forEach { body -> server({ exchange, _ -> exchange.sse(body) }) { provider, _ ->
            val seen = mutableListOf<ModelEvent>()
            assertFailsWith<ModelProviderException> { provider.generate(request(tools = listOf(tool()))) { seen += it } }
            assertTrue(seen.none { it is ModelEvent.ToolCall || it is ModelEvent.Finished })
        } }
    }

    @Test fun `redacts credentials and request secrets across every chunk split`() {
        for (split in 1 until key.length) {
            val output = StringBuilder()
            val redactor = StreamingRedactor(listOf(key)) { output.append(it) }
            redactor.append("before " + key.take(split)); redactor.append(key.drop(split) + " after"); redactor.finish()
            assertEquals("before [REDACTED] after", output.toString())
        }
        server({ exchange, _ -> exchange.sse(events(text(key.take(4)), text(key.drop(4)), text(" private-input"),
            chunk(finish = "stop"), "[DONE]")) }) { provider, _ ->
            val seen = mutableListOf<ModelEvent>()
            val response = provider.generate(ModelRequest(listOf(ModelMessage(ModelRole.USER, "private-input")),
                secrets = listOf("private-input"))) { seen += it }
            assertEquals("[REDACTED] [REDACTED]", response.text)
            assertFalse(seen.filterIsInstance<ModelEvent.TextDelta>().joinToString("") { it.text }.contains(key))
        }
    }

    @Test fun `request response and event ceilings fail explicitly`() {
        server({ exchange, _ -> exchange.sse(success("x".repeat(1000))) }) { provider, count ->
            assertEquals(ModelFailureKind.RESOURCE_EXHAUSTED, assertFailsWith<ModelProviderException> {
                provider.generate(request(ModelCallLimits(maxRequestBytes = 1))) {}
            }.kind)
            assertEquals(0, count.get())
            for (limits in listOf(ModelCallLimits(maxResponseBytes = 200, maxEventBytes = 200), ModelCallLimits(maxEventBytes = 100))) {
                assertEquals(ModelFailureKind.RESOURCE_EXHAUSTED, assertFailsWith<ModelProviderException> {
                    provider.generate(request(limits)) {}
                }.kind)
            }
        }
    }

    @Test fun `invalid configuration is sanitized and insecure endpoints require explicit loopback opt in`() {
        for (url in listOf("not a url $key", "http://example.com", "https://user:$key@example.com",
            "https://example.com?key=$key", "https://example.com/#$key", "file:///tmp/provider")) {
            val failure = assertFailsWith<ModelProviderException> { OpenAiCompatibleConfiguration(url, "model", key) }
            assertEquals(ModelFailureKind.CONFIGURATION, failure.kind)
            assertFalse(failure.stackTraceToString().contains(key))
        }
        val first = OpenAiCompatibleModelProvider(OpenAiCompatibleConfiguration("https://example.com/v1", "model", key)).identity!!
        val same = OpenAiCompatibleModelProvider(OpenAiCompatibleConfiguration("https://example.com/v1", "model", "different-secret")).identity!!
        val otherEndpoint = OpenAiCompatibleModelProvider(OpenAiCompatibleConfiguration("https://other.example/v1", "model", key)).identity!!
        val otherModel = OpenAiCompatibleModelProvider(OpenAiCompatibleConfiguration("https://example.com/v1", "other-model", key)).identity!!
        assertEquals(first.provider, same.provider); assertEquals(first.model, same.model)
        assertNotEquals(first.provider, otherEndpoint.provider); assertEquals(first.model, otherEndpoint.model)
        assertEquals(first.provider, otherModel.provider); assertNotEquals(first.model, otherModel.model)
        assertFalse(first.provider.contains("example.com")); assertFalse(first.toString().contains(key))
        assertFalse(OpenAiCompatibleConfiguration("https://example.com/v1", "model", key).toString().contains(key))
    }

    @Test fun `unsupported tool capability fails before transport`() = server({ exchange, _ -> exchange.sse(success()) }) { _, count ->
        val provider = OpenAiCompatibleModelProvider(OpenAiCompatibleConfiguration("https://example.invalid", "model", key, false))
        assertEquals(ModelFailureKind.UNSUPPORTED_FEATURE, assertFailsWith<ModelProviderException> {
            provider.generate(request(tools = listOf(tool()))) {}
        }.kind)
        assertEquals(0, count.get())
    }

    @Test fun `cancellation before request has no traffic`() = server({ exchange, _ -> exchange.sse(success()) }) { provider, count ->
        val cancellation = AgentCancellationSource().apply { cancel() }
        assertEquals(ModelFailureKind.CANCELLED, assertFailsWith<ModelProviderException> {
            provider.generate(ModelRequest(request().messages, cancellation = cancellation.cancellation)) {}
        }.kind)
        assertEquals(0, count.get())
    }

    @Test fun `cancellation during streaming closes promptly and has no tool dispatch`() {
        val cancel = AgentCancellationSource()
        val release = CountDownLatch(1)
        server({ exchange, _ ->
            exchange.beginSse(); exchange.responseBody.write(events(text("waiting")).toByteArray()); exchange.responseBody.flush()
            release.await(3, TimeUnit.SECONDS)
        }) { provider, count ->
            val started = System.nanoTime()
            try {
                assertEquals(ModelFailureKind.CANCELLED, assertFailsWith<ModelProviderException> {
                    provider.generate(ModelRequest(request().messages, cancellation = cancel.cancellation)) {
                        if (it is ModelEvent.TextDelta) cancel.cancel()
                    }
                }.kind)
                assertTrue(Duration.ofNanos(System.nanoTime() - started) < Duration.ofSeconds(2))
                assertEquals(1, count.get())
            } finally { release.countDown() }
        }
    }

    @Test fun `stream idle and whole request deadlines stop stalled bodies`() {
        for (limits in listOf(ModelCallLimits(streamIdleTimeout = Duration.ofMillis(100)),
            ModelCallLimits(requestTimeout = Duration.ofMillis(150)), ModelCallLimits(overallTimeout = Duration.ofMillis(150)))) {
            val release = CountDownLatch(1)
            server({ exchange, _ -> exchange.beginSse(); exchange.responseBody.flush(); release.await(3, TimeUnit.SECONDS) }) { provider, _ ->
                try {
                    val started = System.nanoTime()
                    assertEquals(ModelFailureKind.TIMEOUT, assertFailsWith<ModelProviderException> { provider.generate(request(limits)) {} }.kind)
                    if (limits.streamIdleTimeout == Duration.ofMillis(100)) {
                        assertTrue(Duration.ofNanos(System.nanoTime() - started) >= Duration.ofMillis(80))
                    }
                } finally { release.countDown() }
            }
        }
    }

    @Test fun `SSE keepalive comments count as stream activity`() {
        server({ exchange, _ ->
            exchange.beginSse()
            repeat(3) {
                exchange.responseBody.write(": thinking\n\n".toByteArray()); exchange.responseBody.flush()
                Thread.sleep(70)
            }
            exchange.responseBody.write(events(text("done"), chunk(finish = "stop"), "[DONE]").toByteArray())
        }) { provider, _ ->
            val limits = ModelCallLimits(streamIdleTimeout = Duration.ofMillis(100), overallTimeout = Duration.ofSeconds(2))
            assertEquals("done", provider.generate(request(limits)) {}.text)
        }
    }

    @Test fun `cancellation during a long silent phase ends promptly`() {
        val source = AgentCancellationSource()
        val release = CountDownLatch(1)
        val eventReceived = CountDownLatch(1)
        server({ exchange, _ ->
            exchange.beginSse()
            exchange.responseBody.write(events(text("thinking")).toByteArray()); exchange.responseBody.flush()
            release.await(3, TimeUnit.SECONDS)
        }) { provider, count ->
            val worker = Executors.newSingleThreadExecutor()
            try {
                val future = worker.submit<ModelFailureKind> {
                    try {
                        provider.generate(ModelRequest(request().messages,
                            limits = ModelCallLimits(streamIdleTimeout = Duration.ofSeconds(10)), cancellation = source.cancellation)) {
                            if (it is ModelEvent.TextDelta) eventReceived.countDown()
                        }
                        null
                    } catch (failure: ModelProviderException) { failure.kind }
                }
                assertTrue(eventReceived.await(1, TimeUnit.SECONDS))
                source.cancel()
                assertEquals(ModelFailureKind.CANCELLED, future.get(1, TimeUnit.SECONDS))
            } finally { release.countDown(); worker.shutdownNow(); assertTrue(worker.awaitTermination(2, TimeUnit.SECONDS)) }
        }
    }

    @Test fun `redirects cannot forward authorization to another route`() = server({ exchange, _ ->
        exchange.responseHeaders.set("Location", "/untrusted"); exchange.reply(302, key)
    }) { provider, count ->
        assertFailsWith<ModelProviderException> { provider.generate(request()) {} }
        assertEquals(1, count.get())
    }

    @Test fun `length refusal and missing usage remain distinguishable`() {
        for ((wire, expected) in listOf("length" to ModelFinishReason.LENGTH, "content_filter" to ModelFinishReason.REFUSED)) {
            server({ exchange, _ -> exchange.sse(events(text("answer"), chunk(finish = wire), "[DONE]")) }) { provider, _ ->
                val response = provider.generate(request()) {}
                assertEquals(expected, response.finishReason)
                assertTrue(response.usage.estimated)
                assertEquals(6, response.usage.outputTokens)
            }
        }
    }

    @Test fun `duplicate keys deep nesting and invalid UTF8 cannot become actions`() {
        val ambiguous = "{\"choices\":[],\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}"
        val deep = "{\"extra\":" + "[".repeat(100) + "0" + "]".repeat(100) + ",\"choices\":[]}"
        for (body in listOf(events(ambiguous, "[DONE]"), events(deep, "[DONE]"),
            events(call(args = "{\"path\":\"a\",\"path\":\"b\"}"), chunk(finish = "tool_calls"), "[DONE]"))) {
            server({ exchange, _ -> exchange.sse(body) }) { provider, _ ->
                assertEquals(ModelFailureKind.MALFORMED_RESPONSE, assertFailsWith<ModelProviderException> {
                    provider.generate(request(tools = listOf(tool()))) {}
                }.kind)
            }
        }
        server({ exchange, _ -> exchange.beginSse(); exchange.responseBody.write(byteArrayOf(0xc3.toByte(), 0x28, 10)) }) { provider, _ ->
            assertEquals(ModelFailureKind.MALFORMED_RESPONSE, assertFailsWith<ModelProviderException> { provider.generate(request()) {} }.kind)
        }
    }

    @Test fun `escaping and tool schemas are charged during bounded serialization`() = server({ exchange, _ -> exchange.sse(success()) }) { provider, count ->
        val escaped = ModelRequest(listOf(ModelMessage(ModelRole.USER, "\u0001".repeat(1000))), limits = ModelCallLimits(maxRequestBytes = 1200))
        assertEquals(ModelFailureKind.RESOURCE_EXHAUSTED, assertFailsWith<ModelProviderException> { provider.generate(escaped) {} }.kind)
        val largeSchema = ModelToolDefinition("read_file", "x".repeat(10_000), tool().parameters)
        assertEquals(ModelFailureKind.RESOURCE_EXHAUSTED, assertFailsWith<ModelProviderException> {
            provider.generate(request(ModelCallLimits(maxRequestBytes = 1200), listOf(largeSchema))) {}
        }.kind)
        assertEquals(0, count.get())
    }

    @Test fun `headers timeout and cancellation abandon the owned HTTP subscription`() {
        for (cancelled in listOf(false, true)) {
            val source = AgentCancellationSource()
            val release = CountDownLatch(1)
            server({ _, _ -> if (cancelled) source.cancel(); release.await(3, TimeUnit.SECONDS) }) { provider, _ ->
                try {
                    val request = ModelRequest(request().messages, limits = ModelCallLimits(requestTimeout = Duration.ofMillis(200)),
                        cancellation = source.cancellation)
                    assertEquals(if (cancelled) ModelFailureKind.CANCELLED else ModelFailureKind.TIMEOUT,
                        assertFailsWith<ModelProviderException> { provider.generate(request) {} }.kind)
                } finally { release.countDown() }
            }
        }
    }

    @Test fun `retry wait is cancellable and shares the overall deadline`() = server({ exchange, _ -> exchange.reply(429, key) }) { provider, count ->
        val source = AgentCancellationSource()
        val req = ModelRequest(request().messages, cancellation = source.cancellation)
        assertEquals(ModelFailureKind.CANCELLED, assertFailsWith<ModelProviderException> {
            provider.generate(req) { if (it is ModelEvent.Retrying) source.cancel() }
        }.kind)
        assertEquals(1, count.get())
        val limits = ModelCallLimits(overallTimeout = Duration.ofMillis(300), retryBaseDelay = Duration.ofSeconds(1))
        assertFailsWith<ModelProviderException> { provider.generate(request(limits)) {} }
        assertEquals(2, count.get())
    }

    @Test fun `consumer cancellation is preserved rather than classified as malformed provider data`() = server({ exchange, _ ->
        exchange.sse(success())
    }) { provider, count ->
        val stop = IllegalStateException("trusted consumer stop")
        val failure = assertFailsWith<IllegalStateException> {
            provider.generate(request()) { if (it is ModelEvent.TextDelta) throw stop }
        }
        assertSame(stop, failure)
        assertEquals(1, count.get())
    }

    @Test fun `accounting observes one successful request actually sent`() {
        val path = temp.resolve("success.jsonl")
        server({ exchange, _ -> exchange.sse(success()) }, attemptObserver = accounting(path)) { provider, count ->
            provider.generate(request()) {}
            assertEquals(count.get(), Files.readAllLines(path).size)
            assertEquals(1, count.get())
        }
    }

    @Test fun `accounting never contains the key address prompt answer file name or error body`() {
        val path = temp.resolve("content.jsonl")
        val planted = listOf("planted prompt", "planted answer", "planted_source.c", "planted error body")
        server({ exchange, n ->
            exchange.responseHeaders.set("Retry-After", "0")
            if (n == 1) exchange.reply(429, "{\"error\":{\"message\":\"${planted[3]} $key\"}}")
            else if (n == 2) exchange.sse(success(planted[1]))
            else exchange.reply(400, "{\"error\":{\"code\":\"cyber_policy\",\"message\":\"${planted[3]}\"}}")
        }, attemptObserver = accounting(path)) { provider, count ->
            val planting = ModelRequest(listOf(ModelMessage(ModelRole.USER, "${planted[0]} in ${planted[2]}")))
            assertEquals(planted[1], provider.generate(planting) {}.text)
            assertFailsWith<ModelProviderException> { provider.generate(planting) {} }
            val content = Files.readString(path)
            assertEquals(3, count.get())
            assertEquals(count.get(), content.lines().count(String::isNotEmpty))
            for (value in planted + listOf(key, "127.0.0.1", "http")) assertFalse(value in content, "accounting contains content")
        }
    }

    @Test fun `accounting observes retry and success as two sent requests`() {
        val path = temp.resolve("retry.jsonl")
        server({ exchange, n -> if (n == 1) exchange.reply(429, "transient") else exchange.sse(success()) },
            attemptObserver = accounting(path)) { provider, count ->
            provider.generate(request()) {}
            val rows = Files.readAllLines(path)
            assertEquals(count.get(), rows.size)
            assertEquals(2, count.get())
            assertTrue(rows.first().contains("\"outcome\":\"failed\""))
        }
    }

    @Test fun `accounting records refusal reported by adapter`() {
        val path = temp.resolve("refusal.jsonl")
        server({ exchange, _ -> exchange.reply(400, "{\"error\":{\"code\":\"cyber_policy\"}}") },
            attemptObserver = accounting(path)) { provider, count ->
            assertEquals(ModelFailureKind.REFUSAL, assertFailsWith<ModelProviderException> { provider.generate(request()) {} }.kind)
            assertEquals(count.get(), Files.readAllLines(path).size)
            assertTrue(Files.readString(path).contains("\"outcome\":\"refused\""))
        }
    }

    @Test fun `accounting records timeout for a sent silent stream`() {
        val path = temp.resolve("timeout.jsonl")
        val release = CountDownLatch(1)
        server({ exchange, _ -> exchange.beginSse(); exchange.responseBody.flush(); release.await(3, TimeUnit.SECONDS) },
            attemptObserver = accounting(path)) { provider, count ->
            try {
                val limits = ModelCallLimits(streamIdleTimeout = Duration.ofMillis(100), overallTimeout = Duration.ofSeconds(2))
                assertEquals(ModelFailureKind.TIMEOUT,
                    assertFailsWith<ModelProviderException> { provider.generate(request(limits)) {} }.kind)
                assertEquals(count.get(), Files.readAllLines(path).size)
                assertTrue(Files.readString(path).contains("\"outcome\":\"timed_out\""))
            } finally { release.countDown() }
        }
    }

    @Test fun `accounting records cancellation during a silent stream`() {
        val path = temp.resolve("cancel-stream.jsonl")
        val source = AgentCancellationSource()
        val release = CountDownLatch(1)
        server({ exchange, _ ->
            exchange.beginSse(); exchange.responseBody.write(events(text("started")).toByteArray()); exchange.responseBody.flush()
            release.await(3, TimeUnit.SECONDS)
        }, attemptObserver = accounting(path)) { provider, count ->
            try {
                val req = ModelRequest(request().messages, cancellation = source.cancellation)
                assertEquals(ModelFailureKind.CANCELLED, assertFailsWith<ModelProviderException> {
                    provider.generate(req) { if (it is ModelEvent.TextDelta) source.cancel() }
                }.kind)
                assertEquals(count.get(), Files.readAllLines(path).size)
                assertTrue(Files.readString(path).contains("\"outcome\":\"cancelled\""))
            } finally { release.countDown() }
        }
    }

    @Test fun `accounting writes interrupt cancellation and restores interrupt flag`() {
        val path = temp.resolve("interrupt.jsonl")
        val clientThread = AtomicReference<Thread>()
        val release = CountDownLatch(1)
        server({ exchange, _ ->
            exchange.beginSse(); exchange.responseBody.flush()
            Thread.sleep(80)
            clientThread.get().interrupt()
            release.await(3, TimeUnit.SECONDS)
        }, attemptObserver = accounting(path)) { provider, count ->
            clientThread.set(Thread.currentThread())
            try {
                assertEquals(ModelFailureKind.CANCELLED,
                    assertFailsWith<ModelProviderException> { provider.generate(request()) {} }.kind)
                assertTrue(Thread.currentThread().isInterrupted)
                Thread.interrupted()
                assertEquals(count.get(), Files.readAllLines(path).size)
                assertTrue(Files.readString(path).contains("\"outcome\":\"cancelled\""))
            } finally {
                Thread.interrupted()
                release.countDown()
            }
        }
    }

    @Test fun `accounting records only sent request when cancelled during retry wait`() {
        val path = temp.resolve("cancel-retry.jsonl")
        val source = AgentCancellationSource()
        server({ exchange, _ -> exchange.reply(429, "transient") }, attemptObserver = accounting(path)) { provider, count ->
            val req = ModelRequest(request().messages, cancellation = source.cancellation)
            assertEquals(ModelFailureKind.CANCELLED, assertFailsWith<ModelProviderException> {
                provider.generate(req) { if (it is ModelEvent.Retrying) source.cancel() }
            }.kind)
            assertEquals(1, count.get())
            assertEquals(count.get(), Files.readAllLines(path).size)
        }
    }

    @Test fun `accounting preserves usage when caller callback throws after usage event`() {
        val path = temp.resolve("callback.jsonl")
        server({ exchange, _ -> exchange.sse(events(text("answer"), chunk(finish = "stop"), usage(5, 2, 3), "[DONE]")) },
            attemptObserver = accounting(path)) { provider, count ->
            val sentinel = IllegalStateException("consumer stopped")
            assertSame(sentinel, assertFailsWith<IllegalStateException> {
                provider.generate(request()) { if (it is ModelEvent.Usage) throw sentinel }
            })
            assertEquals(count.get(), Files.readAllLines(path).size)
            val row = Json.parseToJsonElement(Files.readString(path).trim()).jsonObject
            assertEquals(5, row.getValue("inputTokens").jsonPrimitive.int)
            assertEquals(3, row.getValue("reasoningTokens").jsonPrimitive.int)
            assertEquals("failed", row.getValue("outcome").jsonPrimitive.content)
        }
    }

    @Test fun `oversized request is not reported because it was never sent`() {
        val path = temp.resolve("oversized.jsonl")
        server({ exchange, _ -> exchange.sse(success()) }, attemptObserver = accounting(path)) { provider, count ->
            val req = ModelRequest(listOf(ModelMessage(ModelRole.USER, "x".repeat(4096))), limits = ModelCallLimits(maxRequestBytes = 128))
            assertFailsWith<ModelProviderException> { provider.generate(req) {} }
            assertEquals(0, count.get())
            assertFalse(Files.exists(path))
        }
    }

    @Test fun `accounting keeps usage the service reported before the stream broke off`() {
        val path = temp.resolve("broken.jsonl")
        server({ exchange, _ -> exchange.sse(events(text("answer"), chunk(finish = "stop"), usage(5, 2, 3))) },
            attemptObserver = accounting(path)) { provider, count ->
            assertFailsWith<ModelProviderException> { provider.generate(request()) {} }
            val row = Json.parseToJsonElement(Files.readString(path).trim()).jsonObject
            assertEquals(1, count.get())
            assertEquals(listOf("5", "2", "3"),
                listOf("inputTokens", "outputTokens", "reasoningTokens").map { row.getValue(it).jsonPrimitive.content })
            assertEquals("failed", row.getValue("outcome").jsonPrimitive.content)
        }
    }

    @Test fun `observer interrupt is kept for the caller`() {
        server({ exchange, _ -> exchange.sse(success()) }, attemptObserver = { throw InterruptedException() }) { provider, _ ->
            try {
                assertEquals("hello", provider.generate(request()) {}.text)
                assertTrue(Thread.currentThread().isInterrupted)
            } finally { Thread.interrupted() }
        }
    }

    @Test fun `observer failure never changes provider response`() {
        server({ exchange, _ -> exchange.sse(success()) }, attemptObserver = { throw IllegalStateException("observer") }) { provider, count ->
            assertEquals("hello", provider.generate(request()) {}.text)
            assertEquals(1, count.get())
        }
    }

    private fun HttpExchange.beginSse() { responseHeaders.set("Content-Type", "text/event-stream; charset=utf-8"); sendResponseHeaders(200, 0) }
    private fun HttpExchange.sse(body: String) { beginSse(); responseBody.write(body.toByteArray()) }
    private fun HttpExchange.reply(status: Int, body: String) { sendResponseHeaders(status, body.toByteArray().size.toLong()); responseBody.write(body.toByteArray()) }
    private fun HttpExchange.replySplit(status: Int, parts: Pair<String, String>) {
        val first = parts.first.toByteArray(); val second = parts.second.toByteArray()
        sendResponseHeaders(status, (first.size + second.size).toLong())
        responseBody.write(first); responseBody.flush(); Thread.sleep(50)
        responseBody.write(second)
    }

    private fun server(
        handler: (HttpExchange, Int) -> Unit,
        effort: String? = null,
        attemptObserver: ((ModelAttempt) -> Unit)? = null,
        test: (ModelProvider, AtomicInteger) -> Unit,
    ) {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 4)
        val executor = Executors.newVirtualThreadPerTaskExecutor()
        val requests = AtomicInteger()
        val failures = ConcurrentLinkedQueue<Throwable>()
        server.executor = executor
        server.createContext("/") { exchange ->
            try { handler(exchange, requests.incrementAndGet()) }
            catch (failure: Throwable) { if (failure !is java.io.IOException) failures.add(failure) }
            finally { exchange.close() }
        }
        server.start()
        try {
            val configuration = OpenAiCompatibleConfiguration("http://127.0.0.1:${server.address.port}/v1", "fixture-model", key,
                allowLoopbackHttp = true, reasoningEffort = effort)
            // Every test checks that no request the server received went unreported.
            val reported = AtomicInteger()
            val observer = attemptObserver ?: { _: ModelAttempt -> reported.incrementAndGet(); Unit }
            test(OpenAiCompatibleModelProvider(configuration, observer), requests)
            if (attemptObserver == null) assertTrue(reported.get() >= requests.get(), "a sent request was not reported")
            failures.peek()?.let { throw AssertionError("Fixture server failed", it) }
        } finally { server.stop(0); executor.shutdownNow(); assertTrue(executor.awaitTermination(5, TimeUnit.SECONDS)) }
    }
}
