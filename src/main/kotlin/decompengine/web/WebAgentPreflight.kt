package decompengine.web

import com.sun.net.httpserver.HttpExchange
import decompengine.acp.AcpHarnessFactory
import decompengine.acp.AcpHarnessSelection
import decompengine.agent.AgentCancellation
import decompengine.builtin.BuiltinLoopLimits
import decompengine.oracle.core.OracleJson
import decompengine.oracle.core.StrictJsonLimits
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

/** Public view of the selected agent route: never its address, key or key file. */
internal data class WebAgentRouteSummary(
    val route: String,
    val model: String?,
    val reasoningEffort: String?,
    /** Only the built-in route has limits of its own. */
    val limits: BuiltinLoopLimits?,
    val usageUserLabel: String? = null,
) {
    companion object {
        fun from(selection: AcpHarnessSelection) = WebAgentRouteSummary(
            "builtin", selection.model, selection.reasoningEffort, selection.builtinLimits, selection.usageLabel,
        )
    }

    fun toJson() = buildJsonObject {
        put("route", route)
        put("model", model)
        put("reasoningEffort", reasoningEffort)
        put("usageRecordingEnabled", usageUserLabel != null)
        put("usageUserLabel", usageUserLabel)
        put("limits", limits?.let {
            buildJsonObject {
                put("maxContextBytes", it.maxContextBytes)
                put("maxToolResultBytes", it.maxToolResultBytes)
                put("maxInputTokens", it.maxInputTokens)
                put("maxOutputTokens", it.maxOutputTokens)
                put("requestTimeoutMillis", it.provider.requestTimeout.toMillis())
                put("streamIdleTimeoutMillis", it.provider.streamIdleTimeout.toMillis())
                put("overallTimeoutMillis", it.provider.overallTimeout.toMillis())
                put("maxRequestBytes", it.provider.maxRequestBytes)
                put("maxResponseBytes", it.provider.maxResponseBytes)
                put("maxProviderToolCalls", it.provider.maxToolCalls)
            }
        } ?: JsonNull)
    }
}

/** Public, fixed-vocabulary view of the last explicit agent preflight. */
internal data class WebAgentPreflightSnapshot(
    val status: String,
    val inspectionId: String?,
    val reasonCode: String?,
    val configurationIdentity: String? = null,
    val selection: WebAgentRouteSummary? = null,
)

/**
 * Thrown by an inspection that stopped because cancellation was requested. The coordinator reports a
 * cancelled result without a reason code, configuration identity or route summary.
 */
internal class WebAgentPreflightCancelled : IllegalStateException("agent preflight cancelled")

/**
 * Single-flight, operator-triggered agent preflight. Nothing here runs unless [start] is called, so
 * passive readiness never launches the configured agent. [inspect] performs the preflight and may
 * throw; its exception text, and anything it returns, is discarded so no environment or
 * configuration value can reach a response.
 */
internal class WebAgentPreflight(
    private val configurationIdentity: () -> String?,
    private val routeSummary: () -> WebAgentRouteSummary? = { null },
    private val inspect: (AgentCancellation) -> Unit,
) : AutoCloseable {
    constructor(inspect: (AgentCancellation) -> Unit) : this({ null }, { null }, inspect)

    sealed interface Start {
        data class Started(val snapshot: WebAgentPreflightSnapshot) : Start
        data class Busy(val snapshot: WebAgentPreflightSnapshot) : Start
        data object Closed : Start
    }

    private val lock = Any()
    private var current = WebAgentPreflightSnapshot("idle", null, null)
    private var closed = false
    private var worker: Thread? = null
    private val cancelled = AtomicBoolean(false)

    fun snapshot(): WebAgentPreflightSnapshot = synchronized(lock) { current }

    fun start(): Start = synchronized(lock) {
        if (closed || cancelled.get()) return Start.Closed
        if (current.status == "inspecting") return Start.Busy(current)
        val id = UUID.randomUUID().toString().replace("-", "")
        val running = WebAgentPreflightSnapshot("inspecting", id, null)
        current = running
        try {
            val started = Thread({ run(id) }, "decomp-web-agent-preflight").apply { isDaemon = true }
            worker = started
            started.start()
        } catch (_: Throwable) {
            current = WebAgentPreflightSnapshot("failed", id, REASON_FAILED)
        }
        Start.Started(current)
    }

    private fun run(id: String) {
        val outcome = try {
            inspect(AgentCancellation { cancelled.get() })
            WebAgentPreflightSnapshot("ready", id, null, knownConfigurationIdentity(), knownRouteSummary())
        } catch (_: WebAgentPreflightCancelled) {
            WebAgentPreflightSnapshot("cancelled", id, null)
        } catch (_: Throwable) {
            WebAgentPreflightSnapshot("failed", id, REASON_FAILED, knownConfigurationIdentity(), knownRouteSummary())
        }
        synchronized(lock) {
            if (current.inspectionId == id) current = if (cancelled.get())
                WebAgentPreflightSnapshot("cancelled", id, null) else outcome
        }
    }

    private fun knownConfigurationIdentity(): String? = try { configurationIdentity() } catch (_: Throwable) { null }
    private fun knownRouteSummary(): WebAgentRouteSummary? = try { routeSummary() } catch (_: Throwable) { null }

    /** Publish cancellation without waiting; close retains the provider-owned cleanup lifetime. */
    fun requestStop() {
        cancelled.set(true)
        synchronized(lock) { closed = true }
    }

    override fun close() {
        requestStop()
        val running = synchronized(lock) { worker }
        check(running !== Thread.currentThread()) { "Inspection cannot await its own shutdown" }
        var interrupted = Thread.currentThread().isInterrupted
        // Cancellation can require provider cleanup. Do not invent a shorter web shutdown budget.
        while (running?.isAlive == true) {
            try { running.join() } catch (_: InterruptedException) { interrupted = true }
        }
        if (interrupted) Thread.currentThread().interrupt()
    }

    companion object { const val REASON_FAILED = "AGENT_PREFLIGHT_FAILED" }
}

/**
 * Explicit inspection of the configured model route: its settings and private key file first, then host readiness.
 * It never contacts the model. An invalid setting fails the inspection and withdraws earlier readiness answers;
 * only a public identity is retained.
 */
internal class WebAgentRouteInspection(
    private val environment: Map<String, String>,
    private val readiness: WebHarnessReadinessProjector,
) : (AgentCancellation) -> Unit {
    private class Selected(val identity: String, val summary: WebAgentRouteSummary)
    @Volatile private var selected: Selected? = null

    override fun invoke(cancellation: AgentCancellation) {
        selected = null
        val selection = try {
            AcpHarnessFactory.fromEnvironment(environment)
        } catch (failure: Exception) {
            readiness.invalidate()
            throw failure
        }
        selected = Selected(selection.provenance.stableDescriptor, WebAgentRouteSummary.from(selection))
        if (!cancellation.isCancellationRequested()) readiness.inspect()
    }

    fun configurationIdentity(): String? = selected?.identity
    fun routeSummary(): WebAgentRouteSummary? = selected?.summary
}

/** This explicit inspection has no resource version or idempotent replay contract. */
internal fun requireAgentPreflightMutationHeaders(names: Set<String>) {
    val unsupported = setOf("if-match", "if-none-match", "if-modified-since", "if-unmodified-since", "idempotency-key")
    if (names.any { it.lowercase(java.util.Locale.ROOT) in unsupported }) {
        throw WebAccessDenied(400, "INVALID_HEADER", "Agent inspections do not accept resource preconditions or idempotency keys.")
    }
}

/** `GET`/`POST /api/v1/agent/preflight`: read the last result, or explicitly start one inspection. */
internal class WebAgentPreflightController(
    private val access: LocalWebAccess,
    private val preflight: WebAgentPreflight,
    private val basePath: String,
) {
    fun handle(exchange: HttpExchange) {
        val post = exchange.requestMethod == "POST"
        if (post) access.authorize(exchange, WebEndpointPolicy.jsonMutation("POST"))
        else access.authorize(exchange, WebEndpointPolicy.privateRead())
        requireNoWebApiQuery(exchange); requireJsonAccept(exchange)
        if (!post) {
            send(exchange, 200, preflight.snapshot())
            return
        }
        requireAgentPreflightMutationHeaders(exchange.requestHeaders.keys)
        readRequest(exchange)
        when (val started = preflight.start()) {
            is WebAgentPreflight.Start.Started -> {
                exchange.responseHeaders.set("Location", "${basePath}api/v1/agent/preflight")
                send(exchange, 202, started.snapshot)
            }
            is WebAgentPreflight.Start.Busy ->
                throw WebAccessDenied(409, "AGENT_PREFLIGHT_IN_PROGRESS", "An agent inspection is already running. Read its result.")
            WebAgentPreflight.Start.Closed ->
                throw WebAccessDenied(503, "AGENT_PREFLIGHT_UNAVAILABLE", "The server is stopping.")
        }
    }

    private fun send(exchange: HttpExchange, status: Int, snapshot: WebAgentPreflightSnapshot) {
        sendWebApiResponse(exchange, status, "agentPreflight", buildJsonObject {
            put("status", snapshot.status)
            put("inspectionId", snapshot.inspectionId?.let { JsonPrimitive(it) } ?: JsonNull)
            put("reasonCode", snapshot.reasonCode?.let { JsonPrimitive(it) } ?: JsonNull)
            put("selection", snapshot.selection?.toJson() ?: JsonNull)
        })
    }

    private fun readRequest(exchange: HttpExchange) {
        val lengths = exchange.requestHeaders["Content-Length"]
        if (lengths != null && (lengths.size != 1 || !lengths.single().matches(Regex("0|[1-9][0-9]{0,18}")) || lengths.single().toLongOrNull() == null)) {
            throw WebAccessDenied(400, "INVALID_HEADER", "The request length is invalid.")
        }
        if (lengths != null && lengths.single().toLong() > 1024) throw WebAccessDenied(413, "BODY_TOO_LARGE", "The inspection request exceeds its byte limit.")
        val bytes = exchange.requestBody.use { it.readNBytes(1025) }
        if (bytes.size > 1024) throw WebAccessDenied(413, "BODY_TOO_LARGE", "The inspection request exceeds its byte limit.")
        val value = try { OracleJson.parse(bytes, StrictJsonLimits(1024, 1024, 4, 16, 128, 512, 32)) }
            catch (_: Exception) { throw WebAccessDenied(400, "MALFORMED_JSON", "The inspection request must be a bounded JSON object.") }
        if (value !is JsonObject || value.keys != setOf("action") || value["action"] != JsonPrimitive("inspect"))
            throw WebAccessDenied(422, "VALIDATION_FAILED", "The inspection request must contain only action: inspect.")
    }
}
