package decompengine.acp

import org.junit.jupiter.api.extension.ExtendWith
import com.agentclientprotocol.model.EnvVariable
import com.agentclientprotocol.model.SessionUpdate
import com.agentclientprotocol.model.ToolCallContent
import com.agentclientprotocol.model.ToolCallId
import com.agentclientprotocol.model.ToolCallStatus
import com.agentclientprotocol.model.ToolKind
import com.agentclientprotocol.protocol.AcpExpectedError
import decompengine.agent.AgentAccessPolicy
import decompengine.agent.AgentCancellation
import decompengine.agent.AgentCancellationSource
import decompengine.agent.AgentExecutionRequest
import decompengine.agent.AgentOperation
import decompengine.agent.AgentWorkspaceRoot
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.security.MessageDigest
import java.time.Duration
import java.util.concurrent.CancellationException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.io.path.createTempDirectory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking

@ExtendWith(AcpHostMountChurnRestartReport::class)
class AcpTerminalBrokerTest {
    @Test
    fun `capability is the immutable intersection of workflow policy and verified boundary`() {
        val fixture = terminalFixture()
        val audit = AcpTerminalAuditRecorder()

        val disabledWithoutPolicy = fixture.boundary.openTerminalBroker(
            fixture.request,
            AgentCancellation.NONE,
            null,
            emptyMap(),
            audit,
        )
        assertFalse(disabledWithoutPolicy.capability)
        disabledWithoutPolicy.close()

        val deniedRequest = request(fixture.root, execute = false)
        val disabledByWorkflow = fixture.boundary.openTerminalBroker(
            deniedRequest,
            AgentCancellation.NONE,
            fixture.policy,
            emptyMap(),
            audit,
        )
        assertFalse(disabledByWorkflow.capability)
        disabledByWorkflow.close()

        val enabled = fixture.boundary.openTerminalBroker(
            fixture.request,
            AgentCancellation.NONE,
            fixture.policy,
            emptyMap(),
            audit,
        )
        assertTrue(enabled.capability)
        enabled.bindSession(SESSION)
        assertTrue(enabled.capability, "session binding may not drift the advertised capability")
        enabled.close()
        fixture.boundary.close()
    }

    @Test
    fun `exact argv cwd and environment mismatches fail before launch without secret disclosure`() {
        runBlocking {
        val fixture = terminalFixture(environment = mapOf("MODE" to "safe"))
        val audit = AcpTerminalAuditRecorder(networkIsolated = true)
        val broker = broker(fixture, audit)
        broker.bindSession(SESSION)

        val denied = listOf<suspend () -> Unit>(
            { broker.create(SESSION, "/usr/bin/false", fixture.args, fixture.root.path.toString(), fixture.env, null) },
            { broker.create(SESSION, fixture.command, fixture.args + "extra", fixture.root.path.toString(), fixture.env, null) },
            { broker.create(SESSION, fixture.command, fixture.args, fixture.root.path.resolve(".").toString() + "/../x", fixture.env, null) },
            { broker.create(SESSION, fixture.command, fixture.args, fixture.root.path.toString(), listOf(EnvVariable("MODE", "other")), null) },
            { broker.create(SESSION, fixture.command, fixture.args, fixture.root.path.toString(), listOf(EnvVariable("API_TOKEN", "do-not-log")), null) },
        )
        denied.forEach { attempt -> assertFailsWith<AcpExpectedError> { attempt() } }

        val collisionRecordStart = audit.snapshot().size
        assertFailsWith<AcpExpectedError> {
            broker.create(
                SESSION,
                "/audit-partition",
                listOf("tail"),
                fixture.root.path.toString(),
                emptyList(),
                null,
            )
        }
        assertFailsWith<AcpExpectedError> {
            broker.create(
                SESSION,
                "/audit-partition\u0000tail",
                emptyList(),
                fixture.root.path.toString(),
                emptyList(),
                null,
            )
        }
        val partitionedRequests = audit.snapshot().drop(collisionRecordStart)
        assertEquals(2, partitionedRequests.size)
        assertTrue(
            partitionedRequests.map { it.requestSha256 }.distinct().size == 2,
            "tagged length-delimited audit encoding must distinguish command/argv repartitioning",
        )

        assertTrue(fixture.boundary.evidence(fixture.policy).launches.isEmpty())
        assertTrue(audit.snapshot().all { it.outcome == AcpTerminalAuditOutcome.DENIED })
        assertFalse(audit.snapshot().toString().contains(fixture.root.path.toString()))
        assertFalse(audit.snapshot().toString().contains("do-not-log"))

        val copiedOuterValue = terminalFixture(environment = mapOf("MODE" to "opaque-agent-value"))
        assertFailsWith<IllegalArgumentException> {
            copiedOuterValue.boundary.openTerminalBroker(
                copiedOuterValue.request,
                AgentCancellation.NONE,
                copiedOuterValue.policy,
                mapOf(
                    "OUTER_VALUE" to AcpEnvironmentValue(
                        "opaque-agent-value",
                        AcpEnvironmentProvenance.SECRET,
                    ),
                ),
                AcpTerminalAuditRecorder(),
            )
        }
        val argvSecret = terminalFixture(mode = "prefix-opaque-agent-value-suffix")
        assertFailsWith<IllegalArgumentException> {
            argvSecret.boundary.openTerminalBroker(
                argvSecret.request,
                AgentCancellation.NONE,
                argvSecret.policy,
                mapOf(
                    "OUTER_VALUE" to AcpEnvironmentValue(
                        "opaque-agent-value",
                        AcpEnvironmentProvenance.SECRET,
                    ),
                ),
                AcpTerminalAuditRecorder(),
            )
        }
        val publicValueBroker = argvSecret.boundary.openTerminalBroker(
            argvSecret.request,
            AgentCancellation.NONE,
            argvSecret.policy,
            mapOf(
                "OUTER_VALUE" to AcpEnvironmentValue(
                    "opaque-agent-value",
                    AcpEnvironmentProvenance.PUBLIC,
                ),
            ),
            AcpTerminalAuditRecorder(),
        )
        assertTrue(publicValueBroker.capability)
        publicValueBroker.close()
        broker.close()
        fixture.boundary.close()
        copiedOuterValue.boundary.close()
        argvSecret.boundary.close()
        Unit
        }
    }

    @Test
    fun `terminal lifecycle requires tool binding truncates output and invalidates release`() {
        runBlocking {
        val fixture = terminalFixture(
            mode = "terminal-output",
            retainedBytes = 8,
        )
        val audit = AcpTerminalAuditRecorder(networkIsolated = true)
        val broker = broker(fixture, audit)
        broker.bindSession(SESSION)

        val terminalId = broker.create(
            SESSION,
            fixture.command,
            fixture.args,
            fixture.root.path.toString(),
            fixture.env,
            8u,
        ).terminalId
        assertFailsWith<AcpExpectedError> { broker.output(SESSION, terminalId) }
        broker.observeToolCall(SESSION, terminalUpdate("tool-1", terminalId))

        val exit = broker.waitForExit(SESSION, terminalId)
        assertEquals(0u, exit.exitCode)
        val output = broker.output(SESSION, terminalId)
        assertEquals("89abcdef", output.output)
        assertTrue(output.truncated)
        broker.release(SESSION, terminalId)
        assertFailsWith<AcpExpectedError> { broker.release(SESSION, terminalId) }
        broker.close()
        fixture.boundary.close()

        val records = audit.snapshot()
        assertEquals(
            listOf(
                AcpTerminalAuditReason.LAUNCH_AUTHORIZED,
                AcpTerminalAuditReason.CREATED,
                AcpTerminalAuditReason.UNBOUND_TERMINAL,
                AcpTerminalAuditReason.TOOL_BOUND,
                AcpTerminalAuditReason.EXIT_OBSERVED,
                AcpTerminalAuditReason.OUTPUT_OBSERVED,
                AcpTerminalAuditReason.RELEASED,
                AcpTerminalAuditReason.UNKNOWN_TERMINAL,
            ),
            records.map { it.reason },
        )
        assertEquals(records.indices.map { it.toLong() }, records.map { it.sequence - records.first().sequence })
        assertTrue(records.all { it.networkIsolated })
        val unbound = records.single { it.reason == AcpTerminalAuditReason.UNBOUND_TERMINAL }
        assertEquals(AcpTerminalAuditOutcome.DENIED, unbound.outcome)
        assertEquals(null, unbound.toolCallIdSha256)
        // Exit and output observations carry the same bounded counts: 16 bytes produced, 8 retained, truncated.
        listOf(AcpTerminalAuditReason.EXIT_OBSERVED, AcpTerminalAuditReason.OUTPUT_OBSERVED).forEach { reason ->
            val observed = records.single { it.reason == reason }
            assertEquals(AcpTerminalAuditOutcome.ALLOWED, observed.outcome, reason.name)
            assertEquals(16L, observed.producedOutputBytes, reason.name)
            assertEquals(8, observed.retainedOutputBytes, reason.name)
            assertEquals(true, observed.outputTruncated, reason.name)
            assertNotNull(observed.toolCallIdSha256, reason.name)
            assertEquals(records.single { it.reason == AcpTerminalAuditReason.CREATED }.terminalIdSha256, observed.terminalIdSha256)
        }
        assertEquals(AcpTerminalAuditOutcome.DENIED, records.last().outcome)
        }
    }

    @Test
    fun `coroutine cancellation of a wait is a cancellation and not a refusal and leaves the terminal releasable`() {
        runBlocking {
        // Long enough that only the kill below can end the fixture process.
        val fixture = terminalFixture(mode = "escape", durationMillis = 20_000)
        val audit = AcpTerminalAuditRecorder()
        try {
            broker(fixture, audit).use { broker ->
                broker.bindSession(SESSION)
                val terminalId = broker.create(
                    SESSION,
                    fixture.command,
                    fixture.args,
                    fixture.root.path.toString(),
                    emptyList(),
                    null,
                ).terminalId
                broker.observeToolCall(SESSION, terminalUpdate("tool-1", terminalId))

                // Undispatched: the wait runs on this thread up to its one suspension point, so it is
                // already polling the terminal when the caller cancels it.
                val waiting = async(start = CoroutineStart.UNDISPATCHED) { broker.waitForExit(SESSION, terminalId) }
                waiting.cancel(CancellationException("caller stopped"))
                // Cancelling the caller does not stop the terminal: the wait ends when the terminal does.
                broker.kill(SESSION, terminalId)
                val failure = assertFailsWith<Throwable> { waiting.await() }

                assertTrue(failure is CancellationException, failure.toString())
                assertFalse(failure is AcpExpectedError)
                assertEquals("caller stopped", failure.message)
                // The cancelled wait refused nothing: the same session still owns and can release the terminal.
                broker.release(SESSION, terminalId)
                assertFailsWith<AcpExpectedError> { broker.output(SESSION, terminalId) }
            }
        } finally {
            fixture.boundary.close()
        }
        val reasons = audit.snapshot().map { it.reason }
        assertTrue(AcpTerminalAuditReason.RELEASED in reasons, reasons.toString())
        // The wait never returned an exit to its cancelled caller, so it recorded no observation.
        assertFalse(AcpTerminalAuditReason.EXIT_OBSERVED in reasons, reasons.toString())
        }
    }

    @Test
    fun `invocation deadline that expires after creation ends a terminal long before its own time limit`() {
        runBlocking {
        val ownLimit = Duration.ofSeconds(60)
        val scope = AtomicReference<AcpSandboxScopeIdentity?>()
        val fixture = terminalFixture(
            mode = "terminal-sleep",
            durationMillis = ownLimit.toMillis(),
            scopeObserver = AcpSandboxScopeObserver(scope::set),
        )
        val audit = AcpTerminalAuditRecorder()
        val invocationExpired = AtomicBoolean(false)
        val checkpointsAfterExpiry = AtomicInteger()
        var broker: AcpTerminalBroker? = null
        try {
            // The checkpoint is the caller's invocation deadline. It is the only thing that changes in this case.
            val opened = fixture.boundary.openTerminalBroker(
                fixture.request,
                AgentCancellation.NONE,
                fixture.policy,
                emptyMap(),
                audit,
            ) {
                if (invocationExpired.get()) {
                    checkpointsAfterExpiry.incrementAndGet()
                    throw InvocationDeadlineExpired()
                }
            }
            broker = opened
            opened.bindSession(SESSION)
            val terminalId = opened.create(
                SESSION,
                fixture.command,
                fixture.args,
                fixture.root.path.toString(),
                emptyList(),
                null,
            ).terminalId
            opened.observeToolCall(SESSION, terminalUpdate("tool-deadline", terminalId))
            val cgroup = assertNotNull(scope.get(), "the terminal launch never reported its scope").cgroupPath
            assertTrue(Files.isDirectory(cgroup), "the sleeping terminal must be running before the deadline expires")
            assertTrue(audit.snapshot().none { it.reason == AcpTerminalAuditReason.TIMEOUT })

            val expiredAt = System.nanoTime()
            invocationExpired.set(true)
            // No broker call is made here: only the broker's own polling can notice the expired checkpoint.
            val noticeBy = expiredAt + Duration.ofSeconds(5).toNanos()
            while (audit.snapshot().none { it.reason == AcpTerminalAuditReason.TIMEOUT } && System.nanoTime() < noticeBy) {
                TimeUnit.MILLISECONDS.sleep(5)
            }
            val records = audit.snapshot()
            val timeout = records.singleOrNull { it.reason == AcpTerminalAuditReason.TIMEOUT }
                ?: throw AssertionError("the expired invocation deadline never ended the terminal; reasons=${records.map { it.reason }}")
            assertTrue(checkpointsAfterExpiry.get() >= 1)
            assertEquals(AcpTerminalAuditOutcome.FAILED, timeout.outcome)
            assertEquals(
                listOf(
                    AcpTerminalAuditReason.LAUNCH_AUTHORIZED,
                    AcpTerminalAuditReason.CREATED,
                    AcpTerminalAuditReason.TOOL_BOUND,
                    AcpTerminalAuditReason.TIMEOUT,
                ),
                records.map { it.reason },
            )
            val created = records.single { it.reason == AcpTerminalAuditReason.CREATED }
            assertTrue(created.sequence < timeout.sequence)
            assertEquals(created.terminalIdSha256, timeout.terminalIdSha256)

            // Release waits for the proven sandbox cleanup and does not consult the expired checkpoint.
            opened.release(SESSION, terminalId)
            val cleanedAfter = Duration.ofNanos(System.nanoTime() - expiredAt)
            assertTrue(cleanedAfter < Duration.ofSeconds(15), "cleanup took $cleanedAfter")
            assertTrue(cleanedAfter < ownLimit.dividedBy(2), "cleanup must not wait for the terminal's own timer")
            assertFalse(Files.exists(cgroup, NOFOLLOW_LINKS), "the terminal scope outlived the invocation deadline")
            assertEquals(
                listOf(AcpTerminalAuditReason.TIMEOUT, AcpTerminalAuditReason.RELEASED),
                audit.snapshot().map { it.reason }.takeLast(2),
            )
            // A later callback still meets the expired checkpoint and is refused with the caller's own failure.
            assertFailsWith<InvocationDeadlineExpired> {
                opened.create(SESSION, fixture.command, fixture.args, fixture.root.path.toString(), emptyList(), null)
            }
            assertEquals(1, fixture.boundary.evidence(fixture.policy).launches.size)
        } finally {
            try { broker?.close() } finally { fixture.boundary.close() }
        }
        }
    }

    @Test
    fun `kill is idempotent while release and cross-session ids are strict`() {
        runBlocking {
        val fixture = terminalFixture(mode = "terminal-sleep")
        val killAudit = AcpTerminalAuditRecorder()
        withOwnedTerminalFixture(fixture, killAudit) { broker ->
            // The outer prepared/admitted fixture initializes the native boundary before these
            // exact population baselines. Every injected refusal still performs one create only.
            requireFailedCreateFixtureCleanup()
            broker.bindSession(SESSION)
            val terminalId = broker.create(
                SESSION,
                fixture.command,
                fixture.args,
                fixture.root.path.toString(),
                emptyList(),
                null,
            ).terminalId
            broker.observeToolCall(SESSION, terminalUpdate("tool-1", terminalId))

            broker.kill(SESSION, terminalId)
            broker.kill(SESSION, terminalId)
            // A killed terminal stays observable until release: its output and its signal exit are both reported.
            val killedOutput = broker.output(SESSION, terminalId)
            assertEquals("", killedOutput.output)
            assertFalse(killedOutput.truncated)
            val killedStatus = assertNotNull(killedOutput.exitStatus)
            assertEquals(null, killedStatus.exitCode)
            assertTrue(killedStatus.signal in setOf("SIGTERM", "SIGKILL"))
            val killedExit = broker.waitForExit(SESSION, terminalId)
            assertEquals(null, killedExit.exitCode)
            assertEquals(killedStatus.signal, killedExit.signal)
            broker.release(SESSION, terminalId)
            assertFailsWith<AcpExpectedError> { broker.output(SESSION, terminalId) }
        }
        val killRecords = killAudit.snapshot()
        assertEquals(
            listOf(
                AcpTerminalAuditReason.LAUNCH_AUTHORIZED,
                AcpTerminalAuditReason.CREATED,
                AcpTerminalAuditReason.TOOL_BOUND,
                AcpTerminalAuditReason.KILLED,
                AcpTerminalAuditReason.KILLED,
                AcpTerminalAuditReason.OUTPUT_OBSERVED,
                AcpTerminalAuditReason.EXIT_OBSERVED,
                AcpTerminalAuditReason.RELEASED,
                AcpTerminalAuditReason.UNKNOWN_TERMINAL,
            ),
            killRecords.map { it.reason },
        )
        killRecords.filter {
            it.reason in setOf(
                AcpTerminalAuditReason.KILLED,
                AcpTerminalAuditReason.OUTPUT_OBSERVED,
                AcpTerminalAuditReason.EXIT_OBSERVED,
            )
        }.also { assertEquals(4, it.size) }.forEach { record ->
            assertEquals(AcpTerminalAuditOutcome.ALLOWED, record.outcome, record.reason.name)
            assertEquals(0L, record.producedOutputBytes, record.reason.name)
            assertEquals(0, record.retainedOutputBytes, record.reason.name)
            assertEquals(false, record.outputTruncated, record.reason.name)
            assertNotNull(record.toolCallIdSha256, record.reason.name)
        }

        // A forged create must latch the broker failure before policy validation or launch. The
        // production raw-frame guard provides the corresponding pre-SDK-dispatch guarantee.
        val crossSessionCreateFixture = terminalFixture(mode = "terminal-sleep")
        val crossSessionCreateAudit = AcpTerminalAuditRecorder()
        withOwnedTerminalFixture(crossSessionCreateFixture, crossSessionCreateAudit) { crossSessionCreateBroker ->
            crossSessionCreateBroker.bindSession(SESSION)
            assertFailsWith<AcpProtocolFailure> {
                crossSessionCreateBroker.create(
                    "other-session",
                    crossSessionCreateFixture.command,
                    crossSessionCreateFixture.args,
                    crossSessionCreateFixture.root.path.toString(),
                    emptyList(),
                    null,
                )
            }
            assertFailsWith<AcpProtocolFailure> {
                crossSessionCreateBroker.create(
                    SESSION,
                    crossSessionCreateFixture.command,
                    crossSessionCreateFixture.args,
                    crossSessionCreateFixture.root.path.toString(),
                    emptyList(),
                    null,
                )
            }
            assertTrue(crossSessionCreateAudit.snapshot().any {
                it.reason == AcpTerminalAuditReason.CROSS_SESSION
            })
            assertTrue(crossSessionCreateFixture.boundary.evidence(crossSessionCreateFixture.policy).launches.isEmpty())
        }

        // A cross-session reference is a fatal protocol violation. Verify it on a separate
        // session instead of incorrectly expecting later callbacks to recover from that failure.
        val crossSessionFixture = terminalFixture(mode = "terminal-sleep")
        withOwnedTerminalFixture(crossSessionFixture) { crossSessionBroker ->
            crossSessionBroker.bindSession(SESSION)
            val crossSessionTerminal = crossSessionBroker.create(
                SESSION,
                crossSessionFixture.command,
                crossSessionFixture.args,
                crossSessionFixture.root.path.toString(),
                emptyList(),
                null,
            ).terminalId
            crossSessionBroker.observeToolCall(SESSION, terminalUpdate("tool-cross", crossSessionTerminal))
            assertFailsWith<AcpProtocolFailure> {
                crossSessionBroker.output("other-session", crossSessionTerminal)
            }
            assertFailsWith<AcpProtocolFailure> {
                crossSessionBroker.output(SESSION, crossSessionTerminal)
            }
        }
        }
    }

    @Test
    fun `timeout output limit cancellation and close terminate process trees`() {
        runBlocking {
        // Fixture setup is eager: every successfully created boundary needs one close attempt,
        // including when a later setup or broker admission fails before its case reaches close.
        val unclosedBoundaries = linkedSetOf<LinuxBubblewrapBoundary>()
        fun retain(fixture: TerminalFixture): TerminalFixture = fixture.also { unclosedBoundaries.add(it.boundary) }
        var primaryFailure: Throwable? = null
        try {
            val cases = listOf(
                retain(terminalFixture(
                    mode = "escape",
                    // Launch attestation and the live probe share this wall budget.
                    durationMillis = 2_000,
                )) to AcpTerminalAuditReason.TIMEOUT,
                retain(terminalFixture(
                    mode = "terminal-flood",
                    maximumProducedBytes = 1024,
                )) to AcpTerminalAuditReason.OUTPUT_LIMIT,
                retain(terminalFixture(
                    mode = "terminal-burst-exit",
                    maximumProducedBytes = 1024,
                )) to AcpTerminalAuditReason.OUTPUT_LIMIT,
            )
            cases.forEachIndexed { caseIndex, (fixture, expectedTerminationReason) ->
                val audit = AcpTerminalAuditRecorder()
                val completion = broker(fixture, audit).use { broker ->
                    broker.bindSession(SESSION)
                    val terminalId = try {
                        broker.create(
                            SESSION,
                            fixture.command,
                            fixture.args,
                            fixture.root.path.toString(),
                            emptyList(),
                            null,
                        ).terminalId
                    } catch (failure: Throwable) {
                        // Fixed case ordinal plus the existing bounded, redacted audit projection.
                        // Diagnostic failure must not replace the original refusal or skip cleanup.
                        try {
                            failure.addSuppressed(AssertionError(
                                "terminal-create case-index=$caseIndex ${audit.launchFailureContext()}",
                            ))
                        } catch (_: Throwable) { }
                        throw failure
                    }
                    broker.observeToolCall(SESSION, terminalUpdate("tool-1", terminalId))
                    val exited = broker.waitForExit(SESSION, terminalId)
                    broker.release(SESSION, terminalId)
                    exited
                }
                // Remove before close so this fixture owner never repeats an already-attempted close.
                unclosedBoundaries.remove(fixture.boundary)
                fixture.boundary.close()
                val records = audit.snapshot()
                val authorized = records.single { it.reason == AcpTerminalAuditReason.LAUNCH_AUTHORIZED }
                val created = records.single { it.reason == AcpTerminalAuditReason.CREATED }
                assertTrue(authorized.sequence < created.sequence)
                assertTrue(records.any { it.reason == expectedTerminationReason })
                if (fixture.args.single() == "terminal-burst-exit") {
                    assertEquals(null, completion.exitCode, "fast overflow must not be reported as a clean root exit")
                    val limited = records.single { it.reason == AcpTerminalAuditReason.OUTPUT_LIMIT }
                    assertTrue(created.sequence < limited.sequence, "CREATED must causally precede output-limit evidence")
                }
            }
        } catch (failure: Throwable) {
            primaryFailure = failure
            throw failure
        } finally {
            var recordedFailure = primaryFailure
            unclosedBoundaries.forEach { boundary ->
                try {
                    boundary.close()
                } catch (cleanupFailure: Throwable) {
                    val recorded = recordedFailure
                    if (recorded == null) recordedFailure = cleanupFailure
                    else if (recorded !== cleanupFailure) recorded.addSuppressed(cleanupFailure)
                }
            }
            // Preserve the original refusal, including its bounded witness; retain cleanup failures too.
            if (primaryFailure == null) recordedFailure?.let { throw it }
        }

        val cancellation = AgentCancellationSource()
        val fixture = terminalFixture(mode = "terminal-sleep")
        val broker = fixture.boundary.openTerminalBroker(
            fixture.request,
            cancellation.cancellation,
            fixture.policy,
            emptyMap(),
            AcpTerminalAuditRecorder(),
        )
        broker.bindSession(SESSION)
        val terminalId = broker.create(
            SESSION,
            fixture.command,
            fixture.args,
            fixture.root.path.toString(),
            emptyList(),
            null,
        ).terminalId
        broker.observeToolCall(SESSION, terminalUpdate("tool-cancel", terminalId))
        cancellation.cancel()
        broker.close()
        fixture.boundary.close()

        val postAuthorizationCancellation = AgentCancellationSource()
        val postAuthorizationFixture = terminalFixture(mode = "terminal-sleep")
        val postAuthorizationAudit = AcpTerminalAuditRecorder()
        val postAuthorizationBroker = postAuthorizationFixture.boundary.openTerminalBroker(
            postAuthorizationFixture.request,
            postAuthorizationCancellation.cancellation,
            postAuthorizationFixture.policy,
            emptyMap(),
            postAuthorizationAudit,
        )
        postAuthorizationBroker.bindSession(SESSION)
        val postAuthorizationExecutor = Executors.newSingleThreadExecutor()
        try {
            val postAuthorizationCreate = postAuthorizationExecutor.submit<String> {
                runBlocking {
                    postAuthorizationBroker.create(
                        SESSION,
                        postAuthorizationFixture.command,
                        postAuthorizationFixture.args,
                        postAuthorizationFixture.root.path.toString(),
                        emptyList(),
                        null,
                    ).terminalId
                }
            }
            val authorizationDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
            while (postAuthorizationAudit.snapshot().none {
                    it.reason == AcpTerminalAuditReason.LAUNCH_AUTHORIZED
                } && System.nanoTime() < authorizationDeadline
            ) {
                TimeUnit.MILLISECONDS.sleep(1)
            }
            assertTrue(
                postAuthorizationAudit.snapshot().any { it.reason == AcpTerminalAuditReason.LAUNCH_AUTHORIZED },
                "terminal launch never published its write-ahead authorization",
            )
            postAuthorizationCancellation.cancel()
            val postAuthorizationTerminalId = postAuthorizationCreate.get(6, TimeUnit.SECONDS)
            postAuthorizationBroker.observeToolCall(
                SESSION,
                terminalUpdate("tool-post-authorization", postAuthorizationTerminalId),
            )
            assertFailsWith<AcpExpectedError> {
                postAuthorizationBroker.output(SESSION, postAuthorizationTerminalId)
            }
        } finally {
            postAuthorizationExecutor.shutdownNow()
            postAuthorizationBroker.close()
            postAuthorizationFixture.boundary.close()
        }
        val postAuthorizationRecords = postAuthorizationAudit.snapshot()
        val postAuthorizationReasons = postAuthorizationRecords.map { it.reason }
        assertTrue(
            postAuthorizationReasons.indexOf(AcpTerminalAuditReason.LAUNCH_AUTHORIZED) <
                postAuthorizationReasons.indexOf(AcpTerminalAuditReason.CREATED),
        )
        assertTrue(AcpTerminalAuditReason.CANCELLED in postAuthorizationReasons)
        assertFalse(
            postAuthorizationRecords.any {
                it.outcome == AcpTerminalAuditOutcome.DENIED &&
                    it.method == "terminal/create" &&
                    it.reason == AcpTerminalAuditReason.CANCELLED
            },
            "cancellation after write-ahead authorization must be an allowed launch followed by termination",
        )

        val launchEntered = CountDownLatch(1)
        val releaseLaunch = CountDownLatch(1)
        val firstLaunch = AtomicBoolean(true)
        val concurrentFixture = terminalFixture(
            mode = "terminal-sleep",
            launchHook = AcpSandboxLaunchHook {
                if (firstLaunch.compareAndSet(true, false)) {
                    launchEntered.countDown()
                    releaseLaunch.await(5, TimeUnit.SECONDS)
                }
            },
        )
        val concurrentCancellation = AgentCancellationSource()
        val concurrentBroker = concurrentFixture.boundary.openTerminalBroker(
            concurrentFixture.request,
            concurrentCancellation.cancellation,
            concurrentFixture.policy,
            emptyMap(),
            AcpTerminalAuditRecorder(),
        )
        concurrentBroker.bindSession(SESSION)
        val executor = Executors.newFixedThreadPool(2)
        try {
            fun submitCreate() = executor.submit<Throwable?> {
                try {
                    runBlocking {
                        concurrentBroker.create(
                            SESSION,
                            concurrentFixture.command,
                            concurrentFixture.args,
                            concurrentFixture.root.path.toString(),
                            emptyList(),
                            null,
                        )
                    }
                    null
                } catch (failure: Throwable) {
                    failure
                }
            }
            val firstCreate = submitCreate()
            assertTrue(launchEntered.await(3, TimeUnit.SECONDS), "first launch never reached its blocking hook")
            concurrentCancellation.cancel()
            val secondCreate = submitCreate()
            val secondFailure = secondCreate.get(750, TimeUnit.MILLISECONDS)
            assertTrue(secondFailure is AcpExpectedError, "concurrent cancellation was blocked behind another launch: $secondFailure")
            releaseLaunch.countDown()
            assertTrue(firstCreate.get(6, TimeUnit.SECONDS) is AcpExpectedError)
        } finally {
            releaseLaunch.countDown()
            executor.shutdownNow()
            concurrentBroker.close()
            concurrentFixture.boundary.close()
        }

        val releaseFaultInjected = AtomicBoolean(false)
        val releaseFault = terminalFixture(
            mode = "terminal-output",
            cleanupHook = AcpSandboxCleanupHook { stage ->
                if (stage == AcpSandboxCleanupStage.RUNTIME_SNAPSHOTS &&
                    releaseFaultInjected.compareAndSet(false, true)
                ) throw IOException("injected terminal cleanup proof failure")
            },
        )
        val releaseAudit = AcpTerminalAuditRecorder()
        val releaseBroker = broker(releaseFault, releaseAudit)
        releaseBroker.bindSession(SESSION)
        val failedReleaseId = releaseBroker.create(
            SESSION,
            releaseFault.command,
            releaseFault.args,
            releaseFault.root.path.toString(),
            emptyList(),
            null,
        ).terminalId
        releaseBroker.observeToolCall(SESSION, terminalUpdate("tool-cleanup-fault", failedReleaseId))
        assertFailsWith<AcpCleanupProofFailure> { releaseBroker.release(SESSION, failedReleaseId) }
        assertFailsWith<AcpCleanupProofFailure> { releaseBroker.close() }
        assertFailsWith<AcpCleanupProofFailure> { releaseBroker.close() }
        assertFailsWith<AcpCleanupProofFailure> { releaseFault.boundary.close() }
        assertFailsWith<AcpCleanupProofFailure> { releaseFault.boundary.close() }
        assertTrue(releaseAudit.snapshot().any { it.reason == AcpTerminalAuditReason.CLEANUP_FAILED })

        val launchFaultInjected = AtomicBoolean(false)
        val launchFault = terminalFixture(
            launchHook = AcpSandboxLaunchHook { stage ->
                if (stage == AcpSandboxLaunchStage.AFTER_SETUP_BIND_ATTESTATION_BEFORE_RELEASE) {
                    throw IOException("injected post-verification launch failure")
                }
            },
            cleanupHook = AcpSandboxCleanupHook { stage ->
                if (stage == AcpSandboxCleanupStage.SCOPE && launchFaultInjected.compareAndSet(false, true)) {
                    throw IOException("injected launch cleanup proof failure")
                }
            },
        )
        val launchBroker = broker(launchFault, AcpTerminalAuditRecorder())
        launchBroker.bindSession(SESSION)
        assertFailsWith<AcpCleanupProofFailure> {
            launchBroker.create(
                SESSION,
                launchFault.command,
                launchFault.args,
                launchFault.root.path.toString(),
                emptyList(),
                null,
            )
        }
        assertFailsWith<AcpCleanupProofFailure> { launchBroker.close() }
        assertFailsWith<AcpCleanupProofFailure> { launchBroker.close() }
        assertFailsWith<AcpCleanupProofFailure> { launchFault.boundary.close() }
        assertFailsWith<AcpCleanupProofFailure> { launchFault.boundary.close() }
        }
    }

    @Test
    fun `tool terminal ids cannot be orphaned or rebound`() {
        runBlocking {
        val fixture = terminalFixture(mode = "terminal-sleep")
        val orphanAudit = AcpTerminalAuditRecorder()
        val broker = broker(fixture, orphanAudit)
        broker.bindSession(SESSION)
        val first = broker.create(
            SESSION,
            fixture.command,
            fixture.args,
            fixture.root.path.toString(),
            emptyList(),
            null,
        ).terminalId
        assertFailsWith<AcpProtocolFailure> { broker.finishSession(SESSION) }
        broker.close()
        fixture.boundary.close()
        val orphanRecords = orphanAudit.snapshot()
        assertEquals(
            listOf(
                AcpTerminalAuditReason.LAUNCH_AUTHORIZED,
                AcpTerminalAuditReason.CREATED,
                AcpTerminalAuditReason.UNBOUND_TERMINAL,
            ),
            orphanRecords.map { it.reason }.take(3),
        )
        val orphan = orphanRecords.single { it.reason == AcpTerminalAuditReason.UNBOUND_TERMINAL }
        assertEquals(AcpTerminalAuditOutcome.FAILED, orphan.outcome)
        assertEquals(null, orphan.toolCallIdSha256)
        assertEquals(orphanRecords.single { it.reason == AcpTerminalAuditReason.CREATED }.terminalIdSha256, orphan.terminalIdSha256)
        assertTrue(orphanRecords.none { it.reason == AcpTerminalAuditReason.UNRELEASED_TERMINAL })

        // A terminal that was bound but never released is the other unfinished state, with its own reason.
        val unreleasedFixture = terminalFixture(mode = "terminal-sleep")
        val unreleasedAudit = AcpTerminalAuditRecorder()
        val unreleasedBroker = broker(unreleasedFixture, unreleasedAudit)
        unreleasedBroker.bindSession(SESSION)
        val unreleased = unreleasedBroker.create(
            SESSION,
            unreleasedFixture.command,
            unreleasedFixture.args,
            unreleasedFixture.root.path.toString(),
            emptyList(),
            null,
        ).terminalId
        unreleasedBroker.observeToolCall(SESSION, terminalUpdate("tool-unreleased", unreleased))
        assertFailsWith<AcpProtocolFailure> { unreleasedBroker.finishSession(SESSION) }
        unreleasedBroker.close()
        unreleasedFixture.boundary.close()
        val unreleasedRecord = unreleasedAudit.snapshot().single { it.reason == AcpTerminalAuditReason.UNRELEASED_TERMINAL }
        assertEquals(AcpTerminalAuditOutcome.FAILED, unreleasedRecord.outcome)
        assertNotNull(unreleasedRecord.toolCallIdSha256)
        assertTrue(unreleasedAudit.snapshot().none { it.reason == AcpTerminalAuditReason.UNBOUND_TERMINAL })

        val secondFixture = terminalFixture(mode = "terminal-sleep")
        val secondBroker = broker(secondFixture, AcpTerminalAuditRecorder())
        secondBroker.bindSession(SESSION)
        val second = secondBroker.create(
            SESSION,
            secondFixture.command,
            secondFixture.args,
            secondFixture.root.path.toString(),
            emptyList(),
            null,
        ).terminalId
        secondBroker.observeToolCall(SESSION, terminalUpdate("tool-a", second))
        assertFailsWith<AcpProtocolFailure> {
            secondBroker.observeToolCall(SESSION, terminalUpdate("tool-b", second))
        }
        secondBroker.close()
        secondFixture.boundary.close()

        val boundedAuditFixture = terminalFixture(mode = "terminal-sleep")
        val boundedAudit = AcpTerminalAuditRecorder(maximumRecords = 3)
        val boundedAuditBroker = broker(boundedAuditFixture, boundedAudit)
        boundedAuditBroker.bindSession(SESSION)
        val boundedTerminal = boundedAuditBroker.create(
            SESSION,
            boundedAuditFixture.command,
            boundedAuditFixture.args,
            boundedAuditFixture.root.path.toString(),
            emptyList(),
            null,
        ).terminalId
        boundedAuditBroker.observeToolCall(SESSION, terminalUpdate("tool-audit-cap", boundedTerminal))
        assertFailsWith<AcpProtocolFailure> {
            boundedAuditBroker.output(SESSION, boundedTerminal)
        }
        assertEquals(3, boundedAudit.snapshot().size, "terminal audit evidence must remain finitely bounded")
        boundedAuditBroker.close()
        boundedAuditFixture.boundary.close()
        assertNotNull(first)
        }
    }

    /** Fixture ownership begins before broker admission or the first create can throw. */
    private suspend fun <T> withOwnedTerminalFixture(
        fixture: TerminalFixture,
        audit: AcpTerminalAuditRecorder = AcpTerminalAuditRecorder(),
        operation: suspend (AcpTerminalBroker) -> T,
    ): T {
        var ownedBroker: AcpTerminalBroker? = null
        var primaryFailure: Throwable? = null
        try {
            val opened = broker(fixture, audit)
            ownedBroker = opened
            return operation(opened)
        } catch (failure: Throwable) {
            primaryFailure = failure
            throw failure
        } finally {
            var retainedFailure = primaryFailure
            fun retainCleanupFailure(failure: Throwable) {
                val retained = retainedFailure
                if (retained == null) retainedFailure = failure
                else if (retained !== failure) retained.addSuppressed(failure)
            }
            try { ownedBroker?.close() } catch (failure: Throwable) { retainCleanupFailure(failure) }
            try { fixture.boundary.close() } catch (failure: Throwable) { retainCleanupFailure(failure) }
            retainedFailure?.let { failure ->
                // This reads only the already-captured, closed diagnostic projection. Diagnostic
                // failure cannot replace the original refusal or any retained cleanup failure.
                runCatching { failure.addSuppressed(TerminalFixtureAuditFailure(audit.launchFailureContext())) }
                if (primaryFailure == null) throw failure
            }
        }
    }

    /** Stackless display data only; never copies private exception messages or runtime values. */
    private class TerminalFixtureAuditFailure(message: String) : RuntimeException(message, null, false, false)

    private suspend fun requireFailedCreateFixtureCleanup() {
        val registry = Class.forName("decompengine.acp.LinuxBubblewrapBoundaryKt")
            .getDeclaredField("ACTIVE_PRIVATE_CONTROLS").apply { isAccessible = true }.get(null) as Set<*>
        val controlField = LinuxBubblewrapBoundary::class.java.getDeclaredField("controlDirectory").apply { isAccessible = true }
        val controlPath = Class.forName("decompengine.acp.PinnedControlDirectory")
            .getDeclaredMethod("getPath").apply { isAccessible = true }
        fun registeredControls(): List<Any?> = synchronized(registry) { registry.toList() }
        fun descriptorCount(): Long = Files.list(Path.of("/proc/self/fd")).use { it.count() }

        suspend fun requireCleanup(throwAssertion: Boolean, failCleanup: Boolean) {
            val baselineControls = registeredControls()
            val baselineDescriptors = descriptorCount()
            val createAttempts = AtomicInteger()
            val controlCloses = AtomicInteger()
            val injectedRefusal = IOException("private launch refusal sentinel")
            val injectedCleanup = IOException("injected owned control close failure")
            val injectedAssertion = AssertionError("injected fixture assertion failure")
            val audit = AcpTerminalAuditRecorder()
            var selectedControl: Any? = null
            var selectedPath: Path? = null
            var originalFailure: Throwable? = null
            val fixture = terminalFixture(
                mode = "terminal-sleep",
                launchHook = AcpSandboxLaunchHook { stage ->
                    if (stage == AcpSandboxLaunchStage.BEFORE_SCOPE_START) {
                        createAttempts.incrementAndGet()
                        throw injectedRefusal
                    }
                },
                cleanupHook = AcpSandboxCleanupHook { stage ->
                    if (stage == AcpSandboxCleanupStage.CONTROL_DIRECTORY) {
                        controlCloses.incrementAndGet()
                        if (failCleanup) throw injectedCleanup
                    }
                },
            )
            suspend fun executeOwnedFixture() = withOwnedTerminalFixture(fixture, audit) { owned ->
                // Inspect the exact control only after the fixture is finally-owned.
                selectedControl = checkNotNull(controlField.get(fixture.boundary))
                selectedPath = controlPath.invoke(selectedControl) as Path
                assertTrue(selectedControl in registeredControls())
                owned.bindSession(SESSION)
                try {
                    if (throwAssertion) throw injectedAssertion
                    owned.create(SESSION, fixture.command, fixture.args, fixture.root.path.toString(), emptyList(), null)
                } catch (failure: Throwable) {
                    originalFailure = failure
                    throw failure
                }
            }
            val failure = if (throwAssertion) {
                assertFailsWith<AssertionError> { executeOwnedFixture() }
            } else {
                assertFailsWith<AcpExpectedError> { executeOwnedFixture() }
            }
            assertSame(originalFailure, failure, "fixture cleanup must preserve the original throwable object")
            if (throwAssertion) assertSame(injectedAssertion, failure)
            else assertEquals("terminal sandbox failed safely", failure.message)
            assertEquals(if (throwAssertion) 0 else 1, createAttempts.get(), "create refusal must not be retried")
            assertEquals(1, controlCloses.get(), "the fixture must attempt its exact boundary close once")
            assertTrue(fixture.boundary.evidence(fixture.policy).launches.isEmpty(), "refusal must not commit a launch")
            assertTrue(Files.notExists(checkNotNull(selectedPath), NOFOLLOW_LINKS), "owned control must be absent after cleanup")
            assertFalse(selectedControl in registeredControls(), "owned control must leave the registry after deletion proof")
            assertEquals(baselineControls, registeredControls(), "fixture must restore exact prior control membership")
            assertEquals(baselineDescriptors, descriptorCount(), "fixture must restore exact prior descriptor population")

            val diagnostic = failure.suppressed.filterIsInstance<TerminalFixtureAuditFailure>().single()
            assertEquals(audit.launchFailureContext(), diagnostic.message)
            assertTrue(diagnostic.stackTrace.isEmpty())
            assertTrue(checkNotNull(diagnostic.message).length <= 4096)
            assertFalse(checkNotNull(diagnostic.message).contains(checkNotNull(injectedRefusal.message)))
            if (!throwAssertion) {
                assertTrue(checkNotNull(diagnostic.message).contains("site=SANDBOX_LAUNCH"))
                assertEquals(1, audit.snapshot().count { it.reason == AcpTerminalAuditReason.LAUNCH_FAILED })
            }
            val cleanupFailures = failure.suppressed.filterIsInstance<AcpCleanupProofFailure>()
            if (failCleanup) assertSame(injectedCleanup, cleanupFailures.single().cause)
            else assertTrue(cleanupFailures.isEmpty())
        }

        requireCleanup(throwAssertion = false, failCleanup = false)
        requireCleanup(throwAssertion = false, failCleanup = true)
        requireCleanup(throwAssertion = true, failCleanup = true)
    }

    private fun broker(
        fixture: TerminalFixture,
        audit: AcpTerminalAuditRecorder,
    ): AcpTerminalBroker = fixture.boundary.openTerminalBroker(
        fixture.request,
        AgentCancellation.NONE,
        fixture.policy,
        emptyMap(),
        audit,
    )

    private fun terminalFixture(
        mode: String = "terminal-output",
        environment: Map<String, String> = emptyMap(),
        retainedBytes: Int = 1024,
        maximumProducedBytes: Long = 64 * 1024,
        durationMillis: Long = 2_000,
        launchHook: AcpSandboxLaunchHook? = null,
        cleanupHook: AcpSandboxCleanupHook? = null,
        scopeObserver: AcpSandboxScopeObserver? = null,
    ): TerminalFixture {
        val parent = createTempDirectory("acp-terminal-test-").toAbsolutePath().normalize()
        requireLiveHost()
        val staging = AcpWorkflowStagingRoot.createReadOnly("stage", parent)
        val root = staging.workspaceRoot
        val args = listOf(mode)
        val env = environment.map { (name, value) -> EnvVariable(name, value) }
        val policy = AcpTerminalExecutionPolicy(
            listOf(AcpSandboxRootGrant(staging, AcpSandboxRootMode.READ_ONLY)),
            listOf(
                AcpTerminalCommandRule(
                    AcpSandboxReadOnlyMount(
                        PROBE,
                        PROBE_DESTINATION,
                        calculateAcpRuntimeManifestSha256(PROBE),
                    ),
                    args,
                    root.path,
                    environment,
                ),
            ),
            AcpTerminalLimits(
                maximumConcurrentTerminals = 2,
                maximumTerminalCreates = 4,
                maximumRetainedOutputBytes = retainedBytes,
                maximumProducedOutputBytes = maximumProducedBytes,
                maximumDuration = Duration.ofMillis(durationMillis),
                terminationGrace = Duration.ofMillis(80),
                resourceLimits = AcpSandboxResourceLimits(maximumCpuSeconds = 2),
            ),
        )
        return TerminalFixture(
            root,
            request(root),
            policy,
            PROBE_DESTINATION.toString(),
            args,
            env,
            LinuxBubblewrapBoundary.prepare(
                liveConfiguration(),
                launchHook = launchHook,
                cleanupHook = cleanupHook,
                scopeObserver = scopeObserver,
            ),
        )
    }

    private fun request(
        root: AgentWorkspaceRoot,
        execute: Boolean = true,
    ): AgentExecutionRequest = AgentExecutionRequest(
        objective = "run an exact fixture command",
        workspaceRoots = listOf(root),
        accessPolicy = AgentAccessPolicy(
            emptyList(),
            if (execute) setOf(AgentOperation.EXECUTE_COMMAND) else emptySet(),
        ),
    )

    private fun terminalUpdate(toolCallId: String, terminalId: String): SessionUpdate.ToolCallUpdate =
        SessionUpdate.ToolCallUpdate(
            toolCallId = ToolCallId(toolCallId),
            title = "Run fixture",
            kind = ToolKind.EXECUTE,
            status = ToolCallStatus.IN_PROGRESS,
            content = listOf(ToolCallContent.Terminal(terminalId)),
        )

    /** Stands for the caller's deadline stop; like the built-in harness's stop it is not an I/O or state failure. */
    private class InvocationDeadlineExpired : RuntimeException("invocation deadline")

    private data class TerminalFixture(
        val root: AgentWorkspaceRoot,
        val request: AgentExecutionRequest,
        val policy: AcpTerminalExecutionPolicy,
        val command: String,
        val args: List<String>,
        val env: List<EnvVariable>,
        val boundary: LinuxBubblewrapBoundary,
    )

    private fun requireLiveHost() {
        val missing = SECURITY_TOOLS.filterNot(Files::isExecutable)
        AcpLiveContractHost.requireCapability(missing.isEmpty(), { "live ACP terminal sandbox tools unavailable: $missing" })
        AcpLiveContractHost.requireCapability(Files.exists(USER_RUNTIME.resolve("bus")), { "systemd user bus is unavailable" })
        AcpLiveContractHost.requireCapability(Files.isRegularFile(Path.of("/sys/fs/cgroup/cgroup.controllers")), { "cgroup v2 is unavailable" })
        AcpLiveContractHost.requireCapability(Files.isExecutable(PROBE), { "static ACP terminal probe is unavailable" })
        AcpLiveContractHost.requireCapability(Files.isExecutable(GATE_HELPER), { "static ACP gate helper is unavailable" })
    }

    private fun liveConfiguration(): AcpLinuxSandboxConfiguration = AcpLinuxSandboxConfiguration(
        bubblewrapExecutable = BWRAP,
        resourceLimiterExecutable = PRLIMIT,
        scopeSupervisorExecutable = SYSTEMD_RUN,
        scopeInspectorExecutable = SYSTEMCTL,
        environmentFdOpenerExecutable = BASH,
        sandboxGateHelperExecutable = GATE_HELPER,
        launcherRuntimeMounts = emptyList(),
        agentRuntimeMounts = emptyList(),
        systemdUserRuntimeDirectory = USER_RUNTIME,
        agentResourceLimits = AcpSandboxResourceLimits(maximumCpuSeconds = 8),
        expectedBubblewrapSha256 = sha256(BWRAP),
        expectedResourceLimiterSha256 = sha256(PRLIMIT),
        expectedScopeSupervisorSha256 = sha256(SYSTEMD_RUN),
        expectedScopeInspectorSha256 = sha256(SYSTEMCTL),
        expectedEnvironmentFdOpenerSha256 = sha256(BASH),
        expectedSandboxGateHelperSha256 = sha256(GATE_HELPER),
        expectedSandboxGateHelperManifestSha256 = calculateAcpRuntimeManifestSha256(GATE_HELPER),
    )

    private fun sha256(path: Path): String = MessageDigest.getInstance("SHA-256")
        .digest(Files.readAllBytes(path))
        .joinToString("") { "%02x".format(it) }

    private companion object {
        const val SESSION = "terminal-fixture-session"
        val BWRAP: Path = Path.of("/usr/bin/bwrap")
        val PRLIMIT: Path = Path.of("/usr/bin/prlimit")
        val SYSTEMD_RUN: Path = Path.of("/usr/bin/systemd-run")
        val SYSTEMCTL: Path = Path.of("/usr/bin/systemctl")
        val BASH: Path = Path.of("/usr/bin/bash")
        val CC: Path = Path.of("/usr/bin/cc")
        val USER_RUNTIME: Path by lazy {
            Path.of("/run/user/${(Files.getAttribute(Path.of("/proc/self"), "unix:uid") as Number).toInt()}")
        }
        val SECURITY_TOOLS = listOf(BWRAP, PRLIMIT, SYSTEMD_RUN, SYSTEMCTL, BASH, CC)
        val GATE_HELPER: Path by lazy(::productionAcpGateHelper)
        val PROBE_DESTINATION: Path = Path.of("/decomp-acp-terminal-probe")
        val PROBE: Path by lazy {
            val compiler = Path.of("/usr/bin/cc")
            if (!Files.isExecutable(compiler)) return@lazy Path.of("/definitely-absent/decomp-acp-probe")
            val source = Path.of(
                requireNotNull(AcpTerminalBrokerTest::class.java.getResource("/acp/sandbox_probe.c")).toURI(),
            )
            val output = createTempDirectory("acp-terminal-static-probe-")
                .resolve("probe")
                .toAbsolutePath()
                .normalize()
            val process = ProcessBuilder(
                compiler.toString(), "-O2", "-static", source.toString(), "-o", output.toString(),
            ).redirectErrorStream(true).start()
            val diagnostics = process.inputStream.readNBytes(32 * 1024).toString(Charsets.UTF_8)
            if (!process.waitFor(20, TimeUnit.SECONDS) || process.exitValue() != 0) {
                throw IllegalStateException("static ACP terminal probe unavailable: $diagnostics")
            }
            output
        }
    }
}
