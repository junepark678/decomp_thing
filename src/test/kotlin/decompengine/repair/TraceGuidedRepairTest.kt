package decompengine.repair

import decompengine.project.GeneratedCRepairIndexProfile
import decompengine.project.GeneratedCRepairValidationStrategy
import decompengine.agent.AgentCancellation
import decompengine.agent.AgentCancellationSource
import decompengine.agent.AgentExecutionException
import decompengine.agent.AgentExecutionEvent
import decompengine.agent.AgentExecutionLimits
import decompengine.agent.AgentExecutionOutcome
import decompengine.agent.AgentExecutionProviderEvidence
import decompengine.agent.AgentExecutionReceipt
import decompengine.agent.AgentExecutionRequest
import decompengine.agent.AgentExecutionRequestBinding
import decompengine.agent.AgentExecutionResult
import decompengine.agent.AgentFailure
import decompengine.agent.AgentFailureKind
import decompengine.agent.AgentFileChange
import decompengine.agent.AgentFileChangeKind
import decompengine.agent.AgentHarness
import decompengine.agent.AgentOperation
import decompengine.agent.AgentPathRule
import decompengine.agent.AgentStopReason
import decompengine.agent.AgentWorkspacePath
import decompengine.project.MakeProjectBuilder
import decompengine.project.AcpPermissionAuditReceiptFixture
import decompengine.project.UNSUPPORTED_PROVIDER_EVIDENCE_MESSAGE
import decompengine.project.UnsupportedProviderEvidenceException
import decompengine.project.RecoveredFunction
import decompengine.project.RecoveredProgramModel
import decompengine.project.SourceTreeGenerator
import decompengine.project.sha256
import decompengine.validation.BehaviorCaseResult
import decompengine.validation.BehaviorComparator
import decompengine.validation.BehaviorExecutionOutcomeException
import decompengine.validation.BehaviorExecutionTimeoutException
import decompengine.validation.BehaviorOutputLimitException
import decompengine.validation.ProcessInput
import decompengine.validation.ProcessOutput
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.atomic.AtomicInteger
import kotlin.io.path.createDirectories
import kotlin.io.path.createTempDirectory
import kotlin.io.path.exists
import kotlin.io.path.pathString
import kotlin.io.path.readBytes
import kotlin.io.path.readText
import kotlin.io.path.writeText
import kotlin.io.path.writeBytes
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.jsonObject

class TraceGuidedRepairTest {
    @Test
    fun `ordinary ACP terminal outcomes persist immutable receipts before rejected repair history`() {
        val cases = listOf(
            "returned-no-changes" to AgentExecutionOutcome.Returned(
                AgentExecutionResult(AgentStopReason.NO_CHANGES, "peer secret no change"),
            ),
            "returned-refused" to AgentExecutionOutcome.Returned(
                AgentExecutionResult(AgentStopReason.REFUSED, "peer secret refusal"),
            ),
            "returned-cancelled" to AgentExecutionOutcome.Returned(
                AgentExecutionResult(AgentStopReason.CANCELLED, "peer secret cancellation"),
            ),
            "returned-limit-exhausted" to AgentExecutionOutcome.Returned(
                AgentExecutionResult(AgentStopReason.LIMIT_EXHAUSTED, "peer secret limit"),
            ),
            "failed-protocol" to AgentExecutionOutcome.Failed(
                AgentFailure(AgentFailureKind.PROTOCOL, "peer secret protocol failure"),
            ),
            "failed-process-crash" to AgentExecutionOutcome.Failed(
                AgentFailure(AgentFailureKind.PROCESS_CRASH, "peer secret process crash"),
            ),
        )
        val retainedInputs = listOf(ProcessInput(id = "retained_default"), ProcessInput(id = "retained_second"))
        cases.forEach { (expectedTerminal, outcome) ->
            val project = createProject(
                createTempDirectory("trace-acp-${expectedTerminal.replace('-', '_')}-").resolve("project"),
                reconstructedSource = "int decomp_engine_main(void) {\n",
            )
            val history = RepairHistory(project.resolve("reports/repair_history.json"))
            val compileFailure = collectCompileFailure(project)
            // The accepted state before the attempt: head, every file outside the reports, and the retained corpus.
            val headBefore: String
            val corpusBefore: RetainedRegressionCorpus
            ModuleRevisionGraph.open(project, GeneratedCRepairIndexProfile).use { graph ->
                corpusBefore = graph.retainRegressionInputs(retainedInputs)
                headBefore = graph.snapshot.headId
            }
            assertEquals(retainedInputs.sortedBy { it.id }, corpusBefore.inputs, expectedTerminal)
            val sourceBefore = filesOutsideReports(project)
            assertTrue("src/modules/reconstructed.c" in sourceBefore, expectedTerminal)

            assertFailsWith<Exception>(expectedTerminal) {
                generatedCRepairLoop(unfinishedOutcomeHarness(outcome), history).repairCompileError(
                    project,
                    compileFailure,
                    retainedInputs,
                )
            }

            // A rejected outcome advances nothing: the reopened graph still has the same head and corpus, and no
            // file outside the reports changed, appeared or disappeared.
            val sourceAfter = filesOutsideReports(project)
            assertEquals(sourceBefore.keys, sourceAfter.keys, expectedTerminal)
            sourceBefore.forEach { (path, bytes) ->
                assertContentEquals(bytes, sourceAfter.getValue(path), "$expectedTerminal $path")
            }
            ModuleRevisionGraph.open(project, GeneratedCRepairIndexProfile).use { graph ->
                assertEquals(headBefore, graph.snapshot.headId, expectedTerminal)
                assertEquals(corpusBefore.inputs, graph.retainedRegressionCorpus().inputs, expectedTerminal)
                assertEquals(corpusBefore.sha256, graph.retainedRegressionCorpus().sha256, expectedTerminal)
                assertEquals(ModuleRevisionStatus.REJECTED, graph.snapshot.nodes.last().status, expectedTerminal)
                assertTrue(graph.snapshot.nodes.last().id != graph.snapshot.headId, expectedTerminal)
            }

            ModuleRevisionGraph.open(project, GeneratedCRepairIndexProfile).use { graph ->
                val node = graph.snapshot.nodes.last()
                val binding = requireNotNull(node.repairMetadata?.agentInvocation)
                assertEquals(ModuleRevisionStatus.REJECTED, node.status, expectedTerminal)
                assertEquals(RepairAgentAssessmentStatus.REJECTED, binding.assessmentStatus, expectedTerminal)
                assertEquals(expectedTerminal, binding.terminalOutcome, expectedTerminal)
                assertFalse(binding.receiptReleaseComplete, expectedTerminal)
                val raw = project.resolve(binding.receiptPath)
                assertTrue(raw.exists(), expectedTerminal)
                assertEquals(binding.receiptSha256, sha256(raw.readBytes()), expectedTerminal)
                assertFalse(raw.readText().contains("peer secret"), expectedTerminal)
            }
            assertFalse(
                project.resolve("reports/repair-revisions/graph.json").readText().contains("peer secret"),
                expectedTerminal,
            )
            assertEquals(expectedTerminal, history.all().single().agentInvocation?.terminalOutcome)
            assertEquals(expectedTerminal,
                RepairHistory(project.resolve("reports/repair_history.json")).all().single().agentInvocation?.terminalOutcome)
        }
    }

    @Test
    fun `provider evidence of an unsupported route rejects the attempt at once and leaves nothing pending`() {
        val project = createProject(
            createTempDirectory("trace-unsupported-provider-evidence-").resolve("project"),
            reconstructedSource = "int decomp_engine_main(void) {\n",
        )
        val history = RepairHistory(project.resolve("reports/repair_history.json"))
        val compileFailure = collectCompileFailure(project)
        val headBefore = ModuleRevisionGraph.open(project, GeneratedCRepairIndexProfile).use { it.snapshot.headId }
        val sourceBefore = filesOutsideReports(project)
        val acpEvidence = requireNotNull(AcpPermissionAuditReceiptFixture.receipt().providerEvidence)
        val harness = unfinishedOutcomeHarness(
            AgentExecutionOutcome.Returned(AgentExecutionResult(AgentStopReason.COMPLETED)),
            acpEvidence,
        )

        val failure = assertFailsWith<UnsupportedProviderEvidenceException> {
            generatedCRepairLoop(harness, history).repairCompileError(project, compileFailure, emptyList())
        }
        assertEquals(UNSUPPORTED_PROVIDER_EVIDENCE_MESSAGE, failure.message)
        assertTrue(failure.suppressed.isEmpty(), "rejecting the attempt failed: ${failure.suppressed.toList()}")

        // Before any reopen, which would recover a pending attempt: the stored graph already has
        // the attempt as a rejected node, and both views of the history have its iteration.
        val storedGraph = Json.parseToJsonElement(
            project.resolve("reports/repair-revisions/graph.json").readText(),
        ).jsonObject
        assertEquals(JsonNull, storedGraph.getValue("pending"))
        val inMemory = history.all().single()
        assertEquals("unsupported-provider-evidence", inMemory.after?.kind)
        assertFalse(inMemory.succeeded)
        assertNull(inMemory.agentInvocation)
        val stored = RepairHistory(project.resolve("reports/repair_history.json")).all().single()
        assertEquals("unsupported-provider-evidence", stored.after?.kind)
        assertNull(stored.agentInvocation)
        assertFalse(
            Files.list(project.resolve("reports/repair-revisions")).use { files ->
                files.anyMatch { it.fileName.toString().endsWith(".acp-receipt.json") }
            },
        )

        val sourceAfter = filesOutsideReports(project)
        assertEquals(sourceBefore.keys, sourceAfter.keys)
        sourceBefore.forEach { (path, bytes) -> assertContentEquals(bytes, sourceAfter.getValue(path), path) }
        ModuleRevisionGraph.open(project, GeneratedCRepairIndexProfile).use { graph ->
            assertEquals(headBefore, graph.snapshot.headId)
            assertNull(graph.snapshot.pendingAttemptId)
            assertEquals(ModuleRevisionStatus.REJECTED, graph.snapshot.nodes.last().status)
            // Rejected by the repair loop itself, not by restart recovery.
            assertEquals("unsupported-provider-evidence", graph.derivedRepairIterations().single().after?.kind)
        }
    }

    @Test
    fun `completed empty repair is distinct from an invalid edit and leaves accepted head unchanged`() {
        val project = createProject(
            createTempDirectory("trace-completed-no-change-").resolve("project"),
            reconstructedSource = "int decomp_engine_main(void) {\n",
        )
        val source = project.resolve("src/modules/reconstructed.c").readBytes()
        val rootHead = ModuleRevisionGraph.open(project, GeneratedCRepairIndexProfile).use { it.snapshot.headId }
        val harness = object : CapturedRepairAgentHarness {
            override fun execute(request: AgentExecutionRequest, onEvent: (AgentExecutionEvent) -> Unit) =
                error("captured repair execution required")

            override fun executeCaptured(
                request: AgentExecutionRequest,
                initialFiles: Map<String, ByteArray>,
                output: BoundedRepairOutput,
                onEvent: (AgentExecutionEvent) -> Unit,
            ) = AgentExecutionResult(AgentStopReason.COMPLETED)
        }

        assertFailsWith<IllegalArgumentException> {
            generatedCRepairLoop(harness, RepairHistory(project.resolve("reports/repair_history.json")))
                .repairCompileError(project, collectCompileFailure(project), emptyList())
        }

        ModuleRevisionGraph.open(project, GeneratedCRepairIndexProfile).use { graph ->
            assertEquals(rootHead, graph.snapshot.headId)
            assertEquals(ModuleRevisionStatus.REJECTED, graph.snapshot.nodes.last().status)
            assertEquals("agent-no-change", graph.derivedRepairIterations().single().after?.kind)
        }
        assertContentEquals(source, project.resolve("src/modules/reconstructed.c").readBytes())
    }

    @Test
    fun `legacy repair history is exact non-release compatibility until explicit reconciliation`() {
        val historyPath = createTempDirectory("legacy-repair-history-").resolve("repair_history.json")
        val legacy = """
            {
              "regressionInputs": [

              ],
              "iterations": [

              ]
            }
        """.trimIndent() + "\n"
        historyPath.writeText(legacy)
        val history = RepairHistory(historyPath)

        assertEquals(legacy, history.toJson())
        assertFailsWith<IllegalArgumentException> {
            history.append(
                RepairIteration(1, "compile", "prompt", "summary", emptyList(), emptyList()),
            )
        }

        history.reconcile(emptyList())
        assertTrue(historyPath.readText().startsWith("{\n  \"schemaVersion\": 3,"))
    }

    @Test
    fun `failed validation cases produce structured diffs`() {
        val result = BehaviorCaseResult(
            input = ProcessInput(id = "default"),
            original = ProcessOutput(
                exitCode = 0,
                stdout = "hello\n".toByteArray(),
                stderr = ByteArray(0),
                sandboxCommand = listOf("bwrap"),
            ),
            rebuilt = ProcessOutput(
                exitCode = 1,
                stdout = "hullo\n".toByteArray(),
                stderr = "err\n".toByteArray(),
                sandboxCommand = listOf("bwrap"),
            ),
        )

        val diff = StructuredDiffBuilder.from("hello_world", listOf(result))

        assertEquals(false, diff.matches)
        assertEquals(false, diff.cases.single().exitCodeMatches)
        assertEquals(1, diff.cases.single().stdout.firstDifferenceOffset)
        assertEquals("68656c6c6f0a", diff.cases.single().stdout.expectedHex)
        assertEquals("68756c6c6f0a", diff.cases.single().stdout.actualHex)
    }

    @Test
    fun `repair loop can patch compile errors`() {
        val tempDir = createTempDirectory("repair-compile-")
        val projectDir = createProject(tempDir.resolve("project"), reconstructedSource = "int decomp_engine_main(void) {\n")
        val history = RepairHistory(projectDir.resolve("reports/repair_history.json"))
        var captured: AgentExecutionRequest? = null
        val harness = object : CapturedRepairAgentHarness {
            override fun execute(
                request: AgentExecutionRequest,
                onEvent: (AgentExecutionEvent) -> Unit,
            ): AgentExecutionResult = error("strict captured test must not use a host workspace")

            override fun executeCaptured(
                request: AgentExecutionRequest,
                initialFiles: Map<String, ByteArray>,
                output: BoundedRepairOutput,
                onEvent: (AgentExecutionEvent) -> Unit,
            ): AgentExecutionResult {
                captured = request
                val path = AgentWorkspacePath("project", "src/modules/reconstructed.c")
                assertTrue(request.accessPolicy.allows(path, AgentOperation.WRITE_FILE))
                assertTrue(!request.workspaceRoots.single().path.exists())
                val before = initialFiles.getValue(path.relativePath)
                val replacement = goodHelloSource()
                output.replace(path.relativePath, replacement.toByteArray())
                return AgentExecutionResult(
                    AgentStopReason.COMPLETED,
                    "close missing brace",
                    listOf(
                        AgentFileChange(
                            path,
                            AgentFileChangeKind.MODIFIED,
                            sha256(before),
                            sha256(replacement.toByteArray()),
                            replacement.toByteArray().size.toLong(),
                        ),
                    ),
                )
            }
        }
        val failure = collectCompileFailure(projectDir)

        val iteration = generatedCRepairLoop(harness, history).repairCompileError(
            projectDir = projectDir,
            failure = failure,
            regressionInputs = listOf(ProcessInput(id = "hello_default")),
        )
        assertEquals("compile", iteration.failureKind)
        assertEquals(listOf("hello_default"), iteration.retainedRegressionIds)
        assertEquals("compile-valid", iteration.after?.kind)
        assertEquals(RepairAttemptDisposition.PROVISIONAL, iteration.disposition)
        assertEquals("int decomp_engine_main(void) {\n", projectDir.resolve("src/modules/reconstructed.c").readText())
        assertEquals(goodHelloSource(), iteration.patches.single().replacementBytes.toString(Charsets.UTF_8))
        assertFalse(history.all().single().summary.contains("close missing brace"))
        assertEquals(RepairPublicationMode.TEST_ONLY_NON_RELEASE, history.all().single().publicationMode)
        assertFalse(history.all().single().releaseComplete)
        assertTrue(projectDir.resolve("reports/repair_history.json").readText().contains("hello_default"))
        val request = assertNotNull(captured)
        assertTrue(request.objective.contains("stderr:"))
        assertTrue(request.workspaceRoots.single().path.isAbsolute)
        assertTrue(request.contextInputs.single { it.id == "retained-regression-inputs" }.content.contains("hello_default"))
    }

    @Test
    fun `captured legacy transport receives the mandatory bounded invocation`() {
        val project = createProject(
            createTempDirectory("repair-client-invocation-").resolve("project"),
            reconstructedSource = "int decomp_engine_main(void) {\n",
        )
        val budget = RepairResourceBudget(maximumResponseBytes = 4_096)
        val limits = AgentExecutionLimits(wallClockTimeout = Duration.ofSeconds(7), maxOutputBytes = 2_048)
        val cancellation = AgentCancellationSource()
        var observed: RepairClientInvocation? = null
        val client = object : RepairClient {
            override fun requestRepair(
                request: RepairRequest,
                invocation: RepairClientInvocation,
            ): RepairResponse {
                observed = invocation
                return RepairResponse("bounded repair", listOf(SourcePatch("src/modules/reconstructed.c", goodHelloSource())))
            }
        }

        generatedCRepairLoop(
            RepairClientAgentHarness(client),
            RepairHistory(project.resolve("reports/repair_history.json")),
            budget,
            limits,
            cancellation.cancellation,
        ).repairCompileError(project, collectCompileFailure(project), emptyList())

        val invocation = assertNotNull(observed)
        assertEquals(budget, invocation.budget)
        assertTrue(invocation.limits.wallClockTimeout <= limits.wallClockTimeout)
        assertTrue(invocation.limits.wallClockTimeout > Duration.ZERO)
        assertEquals(limits.copy(wallClockTimeout = invocation.limits.wallClockTimeout), invocation.limits)
        assertTrue(invocation.cancellation === cancellation.cancellation)
    }

    @Test
    fun `repair loop can patch behavior mismatches`() {
        val tempDir = createTempDirectory("repair-behavior-")
        val original = compileC(tempDir, "original", helloProgramSource("hello, world"))
        val projectDir = createProject(tempDir.resolve("project"), reconstructedSource = helloMainSource("wrong"))
        val initialBuild = MakeProjectBuilder.build(projectDir)
        val history = RepairHistory(projectDir.resolve("reports/repair_history.json"))
        val client = FakeRepairClient(
            RepairResponse(
                summary = "match observed stdout",
                patches = listOf(SourcePatch("src/modules/reconstructed.c", goodHelloSource())),
            ),
        )
        val inputs = listOf(ProcessInput(id = "hello_default"))

        val iteration = generatedCRepairLoop(RepairClientAgentHarness(client), history).repairBehaviorMismatch(
            projectDir = projectDir,
            originalBinary = original,
            rebuiltBinary = initialBuild.projectDir.resolve("build/reconstructed"),
            inputs = inputs,
            reportsDir = projectDir.resolve("reports"),
        )
        val repairedBuild = MakeProjectBuilder.build(projectDir)
        val repairedReport = BehaviorComparator().compare(
            id = "hello_world_after_repair",
            originalBinary = original,
            rebuiltBinary = repairedBuild.projectDir.resolve("build/reconstructed"),
            cases = inputs,
            reportsDir = projectDir.resolve("reports"),
        )

        assertEquals("behavior", iteration.failureKind)
        assertTrue(client.lastRequest!!.prompt.contains("Structured behavior diff"))
        assertTrue(repairedReport.matches)
        assertEquals(listOf("hello_default"), history.all().single().retainedRegressionIds)
    }

    @Test
    fun `candidate output flooding is bounded and leaves the graph reopenable`() {
        val tempDir = createTempDirectory("repair-behavior-flood-")
        val original = compileC(tempDir, "original", helloProgramSource("hello, world"))
        val project = createProject(tempDir.resolve("project"), reconstructedSource = helloMainSource("wrong"))
        val initial = MakeProjectBuilder.build(project).projectDir.resolve("build/reconstructed")
        val parent = project.resolve("src/modules/reconstructed.c").readBytes()
        val flooding = """
            #include <stdio.h>
            int decomp_engine_main(void) {
                for (;;) puts("unbounded candidate output");
            }
        """.trimIndent() + "\n"
        val budget = RepairResourceBudget(
            maximumBehaviorStdoutBytes = 1_024,
            maximumBehaviorStderrBytes = 1_024,
            maximumBehaviorOutputBytes = 2_048,
            maximumBehaviorExecutionMillis = 2_000,
        )

        assertFailsWith<BehaviorOutputLimitException> {
            generatedCRepairLoop(
                RepairClientAgentHarness(
                    FakeRepairClient(
                        RepairResponse(
                            "flood candidate",
                            listOf(SourcePatch("src/modules/reconstructed.c", flooding)),
                        ),
                    ),
                ),
                RepairHistory(project.resolve("reports/repair_history.json")),
                budget,
            ).repairBehaviorMismatch(
                project,
                original,
                initial,
                listOf(ProcessInput("default")),
                project.resolve("reports"),
            )
        }

        assertContentEquals(parent, project.resolve("src/modules/reconstructed.c").readBytes())
        ModuleRevisionGraph.open(project, GeneratedCRepairIndexProfile, budget).use { graph ->
            assertEquals(null, graph.snapshot.pendingAttemptId)
            assertEquals(ModuleRevisionStatus.REJECTED, graph.snapshot.nodes.last().status)
        }
    }

    @Test
    fun `candidate exceeding selected behavior deadline is rejected and leaves graph reopenable`() {
        val scratch = Path.of("build/test-tmp").toAbsolutePath().normalize()
        Files.createDirectories(scratch)
        val tempDir = Files.createTempDirectory(scratch, "repair-behavior-deadline-")
        try {
            val original = compileC(tempDir, "original", helloProgramSource("hello, world"))
            val project = createProject(tempDir.resolve("project"), reconstructedSource = helloMainSource("wrong"))
            val initial = MakeProjectBuilder.build(project).projectDir.resolve("build/reconstructed")
            val parent = project.resolve("src/modules/reconstructed.c").readBytes()
            val slowCandidate = """
                #define _POSIX_C_SOURCE 200809L
                #include <stdio.h>
                #include <time.h>
                int decomp_engine_main(void) {
                    struct timespec delay = { .tv_sec = 3, .tv_nsec = 0 };
                    nanosleep(&delay, 0);
                    puts("hello, world");
                    return 0;
                }
            """.trimIndent() + "\n"
            val budget = RepairResourceBudget(
                maximumBehaviorStdoutBytes = 1_024,
                maximumBehaviorStderrBytes = 1_024,
                maximumBehaviorOutputBytes = 2_048,
                maximumBehaviorExecutionMillis = 2_000,
            )

            val failure = assertFails {
                generatedCRepairLoop(
                    RepairClientAgentHarness(
                        FakeRepairClient(
                            RepairResponse(
                                "slow candidate",
                                listOf(SourcePatch("src/modules/reconstructed.c", slowCandidate)),
                            ),
                        ),
                    ),
                    RepairHistory(project.resolve("reports/repair_history.json")),
                    budget,
                ).repairBehaviorMismatch(
                    project,
                    original,
                    initial,
                    listOf(ProcessInput("default")),
                    project.resolve("reports"),
                )
            }
            assertTrue(
                failure is BehaviorExecutionTimeoutException || failure is BehaviorExecutionOutcomeException,
                "selected behavior deadline should terminate the candidate, got ${failure::class.simpleName}",
            )
            assertContentEquals(parent, project.resolve("src/modules/reconstructed.c").readBytes())
            ModuleRevisionGraph.open(project, GeneratedCRepairIndexProfile, budget).use { graph ->
                assertEquals(null, graph.snapshot.pendingAttemptId)
                assertEquals(ModuleRevisionStatus.REJECTED, graph.snapshot.nodes.last().status)
            }
        } finally {
            Files.walk(tempDir).use { paths ->
                paths.sorted(java.util.Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) }
            }
        }
    }

    @Test
    fun `ordinary callers cannot forge the repair loop construction authority`() {
        val project = createProject(
            createTempDirectory("repair-validation-assurance-").resolve("project"),
            reconstructedSource = "int decomp_engine_main(void) { return 0; }\n",
        )
        val failure = assertFailsWith<SecurityException> {
            TraceGuidedRepairLoop.openAuthorized(
                Any(),
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                false,
            )
        }

        assertTrue(failure.message.orEmpty().contains("authority"))
        assertTrue(!project.resolve("reports/repair-revisions/graph.json").exists())
    }

    @Test
    fun `regression tests are retained across repair attempts`() {
        val tempDir = createTempDirectory("repair-regression-")
        val projectDir = createProject(tempDir.resolve("project"), reconstructedSource = "int decomp_engine_main(void) {\n")
        val history = RepairHistory(projectDir.resolve("reports/repair_history.json"))
        val inputs = listOf(
            ProcessInput(id = "no_args"),
            ProcessInput(id = "two_args", args = listOf("alpha", "beta")),
        )

        generatedCRepairLoop(
            RepairClientAgentHarness(FakeRepairClient(RepairResponse("fix", listOf(SourcePatch("src/modules/reconstructed.c", goodHelloSource()))))),
            history,
        )
            .repairCompileError(projectDir, collectCompileFailure(projectDir), inputs)

        assertEquals(listOf("no_args", "two_args"), history.all().single().retainedRegressionIds)
        val historyJson = projectDir.resolve("reports/repair_history.json").readText()
        assertTrue(historyJson.contains("no_args"))
        assertTrue(historyJson.contains("two_args"))
    }

    @Test
    fun `repair loop iterates from compile failure through behavior mismatch and persists regressions`() {
        val tempDir = createTempDirectory("repair-converge-")
        val original = compileC(tempDir, "original", helloProgramSource("hello, world"))
        val projectDir = createProject(tempDir.resolve("project"), reconstructedSource = "int decomp_engine_main(void) {\n")
        val historyPath = projectDir.resolve("reports/repair_history.json")
        val inputs = listOf(
            ProcessInput(id = "default"),
            ProcessInput(id = "argument", args = listOf("kept")),
        )
        val client = QueueRepairClient(
            RepairResponse("make it compile", listOf(SourcePatch("src/modules/reconstructed.c", helloMainSource("wrong")))),
            RepairResponse("match observed output", listOf(SourcePatch("src/modules/reconstructed.c", goodHelloSource()))),
        )

        val result = generatedCRepairLoop(RepairClientAgentHarness(client), RepairHistory(historyPath)).repairUntilValid(
            projectDir = projectDir,
            originalBinary = original,
            inputs = inputs,
            maxIterations = 3,
        )

        assertTrue(result.validation.matches)
        assertEquals(listOf("compile", "behavior"), result.iterations.map { it.failureKind })
        assertEquals(false, result.iterations.first().succeeded)
        assertEquals(true, result.iterations.last().succeeded)
        assertEquals("compile", result.iterations.first().before?.kind)
        assertEquals("behavior", result.iterations.first().after?.kind)
        assertEquals("valid", result.iterations.last().after?.kind)
        assertTrue(inputs.all { client.requests.last().prompt.contains(it.id) })
        assertTrue(projectDir.resolve("reports/iteration_1_behavior.diff.json").exists())
        ModuleRevisionGraph.open(projectDir, GeneratedCRepairIndexProfile).use { graph ->
            val accepted = graph.snapshot.nodes.single { it.id == graph.snapshot.fullyAcceptedHeadId }
            assertEquals(accepted.sourceRevisionSha256, accepted.validationProof?.sourceRevisionSha256)
            assertEquals(RepairRunStatus.FULLY_ACCEPTED, graph.snapshot.runs.last().status)
            assertTrue(accepted.validationProof?.cleanupVerified == true)
        }

        val reloaded = RepairHistory(historyPath)
        assertEquals(inputs.sortedBy { it.id }, reloaded.retainedInputs())
        assertEquals(2, reloaded.all().size)
        assertTrue(historyPath.readText().contains("\"before\""))
        assertTrue(historyPath.readText().contains("\"after\""))
    }

    @Test
    fun `reloaded repair history retains earlier regressions in later requests`() {
        val tempDir = createTempDirectory("repair-reload-")
        val projectDir = createProject(tempDir.resolve("project"), reconstructedSource = "int decomp_engine_main(void) {\n")
        val historyPath = projectDir.resolve("reports/repair_history.json")
        RepairHistory(historyPath).retain(listOf(ProcessInput("earlier", stdin = "old\n".toByteArray())))
        val client = QueueRepairClient(RepairResponse("fix", listOf(SourcePatch("src/modules/reconstructed.c", goodHelloSource()))))

        generatedCRepairLoop(RepairClientAgentHarness(client), RepairHistory(historyPath)).repairCompileError(
            projectDir,
            collectCompileFailure(projectDir),
            listOf(ProcessInput("new", args = listOf("value"))),
        )

        assertTrue(listOf("earlier", "new").all { client.requests.single().prompt.contains(it) })
    }

    @Test
    fun `repair discovers manifest-owned modules and sends compile-relevant context`() {
        val tempDir = createTempDirectory("repair-tree-")
        val projectDir = tempDir.resolve("project")
        SourceTreeGenerator.generate(multiModuleModel(), projectDir)
        val parsePath = projectDir.resolve("src/modules/parse.c")
        val validParse = parsePath.readText()
        parsePath.writeText(validParse + "\nint unfinished_repair(\n")
        val client = FakeRepairClient(RepairResponse("repair parse module", listOf(SourcePatch("src/modules/parse.c", validParse))))

        generatedCRepairLoop(
            RepairClientAgentHarness(client),
            RepairHistory(projectDir.resolve("reports/repair_history.json")),
        ).repairCompileError(
            projectDir,
            collectCompileFailure(projectDir),
            listOf(ProcessInput("default")),
        )

        assertTrue(parsePath.readText().contains("unfinished_repair"))
        val repaired = RepairHistory(projectDir.resolve("reports/repair_history.json")).all().single()
        assertEquals(RepairAttemptDisposition.PROVISIONAL, repaired.disposition)
        assertEquals(validParse, repaired.patches.single().replacementBytes.toString(Charsets.UTF_8))
        assertTrue("src/modules/parse.c" in client.lastRequest!!.projectFiles)
        assertTrue("include/modules/parse.h" in client.lastRequest!!.projectFiles)
        assertTrue("src/modules/render.c" !in client.lastRequest!!.projectFiles)
        assertTrue(projectDir.resolve("reports/source_revisions.jsonl").readText().contains("src/modules/parse.c"))
    }

    @Test
    fun `manifest restriction rejects an invalid multi-file response before any write`() {
        val tempDir = createTempDirectory("repair-tree-atomic-")
        val projectDir = tempDir.resolve("project")
        SourceTreeGenerator.generate(multiModuleModel(), projectDir)
        val parsePath = projectDir.resolve("src/modules/parse.c")
        parsePath.writeText("broken\n")
        val before = parsePath.readText()
        val client = FakeRepairClient(
            RepairResponse(
                "unsafe response",
                listOf(SourcePatch("src/modules/parse.c", "replacement\n"), SourcePatch("src/rogue.c", "rogue\n")),
            ),
        )

        val failure = assertFailsWith<AgentExecutionException> {
            generatedCRepairLoop(
                RepairClientAgentHarness(client),
                RepairHistory(projectDir.resolve("reports/repair_history.json")),
            ).repairCompileError(
                projectDir,
                CompileFailure(listOf("make"), 2, "", "src/modules/parse.c: error"),
                emptyList(),
            )
        }

        assertEquals(AgentFailureKind.WORKSPACE_VIOLATION, failure.failure.kind)
        assertEquals(before, parsePath.readText())
        assertTrue(!projectDir.resolve("src/rogue.c").exists())
    }

    @Test
    fun `compile-breaking behavior repair rolls back to the last buildable tree`() {
        val tempDir = createTempDirectory("repair-rollback-")
        val original = compileC(tempDir, "original", helloProgramSource("hello, world"))
        val projectDir = createProject(tempDir.resolve("project"), reconstructedSource = helloMainSource("wrong"))
        MakeProjectBuilder.build(projectDir)
        val before = projectDir.resolve("src/modules/reconstructed.c").readText()
        val client = QueueRepairClient(RepairResponse("bad repair", listOf(SourcePatch("src/modules/reconstructed.c", "int broken(\n"))))

        assertFailsWith<RepairExhaustedException> {
            generatedCRepairLoop(
                RepairClientAgentHarness(client),
                RepairHistory(projectDir.resolve("reports/repair_history.json")),
            ).repairUntilValid(
                projectDir,
                original,
                listOf(ProcessInput("default")),
                maxIterations = 1,
            )
        }

        assertEquals(before, projectDir.resolve("src/modules/reconstructed.c").readText())
        assertEquals(0, MakeProjectBuilder.build(projectDir).returnCode)
        assertTrue(projectDir.resolve("reports/source_revisions.jsonl").readText().contains("\"accepted\":false"))
    }

    @Test
    fun `public repair loop recovers a pending valid candidate before its initial assessment`() {
        val tempDir = createTempDirectory("repair-pending-public-")
        val original = compileC(tempDir, "original", helloProgramSource("hello, world"))
        val projectDir = createProject(tempDir.resolve("project"), reconstructedSource = "int decomp_engine_main(void) {\n")
        val target = projectDir.resolve("src/modules/reconstructed.c")
        val parentBytes = target.readBytes()
        val interrupted = ModuleRevisionGraph.open(projectDir, GeneratedCRepairIndexProfile)
        val pending = interrupted.beginAttempt(listOf("src/modules/reconstructed.c"))
        interrupted.installCandidate(pending, mapOf("src/modules/reconstructed.c" to goodHelloSource().toByteArray()))
        interrupted.close()
        assertTrue(!target.readBytes().contentEquals(parentBytes))
        val client = QueueRepairClient(
            RepairResponse("repair recovered parent", listOf(SourcePatch("src/modules/reconstructed.c", goodHelloSource()))),
        )

        val result = generatedCRepairLoop(
            RepairClientAgentHarness(client),
            RepairHistory(projectDir.resolve("reports/repair_history.json")),
        ).repairUntilValid(projectDir, original, listOf(ProcessInput("default")), maxIterations = 1)

        assertTrue(result.validation.matches)
        assertEquals(1, client.requests.size)
        ModuleRevisionGraph.open(projectDir, GeneratedCRepairIndexProfile).use { graph ->
            assertTrue(graph.snapshot.nodes.any { it.recoveredAfterCrash })
        }
    }

    @Test
    fun `one-shot behavior repair rejects a candidate that remains invalid`() {
        val tempDir = createTempDirectory("repair-behavior-reject-")
        val original = compileC(tempDir, "original", helloProgramSource("hello, world"))
        val projectDir = createProject(tempDir.resolve("project"), reconstructedSource = helloMainSource("wrong"))
        val initialBuild = MakeProjectBuilder.build(projectDir)
        val target = projectDir.resolve("src/modules/reconstructed.c")
        val before = target.readBytes()
        val client = FakeRepairClient(
            RepairResponse("still wrong", listOf(SourcePatch("src/modules/reconstructed.c", helloMainSource("also wrong")))),
        )

        val iteration = generatedCRepairLoop(
            RepairClientAgentHarness(client),
            RepairHistory(projectDir.resolve("reports/repair_history.json")),
        ).repairBehaviorMismatch(
            projectDir,
            original,
            initialBuild.projectDir.resolve("build/reconstructed"),
            listOf(ProcessInput("default")),
            projectDir.resolve("reports"),
        )

        assertEquals(false, iteration.succeeded)
        assertEquals("no-validated-improvement", iteration.after?.kind)
        assertContentEquals(before, target.readBytes())
    }

    @Test
    fun `integrated loop rejects a buildable candidate that regresses a retained matching case`() {
        val tempDir = createTempDirectory("repair-retained-regression-")
        val original = compileC(
            tempDir,
            "original",
            "#include <stdio.h>\nint main(int argc, char **argv) { (void)argv; puts(argc > 1 ? \"arg\" : \"zero\"); return 0; }\n",
        )
        val beforeSource = "#include <stdio.h>\nint decomp_engine_main(int argc) { (void)argc; puts(\"zero\"); return 0; }\n"
        val projectDir = createSingleSourceProject(tempDir.resolve("project"), beforeSource)
        val candidate = "#include <stdio.h>\nint decomp_engine_main(int argc) { (void)argc; puts(\"arg\"); return 0; }\n"
        val target = projectDir.resolve("src/modules/reconstructed.c")

        assertFailsWith<RepairExhaustedException> {
            generatedCRepairLoop(
                RepairClientAgentHarness(
                    FakeRepairClient(RepairResponse("swap the mismatch", listOf(SourcePatch("src/modules/reconstructed.c", candidate)))),
                ),
                RepairHistory(projectDir.resolve("reports/repair_history.json")),
            ).repairUntilValid(
                projectDir,
                original,
                listOf(ProcessInput("default"), ProcessInput("argument", args = listOf("x"))),
                maxIterations = 1,
            )
        }

        assertEquals(beforeSource, target.readText())
        assertTrue(projectDir.resolve("reports/source_revisions.jsonl").readText().contains("\"accepted\":false"))
        assertTrue(projectDir.resolve("reports/repair_history.json").readText().contains("retained-regression"))
    }

    @Test
    fun `strict staging refuses an ordinary writable-directory harness before execution`() {
        val tempDir = createTempDirectory("repair-staging-host-refused-")
        val projectDir = createProject(tempDir.resolve("project"), reconstructedSource = "int decomp_engine_main(void) {\n")
        val target = projectDir.resolve("src/modules/reconstructed.c")
        val before = target.readBytes()
        var executed = false
        val hostHarness = AgentHarness { _, _ ->
            executed = true
            error("ordinary host staging must not execute")
        }

        val failure = assertFailsWith<IllegalArgumentException> {
            generatedCRepairLoop(
                hostHarness,
                RepairHistory(projectDir.resolve("reports/repair_history.json")),
            ).repairCompileError(projectDir, collectCompileFailure(projectDir), emptyList())
        }

        assertTrue(failure.message.orEmpty().contains("CapturedRepairAgentHarness"))
        assertTrue(!executed)
        assertContentEquals(before, target.readBytes())
    }

    @Test
    fun `agent termination closes the pending graph and releases its root lock`() {
        val tempDir = createTempDirectory("repair-agent-termination-")
        val projectDir = createProject(tempDir.resolve("project"), reconstructedSource = "int decomp_engine_main(void) {\n")
        val target = projectDir.resolve("src/modules/reconstructed.c")
        val before = target.readBytes()
        val budget = RepairResourceBudget(maximumGraphLockWaitMillis = 100)
        val harness = object : CapturedRepairAgentHarness {
            override fun execute(
                request: AgentExecutionRequest,
                onEvent: (AgentExecutionEvent) -> Unit,
            ): AgentExecutionResult = error("strict captured test must not use a host workspace")

            override fun executeCaptured(
                request: AgentExecutionRequest,
                initialFiles: Map<String, ByteArray>,
                output: BoundedRepairOutput,
                onEvent: (AgentExecutionEvent) -> Unit,
            ): AgentExecutionResult = throw SimulatedAgentTermination()
        }
        val loop = generatedCRepairLoop(
            harness,
            RepairHistory(projectDir.resolve("reports/repair_history.json")),
            resourceBudget = budget,
        )

        assertFailsWith<SimulatedAgentTermination> {
            loop.repairCompileError(projectDir, collectCompileFailure(projectDir), emptyList())
        }
        loop.close()
        assertContentEquals(before, target.readBytes())

        ModuleRevisionGraph.open(projectDir, GeneratedCRepairIndexProfile, budget).use { recovered ->
            assertEquals(null, recovered.snapshot.pendingAttemptId)
            assertTrue(recovered.snapshot.nodes.last().recoveredAfterCrash)
        }
    }

    @Test
    fun `staging rejects oversized agent output before allocation beyond its budget`() {
        val tempDir = createTempDirectory("repair-staging-oversize-")
        val projectDir = createProject(tempDir.resolve("project"), reconstructedSource = "int decomp_engine_main(void) {\n")
        val target = projectDir.resolve("src/modules/reconstructed.c")
        val before = target.readBytes()
        val budget = RepairResourceBudget(maximumPatchBytes = 1024)
        val harness = capturedReplacingHarness(ByteArray(1025) { 'x'.code.toByte() })

        assertFailsWith<RepairBudgetExceededException> {
            generatedCRepairLoop(
                harness,
                RepairHistory(projectDir.resolve("reports/repair_history.json")),
                resourceBudget = budget,
            ).repairCompileError(projectDir, collectCompileFailure(projectDir), emptyList())
        }

        assertContentEquals(before, target.readBytes())
    }

    @Test
    fun `strict staging counts directories and files before agent execution`() {
        var executed = false
        val harness = object : CapturedRepairAgentHarness {
            override fun execute(request: AgentExecutionRequest, onEvent: (AgentExecutionEvent) -> Unit) =
                error("host execution is forbidden")

            override fun executeCaptured(
                request: AgentExecutionRequest,
                initialFiles: Map<String, ByteArray>,
                output: BoundedRepairOutput,
                onEvent: (AgentExecutionEvent) -> Unit,
            ): AgentExecutionResult {
                executed = true
                return AgentExecutionResult(AgentStopReason.NO_CHANGES)
            }
        }
        val requestFactory: (decompengine.agent.AgentWorkspaceRoot) -> AgentExecutionRequest = { root ->
            AgentExecutionRequest(
                "bounded capture",
                listOf(root),
                accessPolicy = decompengine.agent.AgentAccessPolicy(emptyList()),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            CapturedRepairStagingAuthority.execute(
                harness,
                mapOf("a/b/c.txt" to byteArrayOf(1)),
                emptySet(),
                RepairResourceBudget(maximumStagingDirectories = 2),
                requestFactory,
                {},
            )
        }
        assertFailsWith<IllegalArgumentException> {
            CapturedRepairStagingAuthority.execute(
                harness,
                mapOf("a.txt" to byteArrayOf(1), "b.txt" to byteArrayOf(2)),
                emptySet(),
                RepairResourceBudget(maximumContextFiles = 1, maximumPatchFiles = 1),
                requestFactory,
                {},
            )
        }
        assertTrue(!executed)
    }

    @Test
    fun `strict captured staging closes the mutation sink against background writers`() {
        lateinit var retainedOutput: BoundedRepairOutput
        val harness = object : CapturedRepairAgentHarness {
            override fun execute(request: AgentExecutionRequest, onEvent: (AgentExecutionEvent) -> Unit) =
                error("host execution is forbidden")

            override fun executeCaptured(
                request: AgentExecutionRequest,
                initialFiles: Map<String, ByteArray>,
                output: BoundedRepairOutput,
                onEvent: (AgentExecutionEvent) -> Unit,
            ): AgentExecutionResult {
                retainedOutput = output
                return AgentExecutionResult(AgentStopReason.NO_CHANGES)
            }
        }
        CapturedRepairStagingAuthority.execute(
            harness,
            mapOf("source.txt" to "before".toByteArray()),
            setOf("source.txt"),
            RepairResourceBudget(),
            { root ->
                AgentExecutionRequest(
                    "bounded capture",
                    listOf(root),
                    accessPolicy = decompengine.agent.AgentAccessPolicy(
                        listOf(
                            decompengine.agent.AgentPathRule(
                                AgentWorkspacePath(root.id, "source.txt"),
                                setOf(AgentOperation.READ_FILE, AgentOperation.WRITE_FILE),
                            ),
                        ),
                    ),
                )
            },
            {},
        )
        assertFailsWith<IllegalStateException> {
            retainedOutput.replace("source.txt", "late".toByteArray())
        }
    }

    @Test
    fun `legacy captured adapter rejects malformed UTF-8 before sending a repair request`() {
        val client = FakeRepairClient(RepairResponse("must not run", emptyList()))
        val harness = RepairClientAgentHarness(client)
        val failure = assertFailsWith<AgentExecutionException> {
            CapturedRepairStagingAuthority.execute(
                harness,
                mapOf("source.bin" to byteArrayOf(0xc3.toByte(), 0x28)),
                setOf("source.bin"),
                RepairResourceBudget(),
                { root ->
                    AgentExecutionRequest(
                        "repair captured source",
                        listOf(root),
                        accessPolicy = decompengine.agent.AgentAccessPolicy(
                            listOf(
                                decompengine.agent.AgentPathRule(
                                    AgentWorkspacePath(root.id, "source.bin"),
                                    setOf(AgentOperation.READ_FILE, AgentOperation.WRITE_FILE),
                                ),
                            ),
                        ),
                    )
                },
                {},
            )
        }

        assertEquals(AgentFailureKind.WORKSPACE_VIOLATION, failure.failure.kind)
        assertTrue(failure.message.orEmpty().contains("not valid UTF-8"))
        assertEquals(null, client.lastRequest)
    }

    @Test
    fun `generic repair graph and history accept byte-neutral non-UTF8 sources`() {
        val project = createTempDirectory("repair-binary-profile-").resolve("project")
        project.resolve("code").createDirectories()
        val target = project.resolve("code/program.bin")
        val parent = byteArrayOf(0xff.toByte(), 0x00)
        val candidate = byteArrayOf(0xfe.toByte(), 0x01)
        target.writeBytes(parent)
        val profile = DeclarativeRepairIndexProfile(
            "binary-layout-v1",
            RepairIndexLayout(
                sourcePaths = listOf("code/program.bin"),
                editablePaths = listOf("code/program.bin"),
            ),
        )
        val harness = object : CapturedRepairAgentHarness {
            override fun execute(request: AgentExecutionRequest, onEvent: (AgentExecutionEvent) -> Unit) =
                error("binary repair must use captured staging")

            override fun executeCaptured(
                request: AgentExecutionRequest,
                initialFiles: Map<String, ByteArray>,
                output: BoundedRepairOutput,
                onEvent: (AgentExecutionEvent) -> Unit,
            ): AgentExecutionResult {
                val path = AgentWorkspacePath("project", "code/program.bin")
                output.replace(path.relativePath, candidate)
                return AgentExecutionResult(
                    AgentStopReason.COMPLETED,
                    "binary replacement",
                    listOf(
                        AgentFileChange(
                            path,
                            AgentFileChangeKind.MODIFIED,
                            sha256(parent),
                            sha256(candidate),
                            candidate.size.toLong(),
                        ),
                    ),
                )
            }
        }
        val historyPath = project.resolve("reports/repair_history.json")
        val loop = TraceGuidedRepairLoop.forTesting(
            harness,
            RepairHistory(historyPath),
            profile,
            object : RepairValidationStrategy {
                override val assurance = RepairValidationAssurance.TEST_ONLY_HOST_PROCESS
                override fun requireAvailable() = Unit
                override fun compile(
                    projectDir: Path,
                    logPath: Path,
                    budget: RepairResourceBudget,
                ): CompileFailure? = null
                override fun rebuiltProgram(projectDir: Path, budget: RepairResourceBudget): Path =
                    error("compile-only binary fixture")
                override fun evaluateBehavior(
                    id: String,
                    projectDir: Path,
                    originalBinary: Path,
                    rebuiltBinary: Path,
                    inputs: List<ProcessInput>,
                    reportsDir: Path,
                    budget: RepairResourceBudget,
                ) = error("compile-only binary fixture")
            },
            CapturedRepairStagingAuthority,
        )

        val iteration = loop.repairCompileError(
            project,
            CompileFailure(listOf("tool"), 1, "", "code/program.bin: failed"),
            emptyList(),
        )

        assertContentEquals(parent, target.readBytes())
        assertContentEquals(candidate, iteration.patches.single().replacementBytes)
        assertTrue(historyPath.readText().contains("\"replacementHex\": \"fe01\""))
        ModuleRevisionGraph.open(project, profile).use { graph ->
            assertContentEquals(candidate, graph.derivedRepairIterations().single().patches.single().replacementBytes)
        }
    }

    @Test
    fun `compile strategy exception immediately restores the observed candidate`() {
        val tempDir = createTempDirectory("repair-compile-throw-")
        val parent = "int decomp_engine_main(void) {\n"
        val project = createProject(tempDir.resolve("project"), parent)
        val target = project.resolve("src/modules/reconstructed.c")
        val candidate = goodHelloSource().toByteArray()
        val originalFailure = IllegalStateException("compile boundary failed after observing candidate")
        val validation = object : RepairValidationStrategy {
            override val assurance = RepairValidationAssurance.TEST_ONLY_HOST_PROCESS
            override fun requireAvailable() = Unit
            override fun compile(projectDir: Path, logPath: Path, budget: RepairResourceBudget): CompileFailure? {
                assertContentEquals(candidate, projectDir.resolve("src/modules/reconstructed.c").readBytes())
                assertEquals(parent, target.readText())
                throw originalFailure
            }
            override fun rebuiltProgram(projectDir: Path, budget: RepairResourceBudget): Path =
                error("compile-only fixture")
            override fun evaluateBehavior(
                id: String,
                projectDir: Path,
                originalBinary: Path,
                rebuiltBinary: Path,
                inputs: List<ProcessInput>,
                reportsDir: Path,
                budget: RepairResourceBudget,
            ) = error("compile-only fixture")
        }
        val loop = TraceGuidedRepairLoop.forTesting(
            capturedReplacingHarness(candidate),
            RepairHistory(project.resolve("reports/repair_history.json")),
            GeneratedCRepairIndexProfile,
            validation,
            CapturedRepairStagingAuthority,
        )

        val observed = assertFailsWith<IllegalStateException> {
            loop.repairCompileError(
                project,
                CompileFailure(listOf("cc"), 1, "", "src/modules/reconstructed.c: error"),
                emptyList(),
            )
        }

        assertTrue(observed === originalFailure)
        assertEquals(parent, target.readText())
        assertEquals("validation-error",
            RepairHistory(project.resolve("reports/repair_history.json")).all().single().after?.kind)
        ModuleRevisionGraph.open(project, GeneratedCRepairIndexProfile).use { graph ->
            assertEquals(null, graph.snapshot.pendingAttemptId)
            assertEquals(ModuleRevisionStatus.REJECTED, graph.snapshot.nodes.last().status)
        }
    }

    @Test
    fun `complete staging context is budgeted before a durable attempt begins`() {
        val project = createTempDirectory("repair-context-preflight-").resolve("project")
        project.resolve("code").createDirectories()
        project.resolve("diagnostics").createDirectories()
        project.resolve("reports").createDirectories()
        val target = project.resolve("code/program.bin")
        target.writeBytes(byteArrayOf(1, 2))
        project.resolve("diagnostics/context.bin").writeBytes(ByteArray(8) { 7 })
        val profile = DeclarativeRepairIndexProfile(
            "context-preflight-v1",
            RepairIndexLayout(
                sourcePaths = listOf("code/program.bin", "diagnostics/context.bin"),
                editablePaths = listOf("code/program.bin"),
                modules = listOf(
                    RepairModuleEvidence(
                        id = "program",
                        ownedPaths = listOf("code/program.bin", "diagnostics/context.bin"),
                    ),
                ),
                sharedContextPaths = listOf("diagnostics/context.bin"),
            ),
        )
        val budget = RepairResourceBudget(
            maximumContextBytes = 64,
            maximumStagingBytes = 4,
            maximumPatchBytes = 4,
        )
        val harnessCalls = AtomicInteger()
        val harness = object : CapturedRepairAgentHarness {
            override fun execute(request: AgentExecutionRequest, onEvent: (AgentExecutionEvent) -> Unit) =
                error("captured staging required")
            override fun executeCaptured(
                request: AgentExecutionRequest,
                initialFiles: Map<String, ByteArray>,
                output: BoundedRepairOutput,
                onEvent: (AgentExecutionEvent) -> Unit,
            ): AgentExecutionResult {
                harnessCalls.incrementAndGet()
                error("agent must not run when the complete staging context exceeds budget")
            }
        }
        val validation = object : RepairValidationStrategy {
            override val assurance = RepairValidationAssurance.TEST_ONLY_HOST_PROCESS
            override fun requireAvailable() = Unit
            override fun compile(projectDir: Path, logPath: Path, budget: RepairResourceBudget): CompileFailure? = null
            override fun rebuiltProgram(projectDir: Path, budget: RepairResourceBudget): Path = error("unused")
            override fun evaluateBehavior(
                id: String,
                projectDir: Path,
                originalBinary: Path,
                rebuiltBinary: Path,
                inputs: List<ProcessInput>,
                reportsDir: Path,
                budget: RepairResourceBudget,
            ) = error("unused")
        }
        val loop = TraceGuidedRepairLoop.forTesting(
            harness,
            RepairHistory(project.resolve("reports/repair_history.json")),
            profile,
            validation,
            CapturedRepairStagingAuthority,
            resourceBudget = budget,
        )

        assertFailsWith<RepairBudgetExceededException> {
            loop.repairCompileError(
                project,
                CompileFailure(listOf("tool"), 1, "", "diagnostics/context.bin: error"),
                emptyList(),
            )
        }

        assertEquals(0, harnessCalls.get())
        assertContentEquals(byteArrayOf(1, 2), target.readBytes())
        ModuleRevisionGraph.open(project, profile, budget).use { graph ->
            assertEquals(null, graph.snapshot.pendingAttemptId)
        }
    }

    @Test
    fun `history and compatibility log are derived after a crash following graph head commit`() {
        val tempDir = createTempDirectory("repair-evidence-reconcile-")
        val original = compileC(tempDir, "original", helloProgramSource("hello, world"))
        val projectDir = createProject(tempDir.resolve("project"), reconstructedSource = goodHelloSource())
        val target = projectDir.resolve("src/modules/reconstructed.c")
        val candidate = target.readText() + "\n/* behavior-preserving repair */\n"
        val graph = ModuleRevisionGraph.openForTesting(
            projectDir,
            GeneratedCRepairIndexProfile,
            faultInjector = ModuleRevisionFaultInjector { point ->
                if (point == ModuleRevisionFaultPoint.AfterHeadPersist) throw SimulatedEvidenceCrash()
            },
        )
        val corpus = graph.retainRegressionInputs(listOf(ProcessInput("default")))
        val attempt = graph.beginAttempt(
            listOf("src/modules/reconstructed.c"),
            RevisionRepairMetadata(
                1,
                "behavior",
                "preserve behavior",
                null,
                listOf("default"),
                RepairEvidence("behavior", "candidate requested"),
                corpus.sha256,
                publicationMode = RepairPublicationMode.TEST_ONLY_NON_RELEASE,
            ),
        )
        graph.annotateAttempt(attempt, "append a harmless comment")
        graph.installCandidate(attempt, mapOf("src/modules/reconstructed.c" to candidate.toByteArray()))
        assertFailsWith<SimulatedEvidenceCrash> {
            graph.accept(attempt, RepairEvidence("valid", "retained behavior matched", "reports/valid.json"))
        }
        graph.close()
        assertTrue(!projectDir.resolve("reports/repair_history.json").exists())

        val history = RepairHistory(projectDir.resolve("reports/repair_history.json"))
        val result = generatedCRepairLoop(
            object : AgentHarness {
                override fun execute(
                    request: AgentExecutionRequest,
                    onEvent: (AgentExecutionEvent) -> Unit,
                ): AgentExecutionResult = error("valid recovered head must not invoke the agent")
            },
            history,
        ).repairUntilValid(projectDir, original, listOf(ProcessInput("default")), maxIterations = 1)

        assertTrue(result.validation.matches)
        assertEquals("append a harmless comment", history.all().single().summary)
        assertEquals("valid", history.all().single().after?.kind)
        assertTrue(projectDir.resolve("reports/source_revisions.jsonl").readText().contains("\"accepted\":true"))
    }

    @Test
    fun `repair history freezes ingress and returns Java immutable detached projections`() {
        val historyPath = createTempDirectory("repair-history-freeze-").resolve("reports/repair_history.json")
        val history = RepairHistory(historyPath)
        val args = arrayListOf("before")
        val stdin = byteArrayOf(1, 2, 3)
        history.retain(listOf(ProcessInput("case", args, stdin)))
        args[0] = "after"
        stdin[0] = 99

        val patchBytes = byteArrayOf(4, 5, 6)
        val patches = arrayListOf(RepairPatch("code/program.bin", patchBytes))
        val retainedIds = arrayListOf("case")
        history.append(
            RepairIteration(
                index = 1,
                failureKind = "compile",
                prompt = "repair",
                summary = "detached",
                patches = patches,
                retainedRegressionIds = retainedIds,
            ),
        )
        patchBytes[0] = 88
        patches.clear()
        retainedIds.clear()

        val projectedInputs = history.retainedInputs()
        val projected = history.all()
        assertEquals(listOf("before"), projectedInputs.single().args)
        assertContentEquals(byteArrayOf(1, 2, 3), projectedInputs.single().stdin)
        assertContentEquals(byteArrayOf(4, 5, 6), projected.single().patches.single().replacementBytes)
        assertEquals(listOf("case"), projected.single().retainedRegressionIds)
        projectedInputs.single().stdin[1] = 77
        assertContentEquals(byteArrayOf(1, 2, 3), history.retainedInputs().single().stdin)
        assertFailsWith<UnsupportedOperationException> {
            @Suppress("UNCHECKED_CAST")
            (projected as MutableList<RepairIteration>).clear()
        }
        assertFailsWith<UnsupportedOperationException> {
            @Suppress("UNCHECKED_CAST")
            (projected.single().patches as MutableList<RepairPatch>).clear()
        }

        val reopened = RepairHistory(historyPath)
        assertEquals(listOf("before"), reopened.retainedInputs().single().args)
        assertContentEquals(byteArrayOf(1, 2, 3), reopened.retainedInputs().single().stdin)
        assertContentEquals(byteArrayOf(4, 5, 6), reopened.all().single().patches.single().replacementBytes)
    }

    private fun generatedCRepairLoop(
        harness: AgentHarness,
        history: RepairHistory,
        resourceBudget: RepairResourceBudget = RepairResourceBudget(),
        limits: AgentExecutionLimits = AgentExecutionLimits(),
        cancellation: AgentCancellation = AgentCancellation.NONE,
    ): TraceGuidedRepairLoop = TraceGuidedRepairLoop.forTesting(
        harness,
        history,
        GeneratedCRepairIndexProfile,
        GeneratedCRepairValidationStrategy(TestOnlyGeneratedCRepairValidationBoundary),
        CapturedRepairStagingAuthority,
        limits = limits,
        cancellation = cancellation,
        resourceBudget = resourceBudget,
    )

    private class FakeRepairClient(private val response: RepairResponse) : RepairClient {
        var lastRequest: RepairRequest? = null

        override fun requestRepair(request: RepairRequest, invocation: RepairClientInvocation): RepairResponse {
            lastRequest = request
            return response
        }
    }

    /** Every regular file of the project except the reports, which hold the history, graph and receipts. */
    private fun filesOutsideReports(project: java.nio.file.Path): Map<String, ByteArray> =
        Files.walk(project).use { paths ->
            paths.filter { Files.isRegularFile(it, java.nio.file.LinkOption.NOFOLLOW_LINKS) }
                .map { project.relativize(it).toString() to it }
                .filter { (relative, _) -> !relative.startsWith("reports/") }
                .toList()
                .associate { (relative, path) -> relative to Files.readAllBytes(path) }
                .toSortedMap()
        }

    private fun unfinishedOutcomeHarness(
        outcome: AgentExecutionOutcome,
        providerEvidence: AgentExecutionProviderEvidence = unfinishedBuiltinInvocationEvidence(outcome),
    ): CapturedRepairAgentHarness =
        object : CapturedRepairAgentHarness {
            override fun execute(
                request: AgentExecutionRequest,
                onEvent: (AgentExecutionEvent) -> Unit,
            ): AgentExecutionResult = error("receipt-aware repair must not discard the invocation receipt")

            override fun executeCaptured(
                request: AgentExecutionRequest,
                initialFiles: Map<String, ByteArray>,
                output: BoundedRepairOutput,
                onEvent: (AgentExecutionEvent) -> Unit,
            ): AgentExecutionResult = error("receipt-aware repair must not discard the invocation receipt")

            override fun executeCapturedReceipt(
                request: AgentExecutionRequest,
                initialFiles: Map<String, ByteArray>,
                output: BoundedRepairOutput,
                onEvent: (AgentExecutionEvent) -> Unit,
            ): AgentExecutionReceipt = AgentExecutionReceipt(
                AgentExecutionRequestBinding.capture(request),
                outcome,
                providerEvidence,
            )
        }

    private fun capturedReplacingHarness(replacement: ByteArray): CapturedRepairAgentHarness = object : CapturedRepairAgentHarness {
        override fun execute(
            request: AgentExecutionRequest,
            onEvent: (AgentExecutionEvent) -> Unit,
        ): AgentExecutionResult = error("strict captured test must not use a host workspace")

        override fun executeCaptured(
            request: AgentExecutionRequest,
            initialFiles: Map<String, ByteArray>,
            output: BoundedRepairOutput,
            onEvent: (AgentExecutionEvent) -> Unit,
        ): AgentExecutionResult {
            val path = AgentWorkspacePath("project", "src/modules/reconstructed.c")
            val before = initialFiles.getValue(path.relativePath)
            output.replace(path.relativePath, replacement)
            return AgentExecutionResult(
                AgentStopReason.COMPLETED,
                "malicious staging output",
                listOf(
                    AgentFileChange(
                        path,
                        AgentFileChangeKind.MODIFIED,
                        sha256(before),
                        sha256(replacement),
                        replacement.size.toLong(),
                    ),
                ),
            )
        }
    }

    private fun createSingleSourceProject(projectDir: Path, source: String): Path {
        projectDir.resolve("src/modules").createDirectories()
        projectDir.resolve("include/modules").createDirectories()
        projectDir.resolve("reports").createDirectories()
        projectDir.resolve("Makefile").writeText(
            "CC ?= cc\nCFLAGS ?= -std=c11 -Wall -Wextra -Werror -Iinclude\nTARGET ?= build/reconstructed\n" +
                "all: ${'$'}(TARGET)\n${'$'}(TARGET): src/main.c src/modules/reconstructed.c include/modules/reconstructed.h\n" +
                "\t@mkdir -p ${'$'}(dir ${'$'}@)\n" +
                "\t${'$'}(CC) ${'$'}(CFLAGS) src/main.c src/modules/reconstructed.c -o ${'$'}@\n",
        )
        projectDir.resolve("include/modules/reconstructed.h").writeText("int decomp_engine_main(int argc);\n")
        projectDir.resolve("src/main.c").writeText(
            "#include \"modules/reconstructed.h\"\nint main(int argc, char **argv) { (void)argv; return decomp_engine_main(argc); }\n",
        )
        projectDir.resolve("src/modules/reconstructed.c").writeText(source)
        return projectDir
    }

    private class SimulatedEvidenceCrash : Error("simulated crash after graph-head persistence")
    private class SimulatedAgentTermination : Error("simulated agent process termination")

    private class QueueRepairClient(vararg responses: RepairResponse) : RepairClient {
        private val responses = ArrayDeque(responses.toList())
        val requests = mutableListOf<RepairRequest>()

        override fun requestRepair(request: RepairRequest, invocation: RepairClientInvocation): RepairResponse {
            requests += request
            return responses.removeFirstOrNull() ?: error("unexpected repair request")
        }
    }

    private fun createProject(projectDir: java.nio.file.Path, reconstructedSource: String): java.nio.file.Path {
        projectDir.resolve("src").createDirectories()
        projectDir.resolve("src/modules").createDirectories()
        projectDir.resolve("include/modules").createDirectories()
        projectDir.resolve("reports").createDirectories()
        projectDir.resolve("Makefile").writeText(
            """
            CC ?= gcc
            CFLAGS ?= -std=c11 -Wall -Wextra -Werror -Iinclude
            TARGET ?= build/reconstructed
            SOURCES := src/main.c src/modules/reconstructed.c

            all: ${'$'}(TARGET)

            ${'$'}(TARGET): ${'$'}(SOURCES) include/modules/reconstructed.h
            	@mkdir -p ${'$'}(dir ${'$'}@)
            	${'$'}(CC) ${'$'}(CFLAGS) ${'$'}(SOURCES) -o ${'$'}@
            """.trimIndent() + "\n",
        )
        projectDir.resolve("include/modules/reconstructed.h").writeText(
            """
            #ifndef DECOMP_ENGINE_H
            #define DECOMP_ENGINE_H

            int decomp_engine_main(void);

            #endif
            """.trimIndent() + "\n",
        )
        projectDir.resolve("src/main.c").writeText(
            """
            #include "modules/reconstructed.h"

            int main(void) {
                return decomp_engine_main();
            }
            """.trimIndent() + "\n",
        )
        projectDir.resolve("src/modules/reconstructed.c").writeText(reconstructedSource)
        return projectDir
    }

    private fun multiModuleModel() = RecoveredProgramModel(
        inputSha256 = "repair-fixture",
        functions = listOf(
            RecoveredFunction("fn_1000", "parse_input", 0x1000UL, "int parse_input(void)"),
            RecoveredFunction("fn_2000", "render_page", 0x2000UL, "int render_page(void)"),
        ),
    )

    private fun collectCompileFailure(projectDir: java.nio.file.Path): CompileFailure {
        val process = ProcessBuilder("make")
            .directory(projectDir.toFile())
            .redirectErrorStream(false)
            .start()
        val stdout = process.inputStream.bufferedReader().readText()
        val stderr = process.errorStream.bufferedReader().readText()
        val exitCode = process.waitFor()
        assertTrue(exitCode != 0)
        return CompileFailure(listOf("make"), exitCode, stdout, stderr)
    }

    private fun compileC(tempDir: java.nio.file.Path, name: String, source: String): java.nio.file.Path {
        val buildDir = tempDir.resolve(name).createDirectories()
        val sourcePath = buildDir.resolve("$name.c")
        val binaryPath = buildDir.resolve(name)
        sourcePath.writeText(source)
        val process = ProcessBuilder("gcc", sourcePath.pathString, "-o", binaryPath.pathString)
            .redirectErrorStream(true)
            .start()
        val output = process.inputStream.bufferedReader().readText()
        val exitCode = process.waitFor()
        check(exitCode == 0) { "gcc failed: $output" }
        return binaryPath
    }

    private fun helloProgramSource(message: String): String = """
        #include <stdio.h>

        int main(void) {
            puts("$message");
            return 0;
        }
    """.trimIndent() + "\n"

    private fun helloMainSource(message: String): String = """
        #include <stdio.h>

        int decomp_engine_main(void) {
            puts("$message");
            return 0;
        }
    """.trimIndent() + "\n"

    private fun goodHelloSource(): String = helloMainSource("hello, world")
}
