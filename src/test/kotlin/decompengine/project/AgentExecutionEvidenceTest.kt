package decompengine.project

import decompengine.acp.ACP_STABLE_PROTOCOL_VERSION
import decompengine.acp.AcpHarnessProvenance
import decompengine.agent.AgentExecutionEvent
import decompengine.builtin.BuiltinLoopEvidence
import decompengine.builtin.BuiltinStop
import decompengine.agent.AgentAccessPolicy
import decompengine.agent.AgentExecutionRequest
import decompengine.agent.AgentExecutionRequestBinding
import decompengine.agent.AgentExecutionOutcome
import decompengine.agent.AgentExecutionReceipt
import decompengine.agent.AgentExecutionResult
import decompengine.agent.AgentFileChange
import decompengine.agent.AgentFileChangeEvent
import decompengine.agent.AgentFileChangeKind
import decompengine.agent.AgentFailure
import decompengine.agent.AgentFailureKind
import decompengine.agent.AgentHarness
import decompengine.agent.AgentOperation
import decompengine.agent.AgentPathRule
import decompengine.agent.AgentMessageEvent
import decompengine.agent.AgentMessageRole
import decompengine.agent.AgentStopReason
import decompengine.agent.AgentUsage
import decompengine.agent.AgentWorkspacePath
import decompengine.agent.AgentWorkspaceRoot
import decompengine.oracle.behavior.LlvmBehaviorCandidateAcpLineageIndexV2Publisher
import decompengine.oracle.behavior.LlvmBehaviorCandidateAcpLineageIndexV2Verifier
import decompengine.oracle.core.DescriptorBoundAtomicStateFile
import java.time.Duration
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermission
import kotlin.io.path.createTempDirectory
import kotlin.io.path.createDirectories
import kotlin.io.path.deleteIfExists
import kotlin.io.path.exists
import kotlin.io.path.readBytes
import kotlin.io.path.readText
import kotlin.io.path.writeText
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class AgentExecutionEvidenceTest {
    @Test
    fun `tool detail commitments cannot move delimiters between keys and values`() {
        assertNotEquals(
            digestCanonicalEvidenceMap(mapOf("a" to "b\u0000c")),
            digestCanonicalEvidenceMap(mapOf("a\u0000b" to "c")),
        )
    }

    @Test
    fun `event recorder retains an explicit bounded incomplete prefix`() {
        val recorder = BoundedAgentExecutionEventRecorder(maximumEvents = 1)
        recorder.record(AgentMessageEvent(0, "first", AgentMessageRole.ASSISTANT, "one"))

        assertFailsWith<IllegalArgumentException> {
            recorder.record(AgentMessageEvent(1, "second", AgentMessageRole.ASSISTANT, "two"))
        }

        val snapshot = recorder.receiptSnapshot()
        assertFalse(snapshot.complete)
        assertEquals(2, snapshot.observedEventCount)
        assertEquals(1, snapshot.events.size)
        assertEquals("event-count-limit", snapshot.truncationReason)
    }

    @Test
    fun `ACP reconstruction archives bounded execution and validation evidence`() {
        val temp = createTempDirectory("acp-execution-evidence-")
        val project = temp.resolve("project")
        val sessionId = "session-secret-must-not-be-archived"
        val message = "peer assistant text must be represented by digest"
        val toolTitle = "peer tool title must be represented by digest"
        // The tree the workflow wrote for this scripted ACP invocation, frozen before the workflow
        // stopped writing ACP receipts.
        FrozenAcpProjectTrees.extract("evidence-first", project)
        val manifest = SourceTreeManifestReader.read(project, GeneratedCMakeReconstructionProfile.descriptor)
        val checkpointRequestSha256 = Json.parseToJsonElement(project.resolve("reports/modules/parse.json").readText())
            .jsonObject.getValue("executionRequestSha256").jsonPrimitive.content

        val evidencePath = "reports/agent-executions/parse.json"
        val evidenceFile = project.resolve(evidencePath)
        assertTrue(evidenceFile.exists())
        val text = evidenceFile.readText()
        val evidence = Json.parseToJsonElement(text).jsonObject
        assertEquals(2, evidence.getValue("schemaVersion").jsonPrimitive.int)
        assertEquals("acp", evidence.getValue("factoryProvenance").jsonObject.getValue("harness").jsonPrimitive.content)
        assertEquals(ACP_STABLE_PROTOCOL_VERSION, evidence.getValue("protocol").jsonObject.getValue("version").jsonPrimitive.int)
        val negotiatedImplementation = evidence.getValue("agent").jsonObject
            .getValue("negotiatedImplementation").jsonObject
        assertEquals(
            digest("fake-acp-agent"),
            negotiatedImplementation.getValue("name").jsonObject.getValue("sha256").jsonPrimitive.content,
        )
        assertEquals(
            14,
            negotiatedImplementation.getValue("name").jsonObject.getValue("encodedBytes").jsonPrimitive.int,
        )
        assertTrue(
            evidence.getValue("agent").jsonObject
                .getValue("negotiatedCapabilities").jsonObject.getValue("promptEmbeddedContext").jsonPrimitive.boolean,
        )
        assertEquals(4, evidence.getValue("events").jsonObject.getValue("records").jsonArray.size)
        val turn = evidence.getValue("request").jsonObject
        assertEquals(turn.getValue("promptSha256"), turn.getValue("wirePromptSha256"))
        assertEquals(checkpointRequestSha256, turn.getValue("requestSha256").jsonPrimitive.content)
        listOf(
            "requestSha256",
            "wirePromptSha256",
            "accessPolicySha256",
        ).forEach { field ->
            assertTrue(turn.getValue(field).jsonPrimitive.content.matches(Regex("[0-9a-f]{64}")), field)
        }
        val bounds = evidence.getValue("request").jsonObject
        assertEquals("null", bounds.getValue("maximumInputTokens").toString())
        assertEquals("null", bounds.getValue("maximumOutputTokens").toString())
        assertEquals(
            1,
            evidence.getValue("outcome").jsonObject.getValue("result").jsonObject
                .getValue("changes").jsonObject.getValue("records").jsonArray.size,
        )
        assertEquals(
            1,
            evidence.getValue("policyAudits").jsonObject.getValue("filesystem").jsonObject
                .getValue("records").jsonArray.size,
        )
        assertEquals(
            1,
            evidence.getValue("policyAudits").jsonObject.getValue("terminal").jsonObject
                .getValue("records").jsonArray.size,
        )
        assertEquals(
            1,
            evidence.getValue("policyAudits").jsonObject.getValue("permission").jsonObject
                .getValue("records").jsonArray.size,
        )
        assertEquals(
            digest("sandbox-evidence-v1"),
            evidence.getValue("sandbox").jsonObject.getValue("provider").jsonObject
                .getValue("sha256").jsonPrimitive.content,
        )
        assertTrue(evidence.getValue("lifecycle").jsonObject.getValue("releaseComplete").jsonPrimitive.boolean)
        assertFalse(text.contains(sessionId))
        assertFalse(text.contains(message))
        assertFalse(text.contains(toolTitle))
        assertFalse(text.contains("stderr peer output"))

        val checkpoint = project.resolve("reports/modules/parse.json").readText()
        assertTrue(checkpoint.contains("\"schemaVersion\": 6"))
        assertTrue(checkpoint.contains("\"executionEvidencePath\": \"$evidencePath\""))
        assertTrue(checkpoint.contains(sha256(evidenceFile.readBytes())))
        val manifestEntry = manifest.files.single { it.path == evidencePath }
        assertEquals(sha256(evidenceFile.readBytes()), manifestEntry.sha256)
        assertEquals("acp-execution-receipt:v2", manifestEntry.generator)

        assertEquals(0, MakeProjectBuilder.build(project).returnCode)
        val bundle = ArchivalPackager.create(project, temp.resolve("source-tree.zip"))
        assertTrue(evidencePath in bundle.payloadFiles)
        val extracted = temp.resolve("extracted")
        val candidateLineage = ArchivalBundleVerifier.extractAndVerifyCandidateLineage(
            bundle.archivePath,
            extracted,
        )
        assertEquals(text, extracted.resolve(evidencePath).readText())
        val contribution = candidateLineage.source.acceptedAcpContributions.single()
        assertEquals("reconstruction", contribution.workflow)
        assertEquals("parse", contribution.taskId)
        assertEquals(evidencePath, contribution.receiptPath)
        assertEquals(sha256(evidenceFile.readBytes()), contribution.receiptSha256)
        assertEquals(checkpointRequestSha256, contribution.requestSha256)
        val verifiedSession = requireNotNull(contribution.session)
        assertEquals(digest(sessionId), verifiedSession.sessionId.sha256)
        assertEquals("src/modules/parse.c", contribution.changes.single().path)
        assertEquals(
            captureBuildSourceRevision(extracted).sha256,
            candidateLineage.source.sourceRevision.sha256,
        )
        assertEquals(null, candidateLineage.source.repairGraphHeadId)
        assertFailsWith<UnsupportedOperationException> {
            (candidateLineage.source.acceptedAcpContributions as MutableList).clear()
        }
        assertFailsWith<UnsupportedOperationException> {
            (contribution.changes as MutableList).clear()
        }
        assertFailsWith<UnsupportedOperationException> {
            (verifiedSession.negotiatedCapabilities as MutableMap).clear()
        }
        assertFailsWith<UnsupportedOperationException> {
            (candidateLineage.source.sourceRevision.inputs as MutableList).clear()
        }

        val lineageParent = temp.resolve("lineage-index").createDirectories()
        Files.setPosixFilePermissions(lineageParent, OWNER_DIRECTORY_PERMISSIONS)
        val lineageIndex = lineageParent.resolve("candidate-acp-lineage-index-v2.json")
        val publishedLineage = LlvmBehaviorCandidateAcpLineageIndexV2Publisher.publish(
            bundle.archivePath,
            lineageIndex,
        )
        assertTrue(publishedLineage.candidateLineageBound)
        assertFalse(publishedLineage.hostedBuildBound)
        assertFalse(publishedLineage.admittedArtifactBound)
        assertFalse(publishedLineage.prepared)
        assertFalse(publishedLineage.candidateStarted)
        assertFalse(publishedLineage.scoringAuthority)
        assertFalse(publishedLineage.certificationAuthority)
        assertFalse(publishedLineage.releaseEligible)
        assertEquals(1, publishedLineage.acceptedAcpCount)
        assertEquals(1, publishedLineage.reconstructionCount)
        assertEquals(0, publishedLineage.repairCount)
        assertEquals(bundle.archiveSha256, publishedLineage.archiveSha256)
        assertEquals(candidateLineage.source.sourceRevision.sha256, publishedLineage.sourceRevisionSha256)

        val lineageText = lineageIndex.readText()
        val lineageDocument = Json.parseToJsonElement(lineageText).jsonObject
        assertEquals(
            "first-class-candidate-producer-operator",
            lineageDocument.getValue("acpBoundary").jsonObject.getValue("role").jsonPrimitive.content,
        )
        val boundary = lineageDocument.getValue("acpBoundary").jsonObject
        assertEquals(
            "authenticated-session-change-provenance",
            boundary.getValue("candidateContribution").jsonPrimitive.content,
        )
        listOf(
            "oracleAuthority",
            "referenceAuthoringAuthority",
            "policyAuthoringAuthority",
            "validationAuthority",
            "observationAuthoringAuthority",
            "startAuthority",
            "containmentAuthority",
            "terminalAbsenceAuthority",
            "scoringAuthority",
            "certificationAuthority",
            "releaseAuthority",
        ).forEach { field -> assertFalse(boundary.getValue(field).jsonPrimitive.boolean, field) }
        val claims = lineageDocument.getValue("claims").jsonObject
        assertTrue(claims.getValue("candidateLineageBound").jsonPrimitive.boolean)
        claims.filterKeys { it != "candidateLineageBound" }.forEach { (field, value) ->
            assertFalse(value.jsonPrimitive.boolean, field)
        }
        assertFalse(lineageText.lowercase().contains("python"))
        assertFalse(lineageText.contains("behavior-preexec-v1"))
        assertFalse(lineageText.contains("build_contract.json"))

        val retry = LlvmBehaviorCandidateAcpLineageIndexV2Publisher.publish(bundle.archivePath, lineageIndex)
        assertEquals(publishedLineage.indexSha256, retry.indexSha256)
        val secondParent = temp.resolve("lineage-index-second").createDirectories()
        Files.setPosixFilePermissions(secondParent, OWNER_DIRECTORY_PERMISSIONS)
        val secondIndex = secondParent.resolve("candidate-acp-lineage-index-v2.json")
        LlvmBehaviorCandidateAcpLineageIndexV2Publisher.publish(bundle.archivePath, secondIndex)
        assertContentEquals(lineageIndex.readBytes(), secondIndex.readBytes())

        val otherProject = temp.resolve("other-project")
        FrozenAcpProjectTrees.extract("evidence-other", otherProject)
        MakeProjectBuilder.build(otherProject)
        val otherBundle = ArchivalPackager.create(otherProject, temp.resolve("other-source-tree.zip"))
        assertFailsWith<IllegalArgumentException> {
            LlvmBehaviorCandidateAcpLineageIndexV2Verifier.verify(otherBundle.archivePath, lineageIndex)
        }
        val originalLineageBytes = lineageIndex.readBytes()
        assertFailsWith<IllegalArgumentException> {
            LlvmBehaviorCandidateAcpLineageIndexV2Publisher.publish(otherBundle.archivePath, lineageIndex)
        }
        assertContentEquals(originalLineageBytes, lineageIndex.readBytes())

        val recoveryParent = temp.resolve("lineage-index-recovery").createDirectories()
        Files.setPosixFilePermissions(recoveryParent, OWNER_DIRECTORY_PERMISSIONS)
        val recoveredIndex = recoveryParent.resolve("candidate-acp-lineage-index-v2.json")
        val recoveryTemporary = recoveryParent.resolve(
            DescriptorBoundAtomicStateFile.temporaryName(recoveredIndex.fileName.toString()),
        )
        Files.write(recoveryTemporary, lineageIndex.readBytes())
        Files.setPosixFilePermissions(recoveryTemporary, OWNER_READ_ONLY_PERMISSIONS)
        val recovered = LlvmBehaviorCandidateAcpLineageIndexV2Publisher.publish(
            bundle.archivePath,
            recoveredIndex,
        )
        assertEquals(publishedLineage.indexSha256, recovered.indexSha256)
        assertFalse(recoveryTemporary.exists())

        val malformedParent = temp.resolve("lineage-index-malformed").createDirectories()
        Files.setPosixFilePermissions(malformedParent, OWNER_DIRECTORY_PERMISSIONS)
        val malformedIndex = malformedParent.resolve("candidate-acp-lineage-index-v2.json")
        Files.write(malformedIndex, lineageIndex.readBytes() + '\n'.code.toByte())
        Files.setPosixFilePermissions(malformedIndex, OWNER_READ_ONLY_PERMISSIONS)
        assertFailsWith<IllegalArgumentException> {
            LlvmBehaviorCandidateAcpLineageIndexV2Verifier.verify(bundle.archivePath, malformedIndex)
        }

        val mutatedParent = temp.resolve("lineage-index-mutated").createDirectories()
        Files.setPosixFilePermissions(mutatedParent, OWNER_DIRECTORY_PERMISSIONS)
        val mutatedIndex = mutatedParent.resolve("candidate-acp-lineage-index-v2.json")
        val lineageDigest = lineageDocument.getValue("candidateSourceLineageSha256").jsonPrimitive.content
        val mutatedDigest = (if (lineageDigest.first() == '0') "1" else "0") + lineageDigest.drop(1)
        Files.write(mutatedIndex, lineageText.replace(lineageDigest, mutatedDigest).toByteArray())
        Files.setPosixFilePermissions(mutatedIndex, OWNER_READ_ONLY_PERMISSIONS)
        assertFailsWith<IllegalArgumentException> {
            LlvmBehaviorCandidateAcpLineageIndexV2Verifier.verify(bundle.archivePath, mutatedIndex)
        }

        val oversizedParent = temp.resolve("lineage-index-oversized").createDirectories()
        Files.setPosixFilePermissions(oversizedParent, OWNER_DIRECTORY_PERMISSIONS)
        val oversizedIndex = oversizedParent.resolve("candidate-acp-lineage-index-v2.json")
        Files.write(oversizedIndex, ByteArray(64 * 1024 + 1) { 'x'.code.toByte() })
        Files.setPosixFilePermissions(oversizedIndex, OWNER_READ_ONLY_PERMISSIONS)
        assertFailsWith<IllegalArgumentException> {
            LlvmBehaviorCandidateAcpLineageIndexV2Verifier.verify(bundle.archivePath, oversizedIndex)
        }

        val contaminatedParent = temp.resolve("lineage-index-contaminated").createDirectories()
        Files.setPosixFilePermissions(contaminatedParent, OWNER_DIRECTORY_PERMISSIONS)
        contaminatedParent.resolve("unexpected").writeText("occupied")
        val contaminatedIndex = contaminatedParent.resolve("candidate-acp-lineage-index-v2.json")
        assertFailsWith<IllegalArgumentException> {
            LlvmBehaviorCandidateAcpLineageIndexV2Publisher.publish(bundle.archivePath, contaminatedIndex)
        }
        assertFalse(contaminatedIndex.exists())

        val wrongModeParent = temp.resolve("lineage-index-wrong-mode").createDirectories()
        Files.setPosixFilePermissions(
            wrongModeParent,
            OWNER_DIRECTORY_PERMISSIONS + PosixFilePermission.GROUP_READ,
        )
        assertFailsWith<IllegalArgumentException> {
            LlvmBehaviorCandidateAcpLineageIndexV2Publisher.publish(
                bundle.archivePath,
                wrongModeParent.resolve("candidate-acp-lineage-index-v2.json"),
            )
        }

        val archiveHardLink = temp.resolve("candidate-archive-hard-link.zip")
        Files.createLink(archiveHardLink, bundle.archivePath)
        try {
            val hardLinkOutputParent = temp.resolve("lineage-index-hard-archive").createDirectories()
            Files.setPosixFilePermissions(hardLinkOutputParent, OWNER_DIRECTORY_PERMISSIONS)
            assertFailsWith<IllegalArgumentException> {
                LlvmBehaviorCandidateAcpLineageIndexV2Publisher.publish(
                    bundle.archivePath,
                    hardLinkOutputParent.resolve("candidate-acp-lineage-index-v2.json"),
                )
            }
        } finally {
            Files.delete(archiveHardLink)
        }

        val indexHardLinkParent = temp.resolve("lineage-index-hard-link").createDirectories()
        Files.setPosixFilePermissions(indexHardLinkParent, OWNER_DIRECTORY_PERMISSIONS)
        val indexHardLink = indexHardLinkParent.resolve("candidate-acp-lineage-index-v2.json")
        Files.createLink(indexHardLink, lineageIndex)
        try {
            assertFailsWith<IllegalArgumentException> {
                LlvmBehaviorCandidateAcpLineageIndexV2Verifier.verify(bundle.archivePath, indexHardLink)
            }
        } finally {
            Files.delete(indexHardLink)
        }

        listOf(
            LlvmBehaviorCandidateAcpLineageIndexV2Publisher::class.java to "publish",
            LlvmBehaviorCandidateAcpLineageIndexV2Verifier::class.java to "verify",
        ).forEach { (owner, methodName) ->
            val method = owner.declaredMethods.single { it.name == methodName && !it.isSynthetic }
            assertEquals(listOf(Path::class.java, Path::class.java), method.parameterTypes.toList())
        }

        val sessionCommitment = evidence.getValue("session").jsonObject
            .getValue("sessionId").jsonObject.getValue("sha256").jsonPrimitive.content
        val filesystemOffset = text.indexOf("\"filesystem\"")
        assertTrue(filesystemOffset >= 0)
        val tamperedAuditSession = text.substring(0, filesystemOffset) +
            text.substring(filesystemOffset).replaceFirst(
                "\"sha256\":\"$sessionCommitment\"",
                "\"sha256\":\"${"0".repeat(64)}\"",
            )
        assertFailsWith<IllegalArgumentException> {
            verifyAcpExecutionReceiptDocument(
                tamperedAuditSession.toByteArray(),
                "decomp-engine.reconstruction-acp-execution-receipt",
                "moduleId",
                "parse",
            )
        }
    }

    @Test
    fun `candidate lineage index rejects archives without an accepted ACP contribution`() {
        val temp = createTempDirectory("candidate-lineage-without-acp-")
        val project = temp.resolve("project")
        SourceTreeGenerator.generate(evidenceModel(), project)
        MakeProjectBuilder.build(project)
        val archive = ArchivalPackager.create(project, temp.resolve("candidate.zip"))
        val outputParent = temp.resolve("lineage-index").createDirectories()
        Files.setPosixFilePermissions(outputParent, OWNER_DIRECTORY_PERMISSIONS)

        val failure = assertFailsWith<IllegalArgumentException> {
            LlvmBehaviorCandidateAcpLineageIndexV2Publisher.publish(
                archive.archivePath,
                outputParent.resolve("candidate-acp-lineage-index-v2.json"),
            )
        }
        assertTrue(failure.message.orEmpty().contains("no accepted first-class ACP contribution"), failure.message)
    }

    @Test
    fun `agent candidate changed by publication normalization is rejected`() {
        val temp = createTempDirectory("acp-normalization-binding-")
        val project = temp.resolve("project")
        val harness = BuiltinOutcomeHarness("message", appendFinalNewline = false)

        val manifest = SourceTreeGenerator.generate(
            evidenceModel(),
            project,
            reconstructor = BoundedLlmModuleReconstructor(
                harness,
                harnessProvenanceDescriptor = harness.factoryProvenance.stableDescriptor,
            ),
        )

        val checkpoint = project.resolve("reports/modules/parse.json").readText()
        assertTrue(checkpoint.contains("\"accepted\": false"))
        assertTrue(checkpoint.contains("agent-source-normalization-changed-bytes"))
        assertTrue("fn_0000000000401000" in manifest.unresolvedImplementationIds)
        assertFailsWith<Exception> {
            ArchivalPackager.create(project, temp.resolve("rejected.zip"))
        }
    }

    @Test
    fun `receipt persistence failure never becomes an evidence-free fallback and can retry`() {
        val temp = createTempDirectory("acp-receipt-persistence-")
        val project = temp.resolve("project")
        var blockPersistence = true
        val (scripted, provenance) = ScriptedBuiltinReconstruction.harness()
        val harness = object : AgentHarness by scripted {
            override fun executeReceipt(
                request: AgentExecutionRequest,
                onEvent: (AgentExecutionEvent) -> Unit,
            ): AgentExecutionReceipt = scripted.executeReceipt(request, onEvent).also {
                if (blockPersistence) {
                    val blocker = request.workspaceRoots.single().path.resolve("reports/agent-executions")
                    blocker.parent.createDirectories()
                    blocker.writeText("not a directory")
                }
            }
        }
        val reconstructor = BoundedLlmModuleReconstructor(harness, harnessProvenanceDescriptor = provenance.stableDescriptor)

        repeat(2) {
            assertFailsWith<Exception> {
                SourceTreeGenerator.generate(evidenceModel(), project, reconstructor = reconstructor)
            }
            assertFalse(project.resolve("reports/modules/parse.json").exists())
            assertFalse(project.resolve("src/modules/parse.c").exists())
        }

        project.resolve("reports/agent-executions").deleteIfExists()
        blockPersistence = false
        val manifest = SourceTreeGenerator.generate(evidenceModel(), project, reconstructor = reconstructor)
        assertTrue(manifest.unresolvedImplementationIds.isEmpty())
        assertTrue(project.resolve("reports/agent-executions/parse.json").exists())
    }

    @Test
    fun `ordinary refused cancelled limit and typed failure outcomes persist invocation receipts`() {
        val temp = createTempDirectory("acp-terminal-receipts-")
        val scenarios = listOf(
            "refused" to BuiltinOutcomeHarness("message", terminalStopReason = AgentStopReason.REFUSED),
            "cancelled" to BuiltinOutcomeHarness("message", terminalStopReason = AgentStopReason.CANCELLED),
            "limit-exhausted" to BuiltinOutcomeHarness("message", terminalStopReason = AgentStopReason.LIMIT_EXHAUSTED),
            "failed-protocol" to BuiltinOutcomeHarness("message", failWithProtocolOutcome = true),
        )

        scenarios.forEach { (name, harness) ->
            val project = temp.resolve(name)
            val reconstructor = BoundedLlmModuleReconstructor(
                harness,
                harnessProvenanceDescriptor = harness.factoryProvenance.stableDescriptor,
            )
            if (name in setOf("cancelled", "limit-exhausted")) {
                assertFailsWith<ModuleReconstructionInterruptedException> {
                    SourceTreeGenerator.generate(evidenceModel(), project, reconstructor = reconstructor)
                }
            } else {
                val manifest = SourceTreeGenerator.generate(evidenceModel(), project, reconstructor = reconstructor)
                assertTrue("fn_0000000000401000" in manifest.unresolvedImplementationIds)
            }
            val evidence = project.resolve("reports/agent-executions/parse.json")
            assertTrue(evidence.exists(), name)
            val text = evidence.readText()
            assertTrue(text.contains("\"releaseComplete\":false"), name)
            assertTrue(
                text.contains("\"stopReason\":\"${name.removePrefix("failed-")}\"") ||
                    text.contains("\"kind\":\"protocol\""),
                name,
            )
            assertFalse(text.contains("typed protocol failure"), name)
        }
    }

    @Test
    fun `malformed peer text persists as an injective partial v2 commitment`() {
        val temp = createTempDirectory("acp-malformed-receipt-")
        val malformed = "peer-\uD800-text"

        // A complete built-in invocation whose assistant message carries the given text. Apart
        // from that text the two runs are the same, so the text alone decides the outcome.
        fun generate(name: String, messageText: String): Pair<Path, SourceTreeManifest> {
            val project = temp.resolve(name)
            val (scripted, provenance) = ScriptedBuiltinReconstruction.harness()
            var messages = 0
            val harness = object : AgentHarness by scripted {
                override fun executeReceipt(
                    request: AgentExecutionRequest,
                    onEvent: (AgentExecutionEvent) -> Unit,
                ): AgentExecutionReceipt = scripted.executeReceipt(request) { event ->
                    onEvent(if (event is AgentMessageEvent) event.copy(textDelta = messageText).also { messages++ } else event)
                }
            }
            val manifest = SourceTreeGenerator.generate(
                evidenceModel(),
                project,
                reconstructor = BoundedLlmModuleReconstructor(harness, harnessProvenanceDescriptor = provenance.stableDescriptor),
            )
            assertTrue(messages > 0, "$name: the scripted invocation reported no assistant message")
            return project to manifest
        }

        val (validProject, validManifest) = generate("valid", "peer-text")
        val validReceipt = validProject.resolve("reports/agent-executions/parse.json").readText()
        assertTrue(validReceipt.contains("\"releaseComplete\":true"))
        assertFalse(validReceipt.contains("\"encoding\":\"jvm-utf16be\""))
        assertTrue(validManifest.unresolvedImplementationIds.isEmpty())
        assertTrue(validProject.resolve("reports/modules/parse.json").readText().contains("\"accepted\": true"))
        verifyReconstructionReceipts(validProject)

        val (project, manifest) = generate("malformed", malformed)
        val text = project.resolve("reports/agent-executions/parse.json").readText()
        assertTrue(text.contains("\"encoding\":\"jvm-utf16be\""))
        assertTrue(text.contains("\"releaseComplete\":false"))
        assertFalse(text.contains(malformed))
        assertTrue("fn_0000000000401000" in manifest.unresolvedImplementationIds)
        assertTrue(project.resolve("reports/modules/parse.json").readText().contains("\"accepted\": false"))
        assertFailsWith<Exception> {
            ArchivalPackager.create(project, temp.resolve("malformed.zip"))
        }

        val root = AgentWorkspaceRoot("root", temp.resolve("binding-root"))
        val path = AgentWorkspacePath(root.id, "candidate.c")
        fun binding(objective: String): AgentExecutionRequestBinding = AgentExecutionRequestBinding.capture(
            AgentExecutionRequest(
                objective = objective,
                workspaceRoots = listOf(root),
                accessPolicy = AgentAccessPolicy(
                    listOf(AgentPathRule(path, setOf(AgentOperation.READ_FILE))),
                ),
            ),
        )
        val first = binding("objective-\uD800")
        assertEquals(first, binding("objective-\uD800"))
        assertNotEquals(first.requestSha256, binding("objective-\uDFFF").requestSha256)
    }

    /**
     * A scripted invocation that ends the way a built-in run can end and reports the built-in
     * route's own evidence. It records no tool audit, so the workflow never treats it as release-complete.
     */
    private class BuiltinOutcomeHarness(
        private val message: String,
        private val appendFinalNewline: Boolean = true,
        private val terminalStopReason: AgentStopReason = AgentStopReason.COMPLETED,
        private val failWithProtocolOutcome: Boolean = false,
    ) : AgentHarness {
        val factoryProvenance = AcpHarnessProvenance(
            harness = "builtin", implementationId = IMPLEMENTATION_ID, agentExecutionContractVersion = 1,
            acpProtocolVersion = null, acpSdkVersion = null, configurationSha256 = "b".repeat(64),
            deprecated = false, model = "fixture-model",
        )

        override fun implementationIdentifier(): String = IMPLEMENTATION_ID

        override fun execute(
            request: AgentExecutionRequest,
            onEvent: (AgentExecutionEvent) -> Unit,
        ): AgentExecutionResult = executeReceipt(request, onEvent).requireResult()

        override fun executeReceipt(
            request: AgentExecutionRequest,
            onEvent: (AgentExecutionEvent) -> Unit,
        ): AgentExecutionReceipt {
            val binding = AgentExecutionRequestBinding.capture(request)
            onEvent(AgentMessageEvent(0, "message-1", AgentMessageRole.ASSISTANT, message, completed = true))
            if (failWithProtocolOutcome) {
                return AgentExecutionReceipt(
                    requestBinding = binding,
                    outcome = AgentExecutionOutcome.Failed(
                        AgentFailure(
                            AgentFailureKind.PROTOCOL,
                            "typed protocol failure must remain committed but redacted",
                            retryable = true,
                        ),
                    ),
                    providerEvidence = evidence(BuiltinStop.PROVIDER_FAILED, emptyList()),
                )
            }
            val target = request.accessPolicy.pathRules.single { rule ->
                decompengine.agent.AgentOperation.WRITE_FILE in rule.operations
            }.path
            val source = """
                #include "modules/parse.h"
                /* fn_0000000000401000 */
                int parse_input(void) { return 17; }
            """.trimIndent() + if (appendFinalNewline) "\n" else ""
            val changes = if (terminalStopReason == AgentStopReason.COMPLETED) {
                target.resolve(request.workspaceRoots).writeText(source)
                listOf(
                    AgentFileChange(
                        target,
                        AgentFileChangeKind.CREATED,
                        beforeSha256 = null,
                        afterSha256 = sha256(source.toByteArray()),
                        sizeBytes = source.toByteArray().size.toLong(),
                    ),
                )
            } else {
                emptyList()
            }
            changes.singleOrNull()?.let { change -> onEvent(AgentFileChangeEvent(1, change)) }
            val stop = when (terminalStopReason) {
                AgentStopReason.COMPLETED -> BuiltinStop.COMPLETED
                AgentStopReason.REFUSED -> BuiltinStop.REFUSED
                AgentStopReason.CANCELLED -> BuiltinStop.CANCELLED
                else -> BuiltinStop.EXHAUSTED
            }
            return AgentExecutionReceipt(
                requestBinding = binding,
                outcome = AgentExecutionOutcome.Returned(
                    AgentExecutionResult(
                        terminalStopReason,
                        "peer completion summary",
                        changes,
                        null,
                        AgentUsage(10, 20, 3, 1, Duration.ofMillis(250)),
                    ),
                ),
                providerEvidence = evidence(stop, changes),
            )
        }

        private fun evidence(stop: BuiltinStop, changes: List<AgentFileChange>) = BuiltinLoopEvidence(
            stop = stop,
            records = emptyList(),
            modelCalls = 1,
            toolCalls = 1,
            inputTokens = 10,
            outputTokens = 20,
            estimatedUsage = false,
            cleanupComplete = true,
            candidateChanges = changes,
            factoryProvenance = factoryProvenance,
        )
    }

    private companion object {
        const val IMPLEMENTATION_ID = "test-builtin"

        val OWNER_DIRECTORY_PERMISSIONS = setOf(
            PosixFilePermission.OWNER_READ,
            PosixFilePermission.OWNER_WRITE,
            PosixFilePermission.OWNER_EXECUTE,
        )
        val OWNER_READ_ONLY_PERMISSIONS = setOf(PosixFilePermission.OWNER_READ)

        fun digest(value: String): String = java.security.MessageDigest.getInstance("SHA-256")
            .digest(value.toByteArray())
            .joinToString("") { "%02x".format(it) }
    }

    /** The reader of reconstruction receipts, on the project as the archive gate calls it. */
    private fun verifyReconstructionReceipts(project: Path) {
        val profile = GeneratedCMakeReconstructionProfile.descriptor
        val manifest = SourceTreeManifestReader.read(project, profile)
        ReconstructionAcpEvidenceArchiveVerifier.verify(
            project,
            manifest.files.associate { it.path to sha256(project.resolve(it.path).readBytes()) },
            manifest.files.associate { it.path to Files.size(project.resolve(it.path)) },
            manifest,
            profile,
        )
    }

    private fun evidenceModel(): RecoveredProgramModel = RecoveredProgramModel(
        inputSha256 = "a".repeat(64),
        functions = listOf(
            RecoveredFunction(
                "fn_0000000000401000",
                "parse_input",
                0x401000UL,
                "int parse_input(void)",
            ),
        ),
    )
}
