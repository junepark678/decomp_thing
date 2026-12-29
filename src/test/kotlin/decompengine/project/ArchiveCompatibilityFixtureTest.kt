package decompengine.project

import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.io.ByteArrayInputStream
import java.net.InetAddress
import java.util.zip.ZipInputStream
import kotlinx.serialization.json.Json
import kotlin.io.path.createDirectories
import kotlin.io.path.readBytes
import kotlin.io.path.readText
import kotlin.io.path.writeBytes
import kotlin.io.path.writeText
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import decompengine.repair.ModuleRevisionGraph
import decompengine.repair.ModuleRevisionStatus
import decompengine.repair.RepairHistoryReadStatus
import decompengine.repair.RepairHistoryProjectionStatus
import decompengine.repair.open
import decompengine.repair.readProjectRecordedRepairHistory
import decompengine.jobs.WorkflowAttemptStore
import decompengine.jobs.WorkflowJobInspection
import decompengine.jobs.WorkflowRunState

class ArchiveCompatibilityFixtureTest {
    @Test
    fun `frozen ACP reconstruction archive opens and verifies without writers`() {
        val fixture = checkedFixture("acp-reconstruction-source-tree.zip")

        val scratch = Path.of("build/test-tmp/archive-compat").toAbsolutePath().normalize()
        scratch.createDirectories()
        val extracted = scratch.resolve("accepted").also(::deleteTree).also(Files::createDirectories)
        val archive = scratch.resolve("accepted.zip").also { it.writeBytes(fixture) }
        ArchivalBundleVerifier.extractAndVerify(archive, extracted)
        val profile = GeneratedCMakeReconstructionProfile.descriptor
        val sourceManifest = SourceTreeManifestReader.read(extracted, profile)
        val (hashes, sizes) = payloadIdentity(extracted)
        assertTrue(ReconstructionAcpEvidenceArchiveVerifier.verify(
            extracted, hashes, sizes, sourceManifest, profile,
        ).isNotEmpty())

        val receiptCopy = scratch.resolve("changed-receipt").also(::deleteTree)
        ArchivalBundleVerifier.extractAndVerify(archive, receiptCopy)
        val receipt = receiptCopy.resolve("reports/agent-executions/parse.json")
        val receiptBytes = receipt.readBytes()
        receiptBytes[receiptBytes.lastIndex] = (receiptBytes.last().toInt() xor 1).toByte()
        receipt.writeBytes(receiptBytes)
        assertRefused(receiptCopy, hashes, sizes, sourceManifest, profile, "receipt")

        val changedReceiptField = scratch.resolve("changed-receipt-field").also(::deleteTree)
        ArchivalBundleVerifier.extractAndVerify(archive, changedReceiptField)
        val changedReceiptPath = changedReceiptField.resolve("reports/agent-executions/parse.json")
        val originalReceiptText = changedReceiptPath.readText()
        val changedReceiptText = originalReceiptText.replaceFirst("\"stopReason\":\"completed\"", "\"stopReason\":\"refused\"")
        assertTrue(originalReceiptText != changedReceiptText)
        changedReceiptPath.writeText(changedReceiptText)
        val (changedHashes, changedSizes) = payloadIdentity(changedReceiptField)
        val semanticRefusal = runCatching {
            ReconstructionAcpEvidenceArchiveVerifier.verify(changedReceiptField, changedHashes, changedSizes, sourceManifest, profile)
        }.exceptionOrNull()
        assertNotNull(semanticRefusal, "rebound changed receipt field was accepted")
        assertEquals("module checkpoint ACP evidence digest does not identify the archived artifact: parse", semanticRefusal.message)

        val sourceCopy = scratch.resolve("changed-source").also(::deleteTree)
        ArchivalBundleVerifier.extractAndVerify(archive, sourceCopy)
        val source = sourceCopy.resolve("src/modules/parse.c")
        source.writeBytes(source.readBytes() + "/* changed */\n".toByteArray())
        assertRefused(sourceCopy, hashes, sizes, sourceManifest, profile, "source")

    }

    @Test
    fun `manifest names every fixture and fixture bytes contain no private data`() {
        val root = Path.of("src/test/resources/archive-compat").toAbsolutePath().normalize()
        val entries = manifestEntries()
        val actual = Files.walk(root).use { paths ->
            paths.filter(Files::isRegularFile).map { root.relativize(it).toString().replace('\\', '/') }.toList()
                .filter { it != "manifest.json" }.toSet()
        }
        assertEquals(entries.keys, actual)
        val document = Json.parseToJsonElement(fixtureBytes("manifest.json").decodeToString()).jsonObject
        document.getValue("fixtures").jsonArray.forEach { element ->
            val row = element.jsonObject
            val path = row.getValue("path").jsonPrimitive.content
            val bytes = Files.readAllBytes(root.resolve(path))
            assertEquals(row.getValue("sha256").jsonPrimitive.content, sha256(bytes), path)
            assertEquals(row.getValue("sizeBytes").jsonPrimitive.content.toLong(), bytes.size.toLong(), path)
            assertTrue(row.getValue("generatedAtCommit").jsonPrimitive.content.isNotBlank(), path)
            assertTrue(row.getValue("madeBy").jsonPrimitive.content.isNotBlank(), path)
        }
        assertTrue(entries.keys.sumOf { Files.size(root.resolve(it)) } < 1_048_576, "fixture payloads exceed 1 MB")
        val content = buildString {
            entries.keys.sorted().forEach { path ->
                val bytes = Files.readAllBytes(root.resolve(path))
                append(path).append('\n').append(bytes.toString(Charsets.ISO_8859_1)).append('\n')
                if (path.endsWith(".zip")) ZipInputStream(ByteArrayInputStream(bytes)).use { zip ->
                    while (true) {
                        val entry = zip.nextEntry ?: break
                        append(entry.name).append('\n').append(zip.readBytes().toString(Charsets.ISO_8859_1)).append('\n')
                    }
                }
            }
        }
        assertFalse(Regex("(?i)(sk-[a-z0-9]{12,}|bearer\\s+[a-z0-9._-]{12,}|api[_-]?key\\s*[:=])").containsMatchIn(content))
        assertFalse(Regex("(?<![0-9])(?:10\\.|192\\.168\\.|172\\.(?:1[6-9]|2[0-9]|3[01])\\.)[0-9.]{3,}").containsMatchIn(content))
        assertFalse(Regex("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}").containsMatchIn(content))
        assertFalse(Regex("(?<![A-Za-z0-9])/(?:home|Users)/[^\\s\\u0000]+", RegexOption.IGNORE_CASE).containsMatchIn(content))
        assertFalse(content.contains("/home/"))
        listOfNotNull(
            System.getProperty("user.name")?.takeIf(String::isNotBlank)?.let { "/tmp/$it" },
            runCatching { InetAddress.getLocalHost().hostName }.getOrNull()?.takeIf(String::isNotBlank),
        ).forEach { assertFalse(content.contains(it)) }
    }

    @Test
    fun `frozen agent-acp web job record opens in the job store`() = verifyWebJobFixture("web-agent-acp", "agent-acp")

    @Test
    fun `frozen agent-legacy-openai web job record opens in the job store`() =
        verifyWebJobFixture("web-agent-legacy-openai", "agent-legacy-openai")

    @Test
    fun `frozen legacy MVP patch summary retains its deprecated route descriptor`() {
        val summary = checkedFixture("legacy-mvp/summary/SUMMARY.md")
        val result = checkedFixture("legacy-mvp/summary/result.json")
        val text = summary.decodeToString()
        assertTrue(text.contains("Result: NON_RELEASE"))
        assertTrue(text.contains(LEGACY_DESCRIPTOR))
        assertTrue(result.decodeToString().contains("NON_RELEASE"))
    }

    private fun verifyWebJobFixture(folder: String, capability: String) {
        val fixtureRoot = Path.of("src/test/resources/archive-compat").toAbsolutePath().normalize()
        val source = fixtureRoot.resolve(folder)
        Files.walk(source).use { paths ->
            paths.filter(Files::isRegularFile).forEach { path ->
                checkedFixture(fixtureRoot.relativize(path).toString().replace('\\', '/'))
            }
        }
        val jobDirs = Files.list(source).use { it.filter(Files::isDirectory).toList() }
        assertEquals(1, jobDirs.size)
        val jobId = jobDirs.single().fileName.toString()
        val copiedRoot = Path.of("build/test-tmp/archive-compat/$folder").toAbsolutePath().normalize()
        deleteTree(copiedRoot)
        Files.createDirectories(copiedRoot)
        val copiedJob = copiedRoot.resolve(jobId)
        copyTree(jobDirs.single(), copiedJob)
        val jobRecordPath = copiedJob.resolve("job.json")
        val jobRecord = Json.parseToJsonElement(jobRecordPath.readText()).jsonObject
        jobRecordPath.writeText(JsonObject(jobRecord + ("binary_path" to JsonPrimitive(copiedJob.resolve("input.elf").toString()))).toString())
        setPrivateModes(copiedRoot)
        WorkflowAttemptStore.open(copiedRoot).use { store ->
            val inspection = store.inspect(jobId)
            assertTrue(inspection is WorkflowJobInspection.Available)
            val attempt = (inspection as WorkflowJobInspection.Available).snapshot.latestRun
            assertNotNull(attempt)
            assertEquals(WorkflowRunState.COMPLETED, attempt.state)
            assertEquals(capability, attempt.harnessCapabilityId)
        }
    }

    @Test
    fun `frozen ACP repair archive opens with accepted graph history and refuses tampering`() {
        val fixture = checkedFixture("acp-repair-source-tree.zip")
        val scratch = Path.of("build/test-tmp/archive-compat").toAbsolutePath().normalize().also { it.createDirectories() }
        val archive = scratch.resolve("acp-repair.zip").also { it.writeBytes(fixture) }
        val extracted = scratch.resolve("acp-repair").also(::deleteTree).also(Files::createDirectories)
        ArchivalBundleVerifier.extractAndVerify(archive, extracted)
        val profile = GeneratedCMakeReconstructionProfile.descriptor
        val sourceManifest = SourceTreeManifestReader.read(extracted, profile)
        val (hashes, sizes) = payloadIdentity(extracted)
        val lineage = RepairAcpEvidenceArchiveVerifier.verifyIfPresent(extracted, hashes, sizes, sourceManifest, profile)
        assertEquals(1, lineage.acceptedAcpContributions.size)

        val history = readProjectRecordedRepairHistory(extracted)
        assertEquals(RepairHistoryReadStatus.RECORDED, history.status)
        assertTrue(requireNotNull(history.snapshot).attempts.any { it.status == ModuleRevisionStatus.ACCEPTED })
        ModuleRevisionGraph.open(extracted, GeneratedCRepairIndexProfile).use { graph ->
            assertTrue(graph.snapshot.nodes.any { it.status == ModuleRevisionStatus.ACCEPTED })
        }

        val changedHistory = scratch.resolve("acp-repair-history-tampered").also(::deleteTree)
        ArchivalBundleVerifier.extractAndVerify(archive, changedHistory)
        val historyPath = changedHistory.resolve("reports/repair_history.json")
        historyPath.writeText(historyPath.readText().replaceFirst("synthetic archive fixture observations matched", "changed observation"))
        val historyFailure = refuseRepairCopy(changedHistory, profile)
        assertEquals("repair release history durable runs are cross-paired with the graph", historyFailure.message)

        val changedReceipt = scratch.resolve("acp-repair-receipt-tampered").also(::deleteTree)
        ArchivalBundleVerifier.extractAndVerify(archive, changedReceipt)
        val receiptPath = Files.walk(changedReceipt).use { paths ->
            paths.filter { it.fileName.toString().endsWith(".acp-receipt.json") }.findFirst().orElseThrow()
        }
        val before = receiptPath.readText()
        val after = before.replaceFirst("\"stopReason\":\"completed\"", "\"stopReason\":\"refused\"")
        assertTrue(before != after)
        receiptPath.writeText(after)
        val receiptFailure = refuseRepairCopy(changedReceipt, profile)
        assertEquals("repair ACP receipt digest differs from its workflow assessment: revision_00000001_94bb1ce7aad58c7e",
            receiptFailure.message)
    }

    @Test
    fun `frozen legacy client repair history retains accepted and rejected entries`() {
        val source = Path.of("src/test/resources/archive-compat/legacy-openai-repair/project").toAbsolutePath().normalize()
        val scratch = Path.of("build/test-tmp/archive-compat/legacy-openai-repair").toAbsolutePath().normalize()
        deleteTree(scratch)
        copyTree(source, scratch)

        val history = readProjectRecordedRepairHistory(scratch)
        assertEquals(RepairHistoryReadStatus.RECORDED, history.status)
        val snapshot = requireNotNull(history.snapshot)
        assertEquals(RepairHistoryProjectionStatus.MATCHED_CAPTURED_PROJECTION, history.projection.status)
        val accepted = snapshot.attempts.single { it.status == ModuleRevisionStatus.ACCEPTED }
        assertTrue(accepted.invocation == null)
        assertTrue(snapshot.attempts.any { it.status == ModuleRevisionStatus.REJECTED })
        ModuleRevisionGraph.open(scratch, GeneratedCRepairIndexProfile).use { graph ->
            assertTrue(graph.snapshot.nodes.any { it.status == ModuleRevisionStatus.ACCEPTED && it.repairMetadata?.agentInvocation == null })
            assertTrue(graph.snapshot.nodes.any { it.status == ModuleRevisionStatus.REJECTED && it.repairMetadata?.agentInvocation == null })
        }

        val changed = Path.of("build/test-tmp/archive-compat/legacy-openai-repair-changed").toAbsolutePath().normalize()
        deleteTree(changed)
        copyTree(source, changed)
        val historyPath = changed.resolve("reports/repair_history.json")
        val original = historyPath.readText()
        val edited = original.replaceFirst("repair attempt revision_00000002_ff9ce3deb05824f7", "changed history summary")
        assertTrue(original != edited)
        historyPath.writeText(edited)
        val refusal = readProjectRecordedRepairHistory(changed)
        assertEquals(RepairHistoryReadStatus.RECORDED, refusal.status)
        assertEquals(RepairHistoryProjectionStatus.DOES_NOT_MATCH_CAPTURED_GRAPH, refusal.projection.status)
    }

    private fun assertRefused(
        root: Path,
        hashes: Map<String, String>,
        sizes: Map<String, Long>,
        manifest: SourceTreeManifest,
        profile: ReconstructionProfile,
        kind: String,
    ) {
        val failure = runCatching {
            ReconstructionAcpEvidenceArchiveVerifier.verify(root, hashes, sizes, manifest, profile)
        }.exceptionOrNull()
        assertNotNull(failure, "changed $kind was accepted")
        assertEquals("archive evidence changed after payload inspection: " +
            if (kind == "receipt") "reports/agent-executions/parse.json" else "src/modules/parse.c", failure.message)
    }

    private fun refuseRepairCopy(root: Path, profile: ReconstructionProfile): Throwable {
        val manifest = SourceTreeManifestReader.read(root, profile)
        val (hashes, sizes) = payloadIdentity(root)
        return runCatching { RepairAcpEvidenceArchiveVerifier.verifyIfPresent(root, hashes, sizes, manifest, profile) }
            .exceptionOrNull() ?: error("tampered repair archive was accepted")
    }

    private fun payloadIdentity(root: Path): Pair<Map<String, String>, Map<String, Long>> {
        val files = Files.walk(root).use { paths -> paths.filter(Files::isRegularFile).toList() }
        return files.associate { path -> root.relativize(path).toString().replace('\\', '/') to sha256(path.readBytes()) } to
            files.associate { path -> root.relativize(path).toString().replace('\\', '/') to Files.size(path) }
    }

    private fun copyTree(source: Path, destination: Path) {
        Files.walk(source).use { paths ->
            paths.forEach { path ->
                val target = destination.resolve(source.relativize(path).toString())
                if (Files.isDirectory(path)) Files.createDirectories(target)
                else {
                    target.parent.createDirectories()
                    Files.copy(path, target)
                }
            }
        }
    }

    private fun setPrivateModes(root: Path) {
        val directoryMode = setOf(java.nio.file.attribute.PosixFilePermission.OWNER_READ,
            java.nio.file.attribute.PosixFilePermission.OWNER_WRITE,
            java.nio.file.attribute.PosixFilePermission.OWNER_EXECUTE)
        val fileMode = setOf(java.nio.file.attribute.PosixFilePermission.OWNER_READ,
            java.nio.file.attribute.PosixFilePermission.OWNER_WRITE)
        Files.walk(root).use { paths ->
            paths.forEach { path -> Files.setPosixFilePermissions(path, if (Files.isDirectory(path)) directoryMode else fileMode) }
        }
    }

    private companion object {
        const val LEGACY_DESCRIPTOR = "agent-harness-v1:legacy-openai:contract-1:acp-none:sdk-none:" +
            "implementation-legacy-openai-compatible:configuration-none:deprecated"
    }

    private fun fixtureBytes(name: String): ByteArray =
        requireNotNull(javaClass.getResourceAsStream("/archive-compat/$name")) { "missing fixture $name" }.use { it.readBytes() }

    private fun checkedFixture(path: String): ByteArray = fixtureBytes(path).also { bytes ->
        assertEquals(manifestEntries()[path], sha256(bytes), path)
    }

    private fun manifestEntries(): Map<String, String> {
        val document = Json.parseToJsonElement(fixtureBytes("manifest.json").decodeToString()).jsonObject
        return document.getValue("fixtures").jsonArray.associate { element ->
            val fixture = element.jsonObject
            fixture.getValue("path").jsonPrimitive.content to fixture.getValue("sha256").jsonPrimitive.content
        }
    }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private fun deleteTree(path: Path) {
        if (!Files.exists(path)) return
        Files.walk(path).use { paths -> paths.sorted(java.util.Comparator.reverseOrder()).forEach(Files::deleteIfExists) }
    }
}
