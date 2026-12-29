package decompengine.project

import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import kotlin.io.path.createDirectories
import kotlin.io.path.readBytes
import kotlin.io.path.writeBytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

class ArchiveCompatibilityFixtureTest {
    @Test
    fun `frozen ACP reconstruction archive opens and verifies without writers`() {
        val fixture = fixtureBytes("acp-reconstruction-source-tree.zip")
        val manifestBytes = fixtureBytes("manifest.json")
        val manifest = kotlinx.serialization.json.Json.parseToJsonElement(manifestBytes.decodeToString()).jsonObject
        val entry = manifest.getValue("fixtures").jsonArray.single().jsonObject
        assertEquals("acp-reconstruction-source-tree.zip", entry.getValue("file").jsonPrimitive.content)
        assertEquals(entry.getValue("sha256").jsonPrimitive.content, sha256(fixture))

        val scratch = Path.of("build/test-tmp/archive-compat").toAbsolutePath().normalize()
        scratch.createDirectories()
        val extracted = scratch.resolve("accepted").also(::deleteTree).also(Files::createDirectories)
        val archive = scratch.resolve("accepted.zip").also { it.writeBytes(fixture) }
        ArchivalBundleVerifier.extractAndVerify(archive, extracted)
        val profile = GeneratedCMakeReconstructionProfile.descriptor
        val sourceManifest = SourceTreeManifestReader.read(extracted, profile)
        val hashes = sourceManifest.files.associate { it.path to it.sha256 }
        val sizes = sourceManifest.files.associate { it.path to Files.size(extracted.resolve(it.path)) }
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

        val sourceCopy = scratch.resolve("changed-source").also(::deleteTree)
        ArchivalBundleVerifier.extractAndVerify(archive, sourceCopy)
        val source = sourceCopy.resolve("src/modules/parse.c")
        source.writeBytes(source.readBytes() + "/* changed */\n".toByteArray())
        assertRefused(sourceCopy, hashes, sizes, sourceManifest, profile, "source")

        val payloadBytes = Files.walk(extracted).use { paths ->
            paths.filter(Files::isRegularFile).map(Path::readBytes).toList().fold(ByteArray(0)) { all, bytes -> all + bytes }
        }
        val allFixtureBytes = fixture + manifestBytes + payloadBytes
        val publicText = allFixtureBytes.toString(Charsets.ISO_8859_1)
        assertFalse(Regex("(?i)(sk-[a-z0-9]{12,}|bearer\\s+[a-z0-9._-]{12,}|api[_-]?key\\s*[:=])").containsMatchIn(publicText))
        assertFalse(Regex("(?<![0-9])(?:10\\.|192\\.168\\.|172\\.(?:1[6-9]|2[0-9]|3[01])\\.)[0-9.]{3,}").containsMatchIn(publicText))
        assertFalse(Regex("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}").containsMatchIn(publicText))
        assertFalse(Regex("(?<![A-Za-z0-9])/(?:home|Users)/[^\\s\\u0000]+", RegexOption.IGNORE_CASE).containsMatchIn(publicText))
        assertFalse(publicText.contains("/home/"))
        assertNotNull(entry.getValue("madeBy").jsonPrimitive.content)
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

    private fun fixtureBytes(name: String): ByteArray =
        requireNotNull(javaClass.getResourceAsStream("/archive-compat/$name")) { "missing fixture $name" }.use { it.readBytes() }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private fun deleteTree(path: Path) {
        if (!Files.exists(path)) return
        Files.walk(path).use { paths -> paths.sorted(java.util.Comparator.reverseOrder()).forEach(Files::deleteIfExists) }
    }
}
