package decompengine.project

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.util.zip.ZipFile
import kotlin.io.path.createDirectories
import kotlin.io.path.readBytes
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * Project trees the reconstruction workflow wrote while it could still record ACP provider
 * evidence, frozen as it left them and before any build. No production code can write an ACP
 * receipt any more, so reader tests start from these bytes instead of running the workflow.
 *
 * Each tree is the single synthetic `parse_input` program (the fallback trees add `beta_read`),
 * reconstructed by a scripted harness. `accepted-<profile>` holds one accepted module with a
 * release-complete receipt; `rejected-<profile>` holds a completed invocation whose candidate the
 * workflow did not accept; `fallback-all` and `fallback-mixed` were written with a 4,096-character
 * context budget, so over-budget modules fell back before dispatch; `four-way-first` and
 * `four-way-second` are two accepted trees for different input digests; `evidence-first` and
 * `evidence-other` are two accepted trees whose receipts also carry tool and permission events
 * and terminal and permission audit records.
 */
internal object FrozenAcpProjectTrees {
    private val root: Path = Path.of("src/test/resources/archive-compat").toAbsolutePath().normalize()

    /** Writes the tree [name] into the new directory [destination] with the file modes it was frozen with. */
    fun extract(name: String, destination: Path): Path {
        val relative = "acp-reconstruction-trees/$name.zip"
        val archive = root.resolve(relative)
        check(sha256(archive.readBytes()) == manifestSha256(relative)) { "frozen tree $name differs from its manifest entry" }
        check(!Files.exists(destination)) { "frozen tree destination already exists" }
        destination.createDirectories()
        ZipFile(archive.toFile()).use { zip ->
            zip.entries().asSequence().forEach { entry ->
                val target = destination.resolve(entry.name).normalize()
                check(target.startsWith(destination) && !entry.isDirectory) { "frozen tree entry is invalid" }
                target.parent.createDirectories()
                zip.getInputStream(entry).use { Files.copy(it, target) }
                Files.setPosixFilePermissions(
                    target,
                    PosixFilePermissions.fromString(if (entry.comment == "600") "rw-------" else "rw-r--r--"),
                )
            }
        }
        return destination
    }

    private fun manifestSha256(path: String): String =
        Json.parseToJsonElement(root.resolve("manifest.json").readBytes().decodeToString()).jsonObject
            .getValue("fixtures").jsonArray.map { it.jsonObject }
            .single { it.getValue("path").jsonPrimitive.content == path }
            .getValue("sha256").jsonPrimitive.content

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
}
