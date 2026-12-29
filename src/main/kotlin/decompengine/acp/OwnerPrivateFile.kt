package decompengine.acp

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes

internal class AcpProvisioningReadTestHook(
    val afterPinned: () -> Unit = {},
    val afterRead: () -> Unit = {},
)

/**
 * Reads one small operator-owned file. Type, owner, mode and size are checked on the opened file, so replacing the
 * name afterwards cannot supply other bytes. Refusals name [setting] and never contain the path or content.
 */
internal fun readOwnerPrivateFile(
    path: Path,
    setting: String,
    maximumBytes: Int,
    readHook: AcpProvisioningReadTestHook? = null,
): ByteArray {
    try {
        val authorized = LinuxFilesystemSyscalls.openAbsolutePathOrNull(path)
            ?: throw IllegalArgumentException("$setting does not exist")
        authorized.use { pinned ->
            requireOwnerPrivateIdentity(pinned.identity, setting)
            readHook?.afterPinned?.invoke()
            LinuxFilesystemSyscalls.openReadableFrom(pinned).use { readable ->
                val identityBefore = LinuxFilesystemSyscalls.identity(readable.fd)
                requireOwnerPrivateIdentity(identityBefore, setting)
                require(identityBefore.key == pinned.identity.key && identityBefore.mountId == pinned.identity.mountId) {
                    "$setting identity changed before it was read"
                }
                val descriptorPath = LinuxFilesystemSyscalls.stableDescriptorPath(readable.fd)
                val before = Files.readAttributes(descriptorPath, BasicFileAttributes::class.java)
                require(before.isRegularFile && !before.isSymbolicLink) {
                    "$setting must name a regular file without following links"
                }
                require(before.size() in 1..maximumBytes.toLong()) {
                    "$setting must contain between 1 and $maximumBytes bytes"
                }
                val bytes = try {
                    LinuxFilesystemSyscalls.read(readable, maximumBytes + 1) {}
                } catch (failure: LinuxResourceLimitException) {
                    throw IllegalArgumentException("$setting exceeds the $maximumBytes-byte limit", failure)
                }
                readHook?.afterRead?.invoke()
                val identityAfter = LinuxFilesystemSyscalls.identity(readable.fd)
                val after = Files.readAttributes(descriptorPath, BasicFileAttributes::class.java)
                require(
                    identityAfter == identityBefore &&
                        after.isRegularFile &&
                        !after.isSymbolicLink &&
                        after.fileKey() == before.fileKey() &&
                        after.size() == before.size() &&
                        after.lastModifiedTime() == before.lastModifiedTime() &&
                        bytes.size.toLong() == before.size()
                ) { "$setting changed while it was read" }
                return bytes
            }
        }
    } catch (failure: IllegalArgumentException) {
        throw failure
    } catch (failure: Exception) {
        throw IllegalArgumentException("$setting could not be read securely", failure)
    }
}

private fun requireOwnerPrivateIdentity(identity: LinuxFileIdentity, setting: String) {
    require(identity.isRegularFile && !identity.isDirectory && !identity.isSymbolicLink) {
        "$setting must name a regular file without following links"
    }
    require(identity.mode.permissions and NON_OWNER_PERMISSION_MASK == 0) {
        "$setting must not grant group or other permissions"
    }
    val currentUid = (Files.getAttribute(Path.of("/proc/self"), "unix:uid") as Number).toInt()
    require(identity.uid == currentUid) { "$setting must be owned by the current user" }
    require(identity.linkCount == 1) { "$setting must have exactly one filesystem link" }
}

private const val NON_OWNER_PERMISSION_MASK = 0x3f // 0077
