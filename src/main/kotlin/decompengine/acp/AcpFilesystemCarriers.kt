package decompengine.acp

/** Which text-file operations a filesystem session offers. */
internal data class FileSystemCapability(
    val readTextFile: Boolean = false,
    val writeTextFile: Boolean = false,
)

/** The text a filesystem session read. */
internal data class ReadTextFileResponse(val content: String)

/** A completed write. It carries no value; all instances are equal. */
internal class WriteTextFileResponse {
    override fun equals(other: Any?): Boolean = other is WriteTextFileResponse
    override fun hashCode(): Int = 0
    override fun toString(): String = "WriteTextFileResponse()"
}
