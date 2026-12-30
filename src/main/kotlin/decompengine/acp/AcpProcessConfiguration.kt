package decompengine.acp

/**
 * The ACP library release the former client was built on. The library is no longer a dependency;
 * retained receipts and harness descriptors record this version, and their readers compare with it.
 */
const val ACP_KOTLIN_SDK_VERSION: String = "0.30.1"

/** Client identity the former client sent during initialize; retained receipts hold it verbatim. */
const val ACP_CLIENT_IMPLEMENTATION_NAME: String = "decomp_engine"
const val ACP_CLIENT_IMPLEMENTATION_VERSION: String = "0.1.0"

/** The only protocol version retained receipts and harness descriptors may name. */
const val ACP_STABLE_PROTOCOL_VERSION: Int = 1

enum class AcpEnvironmentProvenance {
    PUBLIC,
    SECRET,
}

/** Explicit provenance is mandatory; no variable name is treated as a reliable secret oracle. */
data class AcpEnvironmentValue(
    val value: String,
    val provenance: AcpEnvironmentProvenance,
) {
    init {
        require('\u0000' !in value) { "ACP environment values must not contain NUL" }
    }
}
