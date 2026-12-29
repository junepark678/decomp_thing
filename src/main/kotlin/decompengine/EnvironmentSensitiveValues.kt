package decompengine

import java.net.URI

private val publicNames = setOf("ACP_HARNESS", "MODEL", "REASONING_EFFORT", "API_USER_LABEL", "API_RUN_ID")
private val credentialName = Regex(
    "(?i)key|token|secret|credential|cookie|bearer|passw|passphrase|passcode|pass(?:_|$)|_pwd?(?:_|$)|" +
        "(?:^|_)(?:auth|authorization|pin|otp|pat|dsn|webhook|private|signing)(?:_|$)",
)
private val ordinaryNumber = Regex("[+-]?[0-9.]{1,5}")
private val switches = setOf("true", "false", "yes", "no", "on", "off", "none", "null", "auto")

/**
 * The environment values that logs, summaries and retained evidence must hide.
 *
 * Every value of a credential-named variable, the service address and the home folder are hidden whatever their
 * length. Other values stay visible when they are too ordinary to be private: hiding every `1` or `true` damages
 * retained patches and facts without protecting anything. The public settings stay visible unless they contain
 * something that is hidden, such as a key pasted into the wrong setting.
 */
internal fun environmentSensitiveValues(environment: Map<String, String>): List<String> {
    val hidden = environment.filter { (name, value) ->
        name !in publicNames && value.isNotBlank() && when {
            name == "BASE_URL" || name == "HOME" || credentialName.containsMatchIn(name) -> true
            value.length < 4 || value.lowercase() in switches || ordinaryNumber.matches(value) -> false
            else -> true
        }
    }.values + addressForms(environment["BASE_URL"].orEmpty())
    val misplaced = publicNames.mapNotNull(environment::get).filter { value ->
        value.isNotBlank() && ("://" in value || hidden.any { value.contains(it.trim(), ignoreCase = true) })
    }
    return (hidden + misplaced).flatMap { listOf(it, it.trim()) }.distinct()
}

/** The host appears without the rest of the address in connection errors. A single word is too ordinary to hide. */
private fun addressForms(baseUrl: String): List<String> {
    val address = runCatching { URI(baseUrl.trim()) }.getOrNull() ?: return emptyList()
    val host = address.host ?: return emptyList()
    return listOfNotNull(host.takeIf { '.' in it || ':' in it }, "$host:${address.port}".takeIf { address.port != -1 })
}
