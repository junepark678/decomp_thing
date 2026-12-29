package decompengine

private val publicEnvironmentNames = setOf("ACP_HARNESS", "MODEL", "REASONING_EFFORT", "API_USER_LABEL", "API_RUN_ID")
private val secretEnvironmentName = Regex("(?i).*(key|token|secret|password|credential).*")
private val plainEnvironmentNumber = Regex("[+-]?(?:\\d+(?:\\.\\d*)?|\\.\\d+)(?:[eE][+-]?\\d+)?")
private val plainEnvironmentSwitches = setOf("true", "false", "yes", "no", "on", "off", "none", "null", "auto")

/**
 * The environment values that logs, summaries and retained evidence must hide. Ordinary short values, switches and
 * numbers stay visible: hiding every `1` or `true` damages retained patches and facts without protecting anything.
 */
internal fun environmentSensitiveValues(environment: Map<String, String>): List<String> = environment
    .filter { (name, value) ->
        when {
            value.isBlank() -> false
            name in publicEnvironmentNames -> false
            name == "BASE_URL" || name == "HOME" -> true
            secretEnvironmentName.matches(name) -> true
            value.length < 4 -> false
            value.lowercase() in plainEnvironmentSwitches -> false
            plainEnvironmentNumber.matches(value) -> false
            else -> true
        }
    }
    .values
    .toList()
