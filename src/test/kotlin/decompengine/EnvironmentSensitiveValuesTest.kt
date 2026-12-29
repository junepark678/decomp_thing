package decompengine

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class EnvironmentSensitiveValuesTest {
    private fun hidden(vararg settings: Pair<String, String>) = environmentSensitiveValues(mapOf(*settings)).toSet()

    @Test
    fun `credential names hide every value whatever its shape`() {
        listOf("API_KEY", "github_token", "ClientSecret", "PGPASSWORD", "DB_PASSWD", "DB_PASS", "MYSQL_PWD", "DB_PWD_OLD", "ADMIN_PW", "GPG_PASSPHRASE", "AWS_CREDENTIALS",
            "SESSION_COOKIE", "AUTH_PIN", "PIN", "OTP", "PROXY_AUTH", "odd\nname_TOKEN\n").forEach { name ->
            listOf("1", "x7!", "true", "493021", "1234", "a long value").forEach { value ->
                assertEquals(setOf(value), hidden(name to value), name)
            }
        }
        assertEquals(setOf(" padded ", "padded"), hidden("SHORT_TOKEN" to " padded "))
        assertEquals(emptySet(), hidden("EMPTY_SECRET" to "", "BLANK_SECRET" to "  "))
    }

    @Test
    fun `ordinary short values switches and numbers stay visible`() {
        listOf("0", "1", "abc", "true", "FALSE", "none", "auto", "1000", "-12.5", "65535").forEach { value ->
            assertEquals(emptySet(), hidden("ORDINARY" to value), value)
        }
        // The working directory of the shell is no password.
        listOf("PWD", "OLDPWD").forEach { name -> assertEquals(emptySet(), hidden(name to "/x"), name) }
        listOf("abcd", "automatic", "493021", "/usr/bin").forEach { value -> assertEquals(setOf(value), hidden("ORDINARY" to value)) }
    }

    @Test
    fun `home and every form of the service address are hidden`() {
        assertEquals(setOf("/h", "https://api.example.invalid:8443/v1", "api.example.invalid", "api.example.invalid:8443"),
            hidden("HOME" to "/h", "BASE_URL" to "https://api.example.invalid:8443/v1"))
        assertEquals(setOf("http://inference:8443/v1", "inference:8443"), hidden("BASE_URL" to "http://inference:8443/v1"))
        assertEquals(setOf("not a url"), hidden("BASE_URL" to "not a url"))
    }

    @Test
    fun `public settings stay visible unless they hold something private`() {
        val public = listOf("ACP_HARNESS", "MODEL", "REASONING_EFFORT", "API_USER_LABEL", "API_RUN_ID")
        public.forEach { name ->
            assertEquals(emptySet(), hidden(name to "public-value"), name)
            val address = "BASE_URL" to "https://api.example.invalid/v1"
            listOf("api.EXAMPLE.invalid/m", "https://other.invalid", "prefix-fixture-key").forEach { value ->
                assertTrue(value in hidden(name to value, address, "API_KEY" to "fixture-key"), "$name $value")
            }
        }
    }
}
