package decompengine

import java.nio.file.Path
import kotlin.io.path.readText
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The container deployment keeps the model key and network away from the programs under analysis. */
class ComposeContractTest {
    private val compose = Path.of("compose.yaml").readText()
    private val application = service("llm-bin-patch")
    private val runner = service("binary-runner")
    private val builder = service("fixture-builder")

    @Test
    fun `compose offers one application service that reads its key from a read only mounted file`() {
        assertEquals(listOf("llm-bin-patch", "binary-runner", "fixture-builder"),
            Regex("(?m)^  ([a-z][a-z0-9-]*):$").findAll(compose.substringBefore("\nvolumes:")).map { it.groupValues[1] }.toList())
        assertTrue("      API_KEY_FILE: /run/decomp-engine/api-key\n" in application)
        assertTrue("      - \${API_KEY_FILE:?set API_KEY_FILE}:/run/decomp-engine/api-key:ro\n" in application)
        assertFalse(Regex("(?m)^\\s*API_KEY:").containsMatchIn(compose), "the key value itself must not enter the environment")
        assertFalse("ACP_" in compose || "env_file" in compose)
        val example = Path.of(".env.example").readText()
        assertTrue("API_KEY_FILE=" in example)
        assertFalse(Regex("(?m)^API_KEY=").containsMatchIn(example) || "ACP_" in example)
    }

    @Test
    fun `services that touch analyzed programs have neither network nor model settings`() {
        for (isolated in listOf(runner, builder)) {
            assertTrue("    network_mode: none\n" in isolated)
            for (name in listOf("BASE_URL", "API_KEY", "MODEL", "REASONING_EFFORT")) assertFalse(name in isolated, name)
        }
        assertTrue("/output:ro\n" in runner && "/input:ro\n" in runner)
    }

    @Test
    fun `every service drops privileges and shares no host namespace`() {
        for (hardened in listOf(application, runner, builder)) {
            assertTrue("    read_only: true\n" in hardened)
            assertTrue("    cap_drop:\n      - ALL\n" in hardened)
            assertTrue("    security_opt:\n      - no-new-privileges:true\n" in hardened)
        }
        for (forbidden in listOf("privileged:", "cap_add:", "SYS_ADMIN", "seccomp", "pid:", "cgroup:", "userns_mode:",
            "ipc:", "network_mode: host", "/var/run/docker.sock")) assertFalse(forbidden in compose, forbidden)
        assertTrue(Path.of("Dockerfile").readText().lineSequence().any { it.trim() == "USER llm-bin-patch" })
        assertTrue(Path.of(".dockerignore").readText().lineSequence().any { it.trim() == "benchmarks/fixtures/c-vul" })
    }

    private fun service(name: String): String = compose.substringAfter("\n  $name:\n")
        .split(Regex("(?m)^(?=  ?[a-z])")).first()
}
