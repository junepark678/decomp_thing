package decompengine

import decompengine.acp.AcpHarnessFactory
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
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
    fun `an unset reasoning effort never reaches the application as a blank value`() {
        // A mapping key without a value passes the variable on only when the operator set it.
        assertTrue("      REASONING_EFFORT:\n" in application)
        val example = Path.of(".env.example").readText()
        assertTrue("\n#REASONING_EFFORT=medium\n" in example)
        assertFalse(Regex("(?m)^REASONING_EFFORT=").containsMatchIn(example))
        // Every active line of the example, except the two an operator must replace, already has a usable value.
        assertFalse(Regex("(?m)^[A-Z_]+=$").containsMatchIn(example))
    }

    @Test
    fun `the read only application has writable folders only for temporary files and its home`() {
        // Docker adds noexec to a tmpfs that does not say exec, and then neither JNA nor the compiler probe can run.
        val writable = listOf("/tmp:size=512m,exec,nosuid,nodev,mode=1777",
            "/home/llm-bin-patch:size=64m,exec,nosuid,nodev,mode=1777")
        assertEquals(writable,
            application.substringAfter("    tmpfs:\n").substringBefore("    volumes:").lines()
                .map { it.trim() }.filter { it.startsWith("- ") }.map { it.removePrefix("- ") })
        assertTrue("--create-home --shell /bin/bash llm-bin-patch" in Path.of("Dockerfile").readText())
        // The image knows the caller's UID, so tools that ask for a user name or home folder get one.
        assertTrue("    user: \"\${LOCAL_UID:-1000}:\${LOCAL_GID:-1000}\"\n" in application)
        assertTrue("        APP_UID: \${LOCAL_UID:-1000}\n        APP_GID: \${LOCAL_GID:-1000}\n" in application)
        val qualification = Path.of("scripts/validate-archival-docker.sh").readText()
        for (mount in writable) assertTrue("--tmpfs $mount " in qualification, mount)
        assertTrue("--env HOME=/home/llm-bin-patch --env USER=llm-bin-patch" in qualification)
    }

    @Test
    fun `the offline qualification scripts use a placeholder key the application accepts`() {
        val directory = Files.createTempDirectory(Path.of("build").toAbsolutePath(), "placeholder-key-")
        try {
            for (script in listOf("scripts/validate-archival-docker.sh", "scripts/qualify-generated-c-validation.sh")) {
                val key = Regex("printf '%s\\\\n' '(offline[^']*)' >").findAll(Path.of(script).readText()).single().groupValues[1]
                val keyFile = directory.resolve("key")
                Files.writeString(keyFile, key + "\n")
                Files.setPosixFilePermissions(keyFile, PosixFilePermissions.fromString("rw-------"))
                val selection = AcpHarnessFactory.fromEnvironment(mapOf("BASE_URL" to "https://example.invalid/v1",
                    "MODEL" to "offline-model", "API_KEY_FILE" to keyFile.toString()))
                assertEquals("offline-model", selection.model, script)
            }
        } finally { directory.toFile().deleteRecursively() }
    }

    @Test
    fun `services that touch analyzed programs have neither network nor model settings`() {
        for (isolated in listOf(runner, builder)) {
            assertTrue("    network_mode: none\n" in isolated)
            for (name in listOf("BASE_URL", "API_KEY", "MODEL", "REASONING_EFFORT")) assertFalse(name in isolated, name)
        }
        assertTrue("/output:ro\n" in runner && "/input:ro\n" in runner)
        assertTrue("      - /tmp:size=64m,noexec,nosuid,nodev\n" in runner)
        assertTrue("    entrypoint:\n      - clang\n" in builder)
        assertTrue(":/fixture:ro\n" in builder)
        assertTrue("      - /tmp:size=64m,noexec,nosuid,nodev,mode=1777\n" in builder)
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
        val dockerfile = Path.of("Dockerfile").readText()
        assertTrue(dockerfile.lineSequence().any { it.trim() == "USER llm-bin-patch" })
        assertFalse("CVUL_HOME" in dockerfile || "COPY --from=build /workspace/benchmarks/fixtures/c-vul" in dockerfile)
        assertTrue(Path.of(".dockerignore").readText().lineSequence().any { it.trim() == "benchmarks/fixtures/c-vul" })
    }

    private fun service(name: String): String = compose.substringAfter("\n  $name:\n")
        .split(Regex("(?m)^(?=  ?[a-z])")).first()
}
