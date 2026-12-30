package decompengine.doctor

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermission
import kotlin.io.path.createTempDirectory
import kotlin.io.path.exists
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

class DoctorTest {
    @Test
    fun `obsolete route settings stop doctor before any tool probe or output directory work`() {
        val secret = "PRIVATE_DOCTOR_ROUTE_SETTING"
        val root = java.nio.file.Files.createTempDirectory(java.nio.file.Path.of("build").toAbsolutePath(), "doctor-obsolete-setting-")
        try {
            for ((index, pair) in listOf("ACP_HARNESS" to "builtin", "ACP_HARNESS" to "", "ACP_CONFIG_FILE" to secret, "ACP_CONFIG_FILE" to "").withIndex()) {
                val (name, value) = pair
                var probes = 0
                val output = root.resolve("not-created-$index")
                val failure = assertFailsWith<IllegalArgumentException> {
                    Doctor(environment = mapOf(name to value, "BASE_URL" to "https://example.invalid/v1", "MODEL" to "m",
                        "API_KEY_FILE" to secret), commandProbe = CommandProbe { _, _ -> probes++; CommandProbeResult(0, "ok") })
                        .inspect(DoctorOptions(output))
                }
                assertEquals(decompengine.acp.AcpHarnessFactory.OBSOLETE_ROUTE_MESSAGE, failure.message)
                assertFalse(failure.message.orEmpty().contains(secret))
                assertEquals(0, probes)
                assertFalse(java.nio.file.Files.exists(output))
            }
        } finally { root.toFile().deleteRecursively() }
    }

    @Test
    fun `doctor report diagnostics snapshot supplied secrets and mask fields before projection`() {
        val fragmentSecret = "0123456789abcdefghijklmnopqrstuv"
        val values = mutableListOf("private-literal", "  padded-model  ", fragmentSecret)
        val diagnostic = DoctorDiagnostics(values)
        values.clear()
        val original = DoctorReport(listOf(
            DoctorCheck("public private-literal", false, "Authorization: Basic synthetic-wire-value private-literal"),
            DoctorCheck("large", true, "x".repeat(16_385)),
        ))
        val report = diagnostic.report(original)
        assertFalse(report.passed)
        assertEquals(listOf(false, true), report.checks.map { it.passed })
        assertEquals(2, report.checks.size)
        val text = report.checks.joinToString()
        assertFalse(text.contains("private-literal") || text.contains("synthetic-wire-value"))
        assertFalse(text.contains("x".repeat(100)))
        assertTrue(original.checks.first().detail.contains("private-literal"))
        assertFalse(diagnostic.projected("  padded-model  ", "padded-model").contains("padded-model"))
        assertEquals("", diagnostic.preview("public " + fragmentSecret.substring(5, 25)))
        diagnostic.include("  private-credential  ")
        assertFalse(diagnostic.projected("  private-credential  ", "private-credential").contains("private-credential"))
        val preview = diagnostic.preview("private-literal\nAuthorization: Basic synthetic-wire-value", 256)
        assertFalse(preview.contains("private-literal") || preview.contains("synthetic-wire-value"))
    }

    @Test
    fun `doctor diagnostic inventories bound iteration and retain masking after rejected additions`() {
        val oversized = object : AbstractCollection<String>() {
            override val size: Int = 4097
            override fun iterator(): Iterator<String> = error("oversized inventory must not be iterated")
        }
        assertFailsWith<DoctorDiagnosticAdmissionException> { DoctorDiagnostics(oversized) }
        DoctorDiagnostics(listOf("a".repeat(1024 * 1024)))
        assertFailsWith<DoctorDiagnosticAdmissionException> { DoctorDiagnostics(listOf("a".repeat(1024 * 1024 + 1))) }
        val diagnostic = DoctorDiagnostics((0 until 4096).map { "private-$it-end" })
        diagnostic.include("private-0-end")
        assertFailsWith<DoctorDiagnosticAdmissionException> { diagnostic.include("additional-private-key") }
        assertFalse(diagnostic.text("private-0-end").contains("private-0-end"))
        val interrupted = InterruptedException("private inventory failure")
        val foreign = object : AbstractCollection<String>() {
            override val size: Int get() = throw interrupted
            override fun iterator(): Iterator<String> = error("foreign inventory must not be iterated")
        }
        assertSame(interrupted, assertFailsWith<InterruptedException> { DoctorDiagnostics(foreign) })
        val fatal = AssertionError("private fatal inventory")
        val fatalValues = object : AbstractCollection<String>() {
            override val size: Int get() = throw fatal
            override fun iterator(): Iterator<String> = error("fatal inventory must not be iterated")
        }
        assertSame(fatal, assertFailsWith<AssertionError> { DoctorDiagnostics(fatalValues) })
    }

    @Test
    fun `retains actionable failures and skips credentials in tools only mode`() {
        val temp = createTempDirectory("doctor-fail-")
        val environment = object : AbstractMap<String, String>() {
            override val entries: Set<Map.Entry<String, String>>
                get() = error("tools-only must not enumerate the ambient environment")

            override fun containsKey(key: String): Boolean {
                check(key == "ACP_HARNESS" || key == "ACP_CONFIG_FILE") { "tools-only inspected model setting $key" }
                return false
            }

            override fun get(key: String): String? {
                check(!key.startsWith("ACP_") && key !in setOf("BASE_URL", "API_KEY", "MODEL")) {
                    "tools-only attempted to resolve agent configuration: $key"
                }
                return null
            }
        }
        val doctor = Doctor(
            environment = environment,
            commandProbe = CommandProbe { command, _ ->
                if (command.first() == "cc" && command.any { it.startsWith("-fsanitize") }) {
                    CommandProbeResult(1, "cannot find libasan")
                } else {
                    CommandProbeResult(127, "not found")
                }
            },
        )

        val report = doctor.inspect(DoctorOptions(temp.resolve("output"), toolsOnly = true))

        assertFalse(report.passed)
        assertTrue(report.checks.any { it.name == "Java" && !it.passed && it.detail.contains("Install") })
        assertTrue(report.checks.any { it.name == "C sanitizers" && !it.passed && it.detail.contains("libasan") })
        assertFalse(report.checks.any { it.name == "ACP harness" || it.name == "ACP preflight" })
        assertFalse(report.checks.any { it.name.startsWith("LLM") })
        assertEquals(listOf(DoctorToolKind.JAVA, DoctorToolKind.C_COMPILER, DoctorToolKind.MAKE,
            DoctorToolKind.READELF, DoctorToolKind.STRINGS, DoctorToolKind.PYTHON, DoctorToolKind.ANGR,
            DoctorToolKind.GHIDRA, DoctorToolKind.SANITIZERS, DoctorToolKind.BUBBLEWRAP, DoctorToolKind.OUTPUT,
            DoctorToolKind.PROFILE, DoctorToolKind.LIMITS), report.checks.map { it.toolsOnlyKind })
    }

    @Test
    fun `default harness requires built-in settings and does not request legacy credentials`() {
        val temp = createTempDirectory("doctor-builtin-default-")
        val doctor = Doctor(
            environment = emptyMap(),
            commandProbe = CommandProbe { _, _ -> CommandProbeResult(0, "ok") },
        )

        val report = doctor.inspect(DoctorOptions(temp.resolve("output")))

        assertFalse(report.passed)
        assertTrue(
            report.checks.any {
                it.name == "agent harness" &&
                    !it.passed &&
                    it.detail.contains("BASE_URL is required")
            },
            report.checks.toString(),
        )
        assertFalse(temp.resolve("output").exists(), "refused settings must not create the output directory")
        assertTrue(report.checks.any { it.name == "output directory" && !it.passed && "agent settings were refused" in it.detail })
        val existing = doctor.inspect(DoctorOptions(temp))
        assertTrue(existing.checks.any { it.name == "output directory" && it.passed })
        assertFalse(report.checks.any { it.name.startsWith("LLM") })
    }

    @Test
    fun `default built-in doctor reports route model and limits without a model request`() {
        val root = Files.createTempDirectory(Path.of("build"), "doctor-builtin-route-").toAbsolutePath().normalize()
        val keyFile = root.resolve("model-key")
        try {
            Files.writeString(keyFile, "fixture-key")
            Files.setPosixFilePermissions(keyFile, setOf(
                PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE,
            ))
            val doctor = Doctor(
                environment = mapOf(
                    "BASE_URL" to "https://example.invalid/v1",
                    "MODEL" to "fixture-model",
                    "API_KEY_FILE" to keyFile.toString(),
                    "REASONING_EFFORT" to "high",
                ),
                commandProbe = CommandProbe { _, _ -> CommandProbeResult(0, "ok") },
            )

            val report = doctor.inspect(DoctorOptions(root.resolve("output")))
            val route = report.checks.single { it.name == "agent harness" }
            assertTrue(route.passed, route.detail)
            assertTrue(route.detail.contains("builtin model fixture-model"), route.detail)
            assertTrue(route.detail.contains("context=2097152 bytes"), route.detail)
            assertTrue(route.detail.contains("input=1000000 tokens"), route.detail)
            assertTrue(report.checks.single { it.name == "model preflight" }.detail.contains("no model request was sent"))
            assertFalse(report.checks.any { it.name.startsWith("LLM") })
        } finally {
            Files.deleteIfExists(keyFile)
            root.toFile().deleteRecursively()
        }
    }
}
