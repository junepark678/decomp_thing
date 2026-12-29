package decompengine.builtin

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import decompengine.acp.AcpHarnessFactory
import decompengine.acp.BuiltinUsageContext
import decompengine.selectPatchStrategy
import decompengine.selectReconstructionStrategy
import decompengine.agent.AgentAccessPolicy
import decompengine.agent.AgentExecutionOutcome
import decompengine.agent.AgentExecutionRequest
import decompengine.agent.AgentOperation
import decompengine.agent.AgentPathRule
import decompengine.agent.AgentWorkspacePath
import decompengine.agent.AgentWorkspaceRoot
import decompengine.mvp.BinaryExecutionBoundary
import decompengine.mvp.BinaryExecutionResult
import decompengine.mvp.PATCH_AGENT_EVIDENCE
import decompengine.mvp.RECONSTRUCTION_AGENT_EVIDENCE
import decompengine.mvp.BinaryIsolation
import decompengine.mvp.MvpPatchOptions
import decompengine.mvp.MvpPatchWorkflow
import decompengine.project.ArchivalBundleVerifier
import decompengine.project.ArchivalPackager
import decompengine.project.ArchivalReconstructionService
import decompengine.project.DeterministicModulePlanner
import decompengine.project.ProgramModelAnalyzer
import decompengine.project.RecoveredFunction
import decompengine.project.RecoveredProgramModel
import decompengine.project.sha256
import decompengine.repair.RepairRuntimeConfiguration
import decompengine.repair.SecureRepairRuntime
import decompengine.validation.ProcessInput
import java.io.ByteArrayOutputStream
import java.io.PrintStream
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermission
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import kotlin.io.path.createDirectories
import kotlin.io.path.readBytes
import kotlin.io.path.readText
import kotlin.io.path.writeText
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** Exercises the default route through its real factory and local HTTPS adapter. */
class BuiltinDefaultRouteIntegrationTest {
    @Test
    fun `selection reconstructs and patches through tools and records content free attempts`() {
        val root = Path.of("build", "builtin-default-route-integration").toAbsolutePath().normalize()
        Files.createDirectories(root)
        val testRoot = Files.createTempDirectory(root, "case-")
        val oldHome = System.getProperty("user.home")
        val originalSsl = SSLContext.getDefault()
        var usagePath: Path? = null
        var usageBefore = 0
        var repairCompleted = false
        try {
            System.setProperty("user.home", testRoot.resolve("home").toString())
            val activeUsagePath = testUsagePath(testRoot)
            usagePath = activeUsagePath
            usageBefore = if (Files.exists(activeUsagePath)) Files.readAllLines(activeUsagePath).size else 0
            val tls = tlsContexts(testRoot)
            SSLContext.setDefault(tls.client)
            FakeHttpsApi(tls.server).use { api ->
                val reconstructed = reconstructThroughSelection(testRoot, api, activeUsagePath)
                repairCompleted = repairThroughRuntime(api, activeUsagePath, reconstructed, tls.trustStore)
                patchThroughSelection(testRoot, api, activeUsagePath)
            }
        } finally {
            SSLContext.setDefault(originalSsl)
            if (oldHome == null) System.clearProperty("user.home") else System.setProperty("user.home", oldHome)
        }
        val rows = Files.readAllLines(checkNotNull(usagePath)).drop(usageBefore)
        assertEquals(if (repairCompleted) 8 else 6, rows.size)
        val records = rows.map { Json.parseToJsonElement(it).jsonObject }
        assertEquals(2, records.count { it.getValue("workflow").jsonPrimitive.content == "reconstruct" })
        assertEquals(if (repairCompleted) 2 else 0,
            records.count { it.getValue("workflow").jsonPrimitive.content == "repair" })
        assertEquals(4, records.count { it.getValue("workflow").jsonPrimitive.content == "patch" })
        assertTrue(records.all { it.getValue("user").jsonPrimitive.content == "integration-user" })
        assertEquals(setOf("run-reconstruct-2174", "run-patch-2174"),
            records.map { it.getValue("runId").jsonPrimitive.content }.toSet())
        assertTrue(records.all { it.getValue("effort").jsonPrimitive.content == "default" })
    }

    @Test
    fun `broken unauthorized and refused answers stay rejected and do not publish a binary`() {
        val root = Path.of("build", "builtin-default-route-negative-integration").toAbsolutePath().normalize()
        Files.createDirectories(root)
        val testRoot = Files.createTempDirectory(root, "case-")
        val oldHome = System.getProperty("user.home")
        val originalSsl = SSLContext.getDefault()
        var usagePath: Path? = null
        var usageBefore = 0
        try {
            System.setProperty("user.home", testRoot.resolve("home").toString())
            val activeUsagePath = testUsagePath(testRoot)
            usagePath = activeUsagePath
            usageBefore = if (Files.exists(activeUsagePath)) Files.readAllLines(activeUsagePath).size else 0
            val tls = tlsContexts(testRoot)
            SSLContext.setDefault(tls.client)
            FakeHttpsApi(tls.server).use { api ->
                rejectBrokenPatch(testRoot, api, activeUsagePath)
                rejectRefusal(testRoot, api, activeUsagePath)
                rejectUnownedWrite(testRoot, api, activeUsagePath)
            }
        } finally {
            SSLContext.setDefault(originalSsl)
            if (oldHome == null) System.clearProperty("user.home") else System.setProperty("user.home", oldHome)
        }
        val rows = Files.readAllLines(checkNotNull(usagePath)).drop(usageBefore)
        assertEquals(6, rows.size)
        val records = rows.map { Json.parseToJsonElement(it).jsonObject }
        assertEquals(5, records.count { it.getValue("workflow").jsonPrimitive.content == "patch" })
        assertEquals(1, records.count { it.getValue("workflow").jsonPrimitive.content == "web" })
        assertTrue(records.all { it.getValue("user").jsonPrimitive.content == "integration-user" })
    }

    private fun rejectBrokenPatch(root: Path, api: FakeHttpsApi, usagePath: Path) {
        val caseRoot = root.resolve("broken-patch").createDirectories()
        val input = compileC(caseRoot, "original", PATCHED_SOURCE)
        val originalHash = sha256(input.readBytes())
        val output = caseRoot.resolve("output")
        api.enqueueTool("decompiled.c", VULNERABLE_SOURCE)
        api.enqueueStop()
        api.enqueueTool("patched.c", "int main(void) { this is invalid C; }")
        api.enqueueStop()
        val env = environment(api, caseRoot, "run-broken-patch-2174")
        val selection = selectPatchStrategy(null, env, BuiltinUsageContext("patch", listOf(input.parent, output)))
        val captured = captureOutput {
            assertFailsWith<decompengine.mvp.MvpPatchException> {
                MvpPatchWorkflow(
                    selection.harness, env, approve = { true },
                    decompiler = decompengine.mvp.BinaryDecompiler { _, _, _, raw ->
                        raw.writeText("int main(void) { /* local analysis fixture */ }\n")
                    },
                    binaryExecution = testExecutionBoundary(),
                    harnessProvenance = selection.harnessProvenance,
                ).run(MvpPatchOptions(input, output))
            }
        }
        assertEquals(originalHash, sha256(input.readBytes()))
        assertFalse(Files.exists(output.resolve("patched_binary/patched_binary")))
        assertTrue(output.resolve("evidence/patch-agent-execution-assessment.json").readText().contains("rejected"))
        assertNoLeak(output, captured, usagePath, api.port)
    }

    private fun rejectRefusal(root: Path, api: FakeHttpsApi, usagePath: Path) {
        val caseRoot = root.resolve("refusal").createDirectories()
        val input = compileC(caseRoot, "original", PATCHED_SOURCE)
        val output = caseRoot.resolve("output")
        api.enqueueRefusal()
        val env = environment(api, caseRoot, "run-refusal-2174")
        val selection = selectPatchStrategy(null, env, BuiltinUsageContext("patch", listOf(input.parent, output)))
        val captured = captureOutput {
            val failure = assertFailsWith<decompengine.mvp.MvpPatchException> {
                MvpPatchWorkflow(
                    selection.harness, env, approve = { true },
                    decompiler = decompengine.mvp.BinaryDecompiler { _, _, _, raw ->
                        raw.writeText("int main(void) { /* local analysis fixture */ }\n")
                    },
                    binaryExecution = testExecutionBoundary(),
                    harnessProvenance = selection.harnessProvenance,
                ).run(MvpPatchOptions(input, output))
            }
            assertTrue(failure.message.orEmpty().contains("[agent-stop-refused]"))
        }
        assertFalse(Files.exists(output.resolve("patched_binary/patched_binary")))
        assertNoLeak(output, captured, usagePath, api.port)
    }

    private fun rejectUnownedWrite(root: Path, api: FakeHttpsApi, usagePath: Path) {
        val caseRoot = root.resolve("unowned-write").createDirectories()
        val project = caseRoot.resolve("project").createDirectories()
        val owned = project.resolve("owned.c").also { it.writeText("int owned(void) { return 1; }\n") }
        val original = owned.readBytes()
        val env = environment(api, caseRoot, "run-unowned-write-2174")
        api.enqueueTool("outside.c", "int outside(void) { return 2; }\n")
        api.enqueueStop()
        val selection = AcpHarnessFactory.fromEnvironment(env)
        val harness = selection.createHarness(BuiltinUsageContext("web", listOf(project)))
        val rootBinding = AgentWorkspaceRoot("project", project.toAbsolutePath().normalize())
        val request = AgentExecutionRequest(
            objective = "Write only the owned source file",
            workspaceRoots = listOf(rootBinding),
            accessPolicy = AgentAccessPolicy(listOf(AgentPathRule(
                AgentWorkspacePath("project", "owned.c"), setOf(AgentOperation.READ_FILE, AgentOperation.WRITE_FILE),
            ))),
        )
        val captured = captureOutput {
            val receipt = harness.executeReceipt(request) {}
            when (val outcome = receipt.outcome) {
                is AgentExecutionOutcome.Failed -> assertEquals(decompengine.agent.AgentFailureKind.INTERNAL, outcome.failure.kind)
                is AgentExecutionOutcome.Returned -> assertFalse(outcome.result.stopReason == decompengine.agent.AgentStopReason.COMPLETED)
            }
        }
        assertFalse(Files.exists(project.resolve("outside.c")))
        assertTrue(original.contentEquals(owned.readBytes()))
        assertNoLeak(project, captured, usagePath, api.port)
    }

    private fun reconstructThroughSelection(root: Path, api: FakeHttpsApi, usagePath: Path): ReconstructedFixture {
        val caseRoot = root.resolve("reconstruct").createDirectories()
        val binary = caseRoot.resolve("input.bin").also { it.writeText("offline fixture") }
        val output = caseRoot.resolve("output")
        val model = RecoveredProgramModel(
            inputSha256 = sha256(binary.readBytes()),
            functions = listOf(RecoveredFunction(
                "fn_entry", "main", 0x1000UL, "int main(void)", "int main(void) { return 0; }",
            )),
        )
        val module = DeterministicModulePlanner().plan(model).modules.single()
        api.enqueueTool(module.sourcePath,
            "#include \"modules/${module.id}.h\"\n#include <stdio.h>\n/* fn_entry */\n" +
                "int main(void) { puts(\"wrong behavior\"); return 0; }\n")
        api.enqueueStop()
        val environment = environment(api, caseRoot, "run-reconstruct-2174")
        val strategy = selectReconstructionStrategy(
            evidenceOnly = false,
            maximumContext = 64_000,
            harnessOverride = null,
            environment = environment,
            usageContext = BuiltinUsageContext("reconstruct", listOf(binary.parent, output)),
        )
        assertTrue(strategy.harnessProvenance.orEmpty().startsWith("agent-harness-v1:builtin:"))
        val captured = captureOutput {
            val result = ArchivalReconstructionService(
                ProgramModelAnalyzer { _, _ -> model },
                strategy.reconstructor,
                profile = strategy.profile,
            ).reconstruct(binary, output)
            val extracted = caseRoot.resolve("verified-archive")
            ArchivalBundleVerifier.extractAndVerify(result.bundle.archivePath, extracted, profile = strategy.profile)
        }
        assertEquals(2, api.requestCount)
        assertNoLeak(output, captured, usagePath, api.port)
        return ReconstructedFixture(output.resolve("source-tree"), module.sourcePath, module.id, caseRoot)
    }

    private fun repairThroughRuntime(
        api: FakeHttpsApi,
        usagePath: Path,
        fixture: ReconstructedFixture,
        trustStore: Path,
    ): Boolean {
        val reports = fixture.project.resolve("reports")
        val original = compileC(
            fixture.caseRoot,
            "repair-original",
            "#include <stdio.h>\nint main(void) { puts(\"correct behavior\"); return 0; }\n",
        )
        api.enqueueTool(
            fixture.modulePath,
            "#include \"modules/${fixture.moduleId}.h\"\n#include <stdio.h>\n/* fn_entry */\n" +
                "int main(void) { puts(\"correct behavior\"); return 0; }\n",
        )
        api.enqueueStop()
        val environment = environment(api, fixture.caseRoot, "run-repair-2174")
        val resultFile = fixture.caseRoot.resolve("repair-runtime-result")
        val java = Path.of(System.getProperty("java.home"), "bin", "java").toString()
        val processBuilder = ProcessBuilder(
            java,
            "-Djavax.net.ssl.trustStore=${trustStore.toAbsolutePath().normalize()}",
            "-Djavax.net.ssl.trustStorePassword=$TLS_PASSWORD",
            "-Djavax.net.ssl.trustStoreType=PKCS12",
            "-cp", System.getProperty("java.class.path"),
            BuiltinDefaultRouteIntegrationTest::class.java.name,
            "repair", fixture.project.toString(), original.toString(), resultFile.toString(),
        ).redirectErrorStream(true)
        val childEnvironment = processBuilder.environment()
        listOf(
            "API_KEY", "BASE_URL", "API_KEY_FILE", "MODEL", "REASONING_EFFORT", "API_USER_LABEL", "API_RUN_ID",
            "ACP_HARNESS", "ACP_CONFIG_FILE",
        ).forEach(childEnvironment::remove)
        childEnvironment.putAll(environment)
        val before = snapshotTree(fixture.project)
        val captured = captureOutput {
            val child = processBuilder.start()
            val childOutput = child.inputStream.bufferedReader().readText()
            assertTrue(child.waitFor(180, TimeUnit.SECONDS), "repair runtime timed out")
            assertFalse(childOutput.contains(SYNTHETIC_KEY))
            print(childOutput)
            when (resultFile.readText()) {
                "complete" -> {
                    assertEquals(0, child.exitValue(), "repair runtime child failed")
                    val archive = ArchivalPackager.create(fixture.project, fixture.caseRoot.resolve("repair-project.zip"))
                    ArchivalBundleVerifier.extractAndVerify(archive.archivePath, fixture.caseRoot.resolve("repair-verified"))
                }
                "SandboxUnavailableException" -> {
                    assertTrue(child.exitValue() != 0)
                    assertEquals(before, snapshotTree(fixture.project))
                    api.clearReplies()
                }
                else -> assertEquals("complete", resultFile.readText(), "repair runtime did not complete")
            }
        }
        assertNoLeak(fixture.project, captured, usagePath, api.port)
        return resultFile.readText() == "complete"
    }

    private fun snapshotTree(root: Path): Map<String, String> = Files.walk(root).use { paths ->
        paths.filter(Files::isRegularFile).sorted().toList().associate { path ->
            root.relativize(path).toString() to sha256(Files.readAllBytes(path))
        }
    }

    private fun patchThroughSelection(root: Path, api: FakeHttpsApi, usagePath: Path) {
        val caseRoot = root.resolve("patch").createDirectories()
        val input = compileC(caseRoot, "original", PATCHED_SOURCE)
        val originalHash = sha256(input.readBytes())
        val output = caseRoot.resolve("output")
        api.enqueueTool("decompiled.c", VULNERABLE_SOURCE)
        api.enqueueStop()
        api.enqueueTool("patched.c", PATCHED_SOURCE)
        api.enqueueStop()
        val environment = environment(api, caseRoot, "run-patch-2174")
        val strategy = selectPatchStrategy(
            null,
            environment,
            BuiltinUsageContext("patch", listOf(input.parent, output)),
        )
        assertTrue(strategy.harness is decompengine.repair.CapturedRepairAgentHarness)
        val captured = captureOutput {
            MvpPatchWorkflow(
                harness = strategy.harness,
                environment = environment,
                approve = { true },
                decompiler = decompengine.mvp.BinaryDecompiler { _, _, _, raw ->
                    raw.writeText("int main(void) { /* local analysis fixture */ }\n")
                },
                binaryExecution = testExecutionBoundary(),
                harnessProvenance = strategy.harnessProvenance,
            ).run(MvpPatchOptions(input, output))
        }
        assertEquals(originalHash, sha256(input.readBytes()))
        assertTrue(output.resolve("patched_binary/patched_binary").toFile().isFile)
        assertTrue(output.resolve("summary/SUMMARY.md").readText().contains("PASS"))
        listOf(RECONSTRUCTION_AGENT_EVIDENCE, PATCH_AGENT_EVIDENCE).forEach { name ->
            val receipt = Json.parseToJsonElement(output.resolve("evidence/$name").readText()).jsonObject
            assertEquals("builtin", receipt.getValue("provider").jsonObject.getValue("id").jsonPrimitive.content)
            assertTrue(receipt.getValue("lifecycle").jsonObject.getValue("releaseComplete").jsonPrimitive.content.toBoolean())
        }
        assertNoLeak(output, captured, usagePath, api.port)
    }

    private fun environment(api: FakeHttpsApi, root: Path, runId: String): Map<String, String> {
        val keyFile = root.resolve("api-key.txt")
        Files.writeString(keyFile, SYNTHETIC_KEY + "\n")
        Files.setPosixFilePermissions(keyFile, setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE))
        return mapOf(
            "BASE_URL" to "https://127.0.0.1:${api.port}/v1",
            "API_KEY_FILE" to keyFile.toAbsolutePath().normalize().toString(),
            "MODEL" to "test-model-2174",
            "API_USER_LABEL" to "integration-user",
            "API_RUN_ID" to runId,
        )
    }

    private fun testUsagePath(root: Path): Path = defaultModelUsageAccountingPath().also {
        if (System.getenv("XDG_STATE_HOME").isNullOrBlank()) {
            assertTrue(it.startsWith(root.resolve("home").toAbsolutePath().normalize()))
        }
    }

    private fun testExecutionBoundary() = BinaryExecutionBoundary { executable, directory, envMap ->
        val builder = ProcessBuilder(executable.toAbsolutePath().toString()).directory(directory.toFile())
        builder.environment().putAll(envMap)
        val process = builder.start()
        val stdout = process.inputStream.bufferedReader().readText()
        val stderr = process.errorStream.bufferedReader().readText()
        BinaryExecutionResult(
            process.waitFor(), stdout, stderr,
            BinaryIsolation("deterministic test boundary", networkIsolated = true, credentialsIsolated = true),
        )
    }

    private fun compileC(root: Path, name: String, source: String): Path {
        val sourcePath = root.resolve("$name.c")
        val binary = root.resolve(name)
        sourcePath.writeText(source)
        val process = ProcessBuilder("gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", sourcePath.toString(), "-o", binary.toString())
            .redirectErrorStream(true).start()
        process.inputStream.use { it.readAllBytes() }
        assertTrue(process.waitFor(30, TimeUnit.SECONDS))
        assertEquals(0, process.exitValue())
        return binary
    }

    private fun captureOutput(block: () -> Unit): CapturedOutput {
        val stdoutBytes = ByteArrayOutputStream()
        val stderrBytes = ByteArrayOutputStream()
        val oldOut = System.out
        val oldErr = System.err
        try {
            System.setOut(PrintStream(stdoutBytes, true, StandardCharsets.UTF_8))
            System.setErr(PrintStream(stderrBytes, true, StandardCharsets.UTF_8))
            block()
        } finally {
            System.setOut(oldOut)
            System.setErr(oldErr)
        }
        return CapturedOutput(stdoutBytes.toString(StandardCharsets.UTF_8), stderrBytes.toString(StandardCharsets.UTF_8))
    }

    private fun assertNoLeak(output: Path, captured: CapturedOutput, usage: Path, port: Int) {
        val forbidden = listOf(SYNTHETIC_KEY, "127.0.0.1:$port")
        val files = Files.walk(output).use { paths -> paths.filter(Files::isRegularFile).toList() }
        val artifacts = files.map { Files.readAllBytes(it).toString(StandardCharsets.UTF_8) } +
            listOf(captured.stdout, captured.stderr) + if (Files.exists(usage)) Files.readAllLines(usage) else emptyList()
        forbidden.forEach { value -> assertTrue(artifacts.none { value in it }, "sensitive test value escaped") }
    }

    private fun tlsContexts(root: Path): TlsContexts {
        val keystore = root.resolve("server.p12")
        val certificate = root.resolve("server.pem")
        val keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString()
        val generated = ProcessBuilder(
            keytool, "-genkeypair", "-alias", "server", "-keyalg", "RSA", "-keysize", "2048",
            "-validity", "2", "-storetype", "PKCS12", "-keystore", keystore.toString(),
            "-storepass", TLS_PASSWORD, "-keypass", TLS_PASSWORD, "-dname", "CN=127.0.0.1",
            "-ext", "SAN=ip:127.0.0.1", "-ext", "EKU=serverAuth", "-noprompt",
        ).redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD).start()
        assertTrue(generated.waitFor(30, TimeUnit.SECONDS))
        assertEquals(0, generated.exitValue())
        val exported = ProcessBuilder(
            keytool, "-exportcert", "-rfc", "-alias", "server", "-keystore", keystore.toString(),
            "-storepass", TLS_PASSWORD, "-file", certificate.toString(),
        ).redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD).start()
        assertTrue(exported.waitFor(30, TimeUnit.SECONDS))
        assertEquals(0, exported.exitValue())

        val serverStore = KeyStore.getInstance("PKCS12").also { store ->
            Files.newInputStream(keystore).use { store.load(it, TLS_PASSWORD.toCharArray()) }
        }
        val serverKeys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).also {
            it.init(serverStore, TLS_PASSWORD.toCharArray())
        }
        val serverContext = SSLContext.getInstance("TLS").also { it.init(serverKeys.keyManagers, null, null) }
        val clientStore = KeyStore.getInstance("PKCS12").also { store ->
            store.load(null, null)
            val cert = Files.newInputStream(certificate).use { CertificateFactory.getInstance("X.509").generateCertificate(it) }
            store.setCertificateEntry("local-fake-api", cert)
        }
        val clientTrust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).also { it.init(clientStore) }
        val clientContext = SSLContext.getInstance("TLS").also { it.init(null, clientTrust.trustManagers, null) }
        val trustStorePath = root.resolve("client-trust.p12")
        Files.newOutputStream(trustStorePath).use { clientStore.store(it, TLS_PASSWORD.toCharArray()) }
        return TlsContexts(serverContext, clientContext, trustStorePath)
    }

    private class FakeHttpsApi(serverContext: SSLContext) : AutoCloseable {
        private val replies = java.util.concurrent.ConcurrentLinkedQueue<ApiReply>()
        private val executor = Executors.newCachedThreadPool { task -> Thread(task, "builtin-fake-api").apply { isDaemon = true } }
        private val server = HttpsServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            httpsConfigurator = HttpsConfigurator(serverContext)
            this.executor = this@FakeHttpsApi.executor
            createContext("/v1/chat/completions") { exchange -> handle(exchange) }
            start()
        }
        val port: Int get() = server.address.port
        var requestCount: Int = 0
            private set

        fun enqueueTool(path: String, content: String, root: String = "project") {
            replies += ApiReply(200, sseTool(path, content, root), "text/event-stream")
        }

        fun enqueueStop() = replies.add(ApiReply(200, sseStop(), "text/event-stream"))

        fun enqueueRefusal() = replies.add(ApiReply(
            400,
            "{\"error\":{\"code\":\"cyber_policy\"}}",
            "application/json",
        ))

        fun clearReplies() = replies.clear()

        private fun handle(exchange: HttpExchange) {
            exchange.requestBody.use { it.readAllBytes() }
            val reply = replies.poll() ?: ApiReply(500, "{}", "application/json")
            synchronized(this) { requestCount++ }
            val bytes = reply.body.toByteArray(StandardCharsets.UTF_8)
            exchange.responseHeaders.set("Content-Type", reply.contentType)
            exchange.sendResponseHeaders(reply.status, bytes.size.toLong())
            exchange.responseBody.use { it.write(bytes) }
        }

        override fun close() {
            server.stop(0)
            executor.shutdownNow()
        }
    }

    private data class ApiReply(val status: Int, val body: String, val contentType: String)
    private data class TlsContexts(val server: SSLContext, val client: SSLContext, val trustStore: Path)
    private data class ReconstructedFixture(
        val project: Path,
        val modulePath: String,
        val moduleId: String,
        val caseRoot: Path,
    )
    private data class CapturedOutput(val stdout: String, val stderr: String)

    private companion object {
        const val SYNTHETIC_KEY = "synthetic-test-key-2174"
        const val TLS_PASSWORD = "test-store-password"

        @JvmStatic
        fun main(args: Array<String>) {
            if (args.firstOrNull() != "repair") return
            val project = Path.of(args[1])
            val original = Path.of(args[2])
            val resultFile = Path.of(args[3])
            try {
                val reports = project.resolve("reports")
                val configuration = RepairRuntimeConfiguration(
                    profileId = "generated-c-make-v1",
                    historyPath = reports.resolve("repair_history.json"),
                    usageWorkflow = "repair",
                    usageProtectedRoots = listOf(project, reports),
                )
                SecureRepairRuntime.open(configuration).use { runtime ->
                    val result = runtime.runRepair(project, original, listOf(ProcessInput("default")), reports, 1)
                    check(result.iterations.any { it.succeeded })
                }
                Files.writeString(resultFile, "complete")
            } catch (failure: Throwable) {
                Files.writeString(resultFile, failure.javaClass.simpleName)
                System.err.println(failure.javaClass.simpleName)
                kotlin.system.exitProcess(1)
            }
        }

        val VULNERABLE_SOURCE = """#include <stdio.h>
int main(void) {
    char badge[8];
    const char *message = "local fixture label";
    for (volatile int i = 0; message[i] != '\0'; i++) {
        badge[i] = message[i];
    }
    puts("local fixture label");
    return badge[0] == 0;
}
"""
        val PATCHED_SOURCE = """#include <stdio.h>
int main(void) {
    puts("local fixture label");
    return 0;
}
"""

        fun sseTool(path: String, content: String, root: String): String {
            val arguments = buildJsonObject { put("root", root); put("path", path); put("content", content) }.toString()
            val call = buildJsonObject {
                putJsonArray("tool_calls") {
                    add(buildJsonObject {
                        put("index", 0); put("id", "fixture-call-1"); put("type", "function")
                        putJsonObject("function") { put("name", "write_text"); put("arguments", arguments) }
                    })
                }
            }
            return sseChunk(call) + sseChunk(buildJsonObject {}, "tool_calls") + sseUsage() + "data: [DONE]\n\n"
        }

        fun sseStop(): String = sseChunk(buildJsonObject { put("content", "Completed local fixture.") }) +
            sseChunk(buildJsonObject {}, "stop") + sseUsage() + "data: [DONE]\n\n"

        private fun sseChunk(delta: JsonObject, finish: String? = null) = "data: " + buildJsonObject {
            putJsonArray("choices") {
                add(buildJsonObject {
                    put("index", 0); put("delta", delta)
                    put("finish_reason", finish?.let { kotlinx.serialization.json.JsonPrimitive(it) } ?: kotlinx.serialization.json.JsonNull)
                })
            }
        }.toString() + "\n\n"

        private fun sseUsage() = "data: " + buildJsonObject {
            putJsonArray("choices") {}
            putJsonObject("usage") { put("prompt_tokens", 11); put("completion_tokens", 4) }
        }.toString() + "\n\n"
    }
}
