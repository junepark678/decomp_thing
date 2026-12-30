package decompengine.acp

import decompengine.testing.ChildJvm
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Static controls on the compiled containment classes and on the tests that exercise them. */
class AcpContainmentSurfaceTest {
    @Test
    fun `terminal broker bytecode exposes no launcher boundary or test mode bypass`() {
        val bytecode = javap(AcpTerminalBroker::class.java)
        assertTrue("decompengine.acp.AcpTerminalBroker" in bytecode, bytecode)
        listOf(
            "uncontainedForTesting",
            "withBoundaryForTesting",
            "openWithTestBoundary",
            "TEST_ONLY_UNCONTAINED",
            "AcpProcessSandboxBoundary",
            "AcpTerminalSandboxBoundary",
            "boundaryFactory",
            "launchMode",
        ).forEach { forbidden -> assertFalse(forbidden in bytecode, bytecode) }
        val type = AcpTerminalBroker::class.java
        val callableParameterTypes = type.declaredConstructors.flatMap { it.parameterTypes.toList() } +
            type.declaredMethods.flatMap { it.parameterTypes.toList() }
        assertTrue(callableParameterTypes.isNotEmpty())
        assertTrue(
            callableParameterTypes.none(::isForbiddenExecutionSeamType),
            "$type accepts ${callableParameterTypes.filter(::isForbiddenExecutionSeamType)}",
        )
        assertTrue(type.isSealed)
        assertTrue(type.permittedSubclasses.isNotEmpty())
        assertTrue(type.permittedSubclasses.all { permitted ->
            java.lang.reflect.Modifier.isPrivate(permitted.modifiers)
        })
    }

    @Test
    fun `containment test methods are all discovered by JUnit`() {
        // JUnit skips a test method that returns a value without reporting it. An expression body that ends in
        // a value would silently drop a containment case, so the methods are counted and checked here.
        val counted = testMethods(
            AcpSandboxPolicyTest::class.java,
            AcpTerminalBrokerTest::class.java,
            LinuxBubblewrapBoundaryTest::class.java,
        )
        assertEquals(43, counted.size, counted.joinToString { it.name })
        val checked = counted + testMethods(
            AcpCapturedRepairFilesystemTest::class.java,
            AcpContainmentSurfaceTest::class.java,
            AcpExecutionSchedulerTest::class.java,
            AcpFilesystemBrokerTest::class.java,
            AcpSandboxDocumentContractTest::class.java,
            AcpWorkspaceMountIsolationTest::class.java,
            AuthenticationPreviewFragmentsTest::class.java,
            CandidateValidationMountPolicyTest::class.java,
            LinuxBoundedSessionProcessTest::class.java,
            LinuxFilesystemSyscallsTest::class.java,
            PinnedSystemdBusEndpointTest::class.java,
            WorkspaceChangeSetTest::class.java,
            WorkspaceSnapshotBudgetTest::class.java,
            WorkspaceSnapshotLimitsTest::class.java,
            WorkspaceSnapshotLinkPolicyTest::class.java,
        )
        assertTrue(checked.size > counted.size)
        assertTrue(
            checked.all { it.returnType == Void.TYPE },
            checked.filter { it.returnType != Void.TYPE }.joinToString {
                "${it.declaringClass.simpleName}.${it.name}:${it.returnType.name}"
            },
        )
    }

    private fun testMethods(vararg types: Class<*>): List<java.lang.reflect.Method> = types.flatMap { type ->
        type.declaredMethods.filter { method ->
            method.annotations.any { annotation ->
                annotation.annotationClass.java.name == "org.junit.jupiter.api.Test"
            }
        }.also { methods -> assertTrue(methods.isNotEmpty(), "${type.simpleName} declares no test method") }
    }

    private fun javap(type: Class<*>): String {
        val classPath = Path.of(requireNotNull(type.protectionDomain.codeSource).location.toURI()).toString()
        val process = ProcessBuilder(
            *ChildJvm.toolCommand("javap").toTypedArray(),
            "-p",
            "-classpath",
            classPath,
            type.name,
        ).redirectErrorStream(true).start()
        val exited = process.waitFor(10, TimeUnit.SECONDS)
        if (!exited) {
            process.destroyForcibly()
            process.waitFor(3, TimeUnit.SECONDS)
        }
        val output = process.inputStream.readAllBytes().toString(Charsets.UTF_8)
        assertTrue(exited, "javap timed out")
        assertEquals(0, process.exitValue(), output)
        return output
    }

    private fun isForbiddenExecutionSeamType(type: Class<*>): Boolean =
        listOf("Boundary", "Launcher", "TestMode").any(type.name::contains)
}
