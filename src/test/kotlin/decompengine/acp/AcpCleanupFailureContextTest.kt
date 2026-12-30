package decompengine.acp

import kotlin.test.*

/** Pure string controls live outside the fixed native-suite method census. */
class AcpCleanupFailureContextTest {
    @Test
    fun `missing mutation hook context retains only owned bounded failure facts`() {
        val privateText = "PRIVATE-LAUNCH-CONTEXT /private/source/path"
        val phaseType = Class.forName("decompengine.acp.RuntimePrivateControlScope\$MountEventPhase")
        val outcomeType = Class.forName("decompengine.acp.RuntimePrivateControlScope\$MountEventOutcome")
        val diagnosticType = Class.forName("decompengine.acp.RuntimePrivateControlScope\$MountEventDiagnostic")
        val phase = phaseType.enumConstants.single { (it as Enum<*>).name == "CHECKPOINT" }
        val outcome = outcomeType.enumConstants.single { (it as Enum<*>).name == "EVENT" }
        val diagnostic = diagnosticType.getDeclaredConstructor(phaseType, outcomeType,
            Int::class.javaObjectType, Int::class.javaObjectType, Int::class.javaObjectType)
            .apply { isAccessible = true }.newInstance(phase, outcome, 1, 10, null) as Throwable
        val timing = "mount-timing-v1 clock=System.nanoTime origin=unspecified createdNs=-10 " +
            "admittedNs=NA lastCleanNs=NA firstObservedNs=-1 cleanPolls=0"
        diagnostic.javaClass.getDeclaredField("timingContext").apply { isAccessible = true }.set(diagnostic, timing)
        val witness = "mount-event-v1 phase=CHECKPOINT generation=NOT_EVALUATED outcome=EVENT rc=1 revents=10 errno=NA"
        val failure = java.io.IOException(privateText, diagnostic)
        val context = targetMutationFailureContext(failure)
        assertEquals("ACP_TARGET_MUTATION_V1 hook=NOT_OBSERVED site=SANDBOX_LAUNCH;chain=complete;" +
            "causes=[io -> $witness;$timing]", context)
        assertSame(diagnostic, failure.cause)
        assertTrue(failure.suppressed.isEmpty())
        assertTrue(context.length <= 1100)
        assertFalse(privateText in context)

        // An exception subclass outside the closed set is never asked for its message or cause.
        var messageReads = 0
        var causeReads = 0
        val foreign = object : java.io.IOException() {
            override val message: String get() { messageReads++; error(privateText) }
            override val cause: Throwable get() { causeReads++; return diagnostic }
        }
        assertEquals("ACP_TARGET_MUTATION_V1 hook=NOT_OBSERVED $TERMINAL_FAILURE_CONTEXT_UNAVAILABLE",
            targetMutationFailureContext(foreign))
        assertEquals(0, messageReads)
        assertEquals(0, causeReads)

        // Witness text in a message and a witness in the suppressed list are not a captured cause.
        val forged = java.io.IOException(diagnostic.message)
        forged.addSuppressed(diagnostic)
        assertEquals("ACP_TARGET_MUTATION_V1 hook=NOT_OBSERVED site=SANDBOX_LAUNCH;chain=complete;causes=[io]",
            targetMutationFailureContext(forged))

        val first = java.io.IOException(privateText)
        val second = IllegalStateException(privateText)
        first.initCause(second); second.initCause(first)
        val cycle = targetMutationFailureContext(first)
        assertEquals("ACP_TARGET_MUTATION_V1 hook=NOT_OBSERVED site=SANDBOX_LAUNCH;chain=cycle;" +
            "causes=[io -> illegal-state]", cycle)
        assertFalse(privateText in cycle)
    }
}

/** Failure-only projection for an assertion message: it supplies no receipt or execution authority. */
internal fun targetMutationFailureContext(failure: java.io.IOException): String =
    "ACP_TARGET_MUTATION_V1 hook=NOT_OBSERVED " +
        (captureTerminalLaunchFailure(AcpTerminalFailureSite.SANDBOX_LAUNCH, failure)?.text
            ?: TERMINAL_FAILURE_CONTEXT_UNAVAILABLE)
