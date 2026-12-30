package decompengine.acp

import kotlinx.coroutines.CopyableThrowable
import kotlinx.coroutines.ExperimentalCoroutinesApi

/**
 * A refusal a broker reports on purpose: the request was denied, cancelled or failed safely, and
 * [message] is fixed text that is safe to show. Every other throwable from a broker is a defect or
 * a coroutine cancellation and must not be reported as a refusal.
 *
 * The copy made for coroutine stack-trace recovery keeps the type and message and holds the
 * original as a suppressed exception, so a caller on another dispatcher still catches this type.
 */
@OptIn(ExperimentalCoroutinesApi::class)
internal class AcpExpectedError(message: String) : Exception(message), CopyableThrowable<AcpExpectedError> {
    override fun createCopy(): AcpExpectedError =
        AcpExpectedError(message ?: "").also { it.addSuppressed(this) }
}
