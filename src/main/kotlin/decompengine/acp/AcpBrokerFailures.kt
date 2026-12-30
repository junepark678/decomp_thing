package decompengine.acp

internal class AcpProtocolFailure(message: String) : IllegalStateException(message)
internal class RequestedAcpCancellation(val phase: String) : RuntimeException("ACP execution cancelled during $phase")
