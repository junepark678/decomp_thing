package decompengine.project

import decompengine.acp.PermissionOptionKind
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/**
 * Pins the permission option spellings the reader of retained ACP receipts accepts and refuses.
 * The frozen receipt was written while the ACP SDK supplied the option kinds (#2189). The SDK is
 * gone; the case that compared with its enum now compares with the copy the test-side receipt
 * writer keeps, which has the SDK's constants in the SDK's order.
 */
class AcpReceiptPermissionOptionSpellingTest {
    private val frozen: ByteArray = requireNotNull(
        javaClass.classLoader.getResourceAsStream(AcpPermissionAuditReceiptFixture.RESOURCE),
    ) { "frozen permission audit receipt is missing" }.use { it.readBytes() }

    private fun read(bytes: ByteArray): VerifiedAcpExecutionReceiptDocument = verifyAcpExecutionReceiptDocument(
        bytes,
        AcpPermissionAuditReceiptFixture.EVIDENCE_KIND,
        AcpPermissionAuditReceiptFixture.TASK_FIELD,
        AcpPermissionAuditReceiptFixture.TASK_ID,
    )

    private fun recordedKinds(bytes: ByteArray): List<String?> =
        Json.parseToJsonElement(bytes.decodeToString()).jsonObject.getValue("policyAudits").jsonObject
            .getValue("permission").jsonObject.getValue("records").jsonArray.map { record ->
                record.jsonObject.getValue("selectedKind").let { if (it is JsonNull) null else it.jsonPrimitive.contentOrNull }
            }

    @Test
    fun `reader accepts the frozen receipt with every option kind and an unselected record`() {
        assertEquals(ACCEPTED + listOf(null), recordedKinds(frozen))

        val verified = read(frozen)

        assertTrue(verified.releaseComplete)
        assertEquals("returned-completed", verified.terminalOutcome)
    }

    @Test
    fun `accepted spellings are exactly the option kinds the kept ACP receipt writer can record`() {
        val writerKinds = PermissionOptionKind.entries.map { it.name.lowercase().replace('_', '-') }

        assertEquals(ACCEPTED, writerKinds)
    }

    @Test
    fun `reader accepts each accepted spelling in every record position`() {
        val text = frozen.decodeToString()
        for (from in ACCEPTED) {
            for (to in ACCEPTED) {
                val changed = text.replaceKind(from, to)
                assertTrue(read(changed.toByteArray()).releaseComplete, "$from -> $to")
            }
        }
    }

    @Test
    fun `reader refuses every other spelling of an option kind`() {
        val text = frozen.decodeToString()
        val refused = listOf(
            // The JSON-RPC wire spelling and the enum constant names were never written to a receipt.
            "allow_once", "allow_always", "reject_once", "reject_always",
            "ALLOW_ONCE", "ALLOW_ALWAYS", "REJECT_ONCE", "REJECT_ALWAYS",
            "ALLOW-ONCE", "Allow-Once", "allowOnce", "allowonce",
            "allow", "reject", "once", "always", "allow-never", "deny-once", "cancelled",
            "allow-once ", " allow-once", "allow-once\n", "allow--once", "",
        )
        for (from in ACCEPTED) {
            for (to in refused) {
                val changed = text.replaceKind(from, to)
                val failure = assertFailsWith<IllegalArgumentException>("$from -> ${JsonPrimitive(to)}") {
                    read(changed.toByteArray())
                }
                assertEquals("ACP permission option kind is invalid", failure.message, "$from -> ${JsonPrimitive(to)}")
            }
        }
        // A kind that is not a JSON string is refused before the vocabulary is consulted.
        for (literal in listOf("true", "1", "[\"allow-once\"]", "{\"kind\":\"allow-once\"}")) {
            val changed = text.replaceFirst("\"selectedKind\":\"allow-once\"", "\"selectedKind\":$literal")
            assertNotEquals(text, changed)
            assertFailsWith<IllegalArgumentException>(literal) { read(changed.toByteArray()) }
        }
    }

    @Test
    fun `frozen receipt is the writer's exact output for the recorded inputs`() {
        assertContentEquals(frozen, AcpPermissionAuditReceiptFixture.render().toByteArray())
    }

    private fun String.replaceKind(from: String, to: String): String {
        val before = "\"selectedKind\":\"$from\""
        val changed = replaceFirst(before, "\"selectedKind\":${JsonPrimitive(to)}")
        if (from != to) assertNotEquals(this, changed, "frozen receipt does not record $from")
        return changed
    }

    private companion object {
        val ACCEPTED = listOf("allow-once", "allow-always", "reject-once", "reject-always")
    }
}
