package decompengine.acp

import decompengine.doctor.DoctorDiagnostics
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/** The fragment filter that Doctor applies to every displayed name and detail. */
class AuthenticationPreviewFragmentsTest {
    @Test
    fun `a private fragment is withheld exactly when it holds one aligned eight unit block`() {
        val secret = "0123456789abcdefghijklmnopqrstuvwxyzABCD"
        val fragments = AuthenticationPreviewFragments(listOf(secret))
        var withheld = 0
        var retained = 0
        for (length in 1..secret.length) {
            for (start in 0..secret.length - length) {
                val fragment = secret.substring(start, start + length)
                // The index holds the blocks at offsets 0, 8, 16, ... of the private value.
                val holdsBlock = (0..secret.length - 8 step 8).any { it >= start && it + 8 <= start + length }
                for (padding in 0..8) {
                    val preview = "x".repeat(padding) + " " + fragment + " tail"
                    assertEquals(if (holdsBlock) "" else preview, fragments.conceal(preview), "start=$start length=$length")
                }
                if (holdsBlock) withheld++ else retained++
            }
        }
        // Every fragment of fifteen or more units is withheld wherever it starts. That is the guarantee.
        for (length in 15..secret.length) {
            for (start in 0..secret.length - length) {
                assertEquals("", fragments.conceal("Name " + secret.substring(start, start + length)), "start=$start length=$length")
            }
        }
        // Fourteen units is not enough at every start, so the bound of fifteen is exact.
        assertEquals("Name " + secret.substring(1, 15), fragments.conceal("Name " + secret.substring(1, 15)))
        assertEquals("", fragments.conceal("Name " + secret.substring(0, 14)))
        assertEquals(449, withheld)
        assertEquals(371, retained)
    }

    @Test
    fun `control format and combining characters are removed before matching on both sides`() {
        val secret = "private-credential-fixture"
        val invisible = listOf('\u0000', '\u0001', '\r', '\u007f', '​', '⁠', '́', '⃝')
        val plain = AuthenticationPreviewFragments(listOf(secret))
        for (character in invisible) {
            for (position in 1 until secret.length) {
                val split = secret.take(position) + character + secret.drop(position)
                // A preview cannot hide the value behind an invisible character.
                assertEquals("", plain.conceal("Name $split"), "U+%04X at $position".format(character.code))
                // A private value that itself contains one still matches the plain text.
                assertEquals(
                    "",
                    AuthenticationPreviewFragments(listOf(split)).conceal("Name $secret"),
                    "private U+%04X at $position".format(character.code),
                )
            }
            val everyUnit = secret.toList().joinToString(character.toString())
            assertEquals("", plain.conceal(everyUnit), "U+%04X between all units".format(character.code))
        }
        // Text that only shares invisible characters with nothing private is returned unchanged, not normalized.
        val unrelated = "Public\u0001 login​ name"
        assertEquals(unrelated, plain.conceal(unrelated))
    }

    @Test
    fun `unrelated text is retained at the full private value budget and the budget is enforced`() {
        val values = List(4096) { it.toString().padStart(256, 'x') }
        assertEquals(1024 * 1024, values.sumOf { it.length })
        val fragments = AuthenticationPreviewFragments(values)
        assertEquals("Public login", fragments.conceal("Public login"))
        assertEquals("Use your account", fragments.conceal("Use your account"))
        val longUnrelated = "Use your account. ".repeat(4096)
        assertEquals(longUnrelated, fragments.conceal(longUnrelated))
        // The index is live at that size: the last value's final block is still found.
        assertEquals("", fragments.conceal("Name " + values.last().takeLast(8)))
        assertEquals("", fragments.conceal("xxxxxxxx"))

        val tooMany = assertFailsWith<IllegalArgumentException> { AuthenticationPreviewFragments(values + "y") }
        assertEquals("authentication preview private values exceed the configured limit", tooMany.message)
        val tooLong = assertFailsWith<IllegalArgumentException> {
            AuthenticationPreviewFragments(values.dropLast(1) + (values.last() + "y"))
        }
        assertEquals("authentication preview private values exceed the configured limit", tooLong.message)
        assertFailsWith<IllegalArgumentException> { AuthenticationPreviewFragments(List(4097) { "" }) }
    }

    @Test
    fun `values without a complete block index nothing and leave every preview unchanged`() {
        for (values in listOf(emptyList(), listOf(""), listOf("   ", "\t"), listOf("short"), listOf("seven77", "1234567"))) {
            val fragments = AuthenticationPreviewFragments(values)
            for (preview in listOf("", "short", "Name seven77 and 1234567", "x".repeat(4096))) {
                assertEquals(preview, fragments.conceal(preview), values.toString())
            }
        }
        // Duplicates and blank entries do not change what is indexed.
        val secret = "0123456789abcdef"
        val fragments = AuthenticationPreviewFragments(listOf(secret, "", secret, "  "))
        assertEquals("", fragments.conceal("id-01234567"))
        assertEquals("", fragments.conceal("id-89abcdef"))
        assertEquals("id-12345678", fragments.conceal("id-12345678"))
    }

    @Test
    fun `Doctor previews pass through the same filter`() {
        val secret = "0123456789abcdefghijklmnopqrstuv"
        val diagnostics = DoctorDiagnostics(listOf(secret))
        for (start in 0..secret.length - 15) {
            assertEquals("", diagnostics.preview("public " + secret.substring(start, start + 15)), "start=$start")
        }
        assertEquals("", diagnostics.preview("public " + secret.take(10) + '​' + secret.drop(10).take(10)))
        assertEquals("public unrelated detail", diagnostics.preview("public unrelated detail"))
    }
}
