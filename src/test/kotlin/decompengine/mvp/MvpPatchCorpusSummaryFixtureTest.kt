package decompengine.mvp

import java.nio.file.Path
import kotlin.io.path.createDirectories
import kotlin.io.path.createTempDirectory
import kotlin.io.path.readText
import kotlin.io.path.writeText
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class MvpPatchCorpusSummaryFixtureTest {
    private data class Phase(val name: String, val passed: Boolean)

    @Test
    fun `corpus fixtures match the application writer and runner contract`() {
        val fixtures = mapOf(
            "validated.md" to fullSummary("NON_RELEASE", null, listOf(
                Phase("inspect", true), Phase("reconstruct", true), Phase("compile", true),
                Phase("reproduce", true), Phase("patch", true), Phase("verify", true),
            ), listOf("reconstructed sanitizer build", "CWE-787 reproduction", "patched sanitizer build",
                "sanitizer security validation", "hardened release build", "binary hardening inspection", "behavior validation")),
            "reproduce-failed.md" to fullSummary("FAIL",
                "reproduce: reconstructed program did not reproduce CWE-787: case evidence unavailable", listOf(
                    Phase("inspect", true), Phase("reconstruct", true), Phase("compile", true), Phase("reproduce", false),
                ), listOf("reconstructed sanitizer build")),
            "verify-failed.md" to fullSummary("FAIL", "verify: case validation failed", listOf(
                Phase("inspect", true), Phase("reconstruct", true), Phase("compile", true), Phase("reproduce", true),
                Phase("patch", true), Phase("verify", false),
            ), listOf("reconstructed sanitizer build", "CWE-787 reproduction", "patched sanitizer build")),
            "refused.md" to fullSummary("FAIL", "patch: provider refusal", listOf(
                Phase("inspect", true), Phase("reconstruct", true), Phase("compile", true),
                Phase("reproduce", true), Phase("patch", false),
            ), listOf("reconstructed sanitizer build", "CWE-787 reproduction")),
            "short.md" to shortSummary(),
        )
        val fixtureDirectory = Path.of("src/test/resources/mvp-patch-corpus-summary")
        val writeFixtures = System.getenv("WRITE_MVP_PATCH_CORPUS_FIXTURES") == "true"
        if (writeFixtures) fixtureDirectory.createDirectories()
        val runner = Path.of("scripts/run-c-vul-patch-corpus.py").readText()
        assertTrue(runner.contains("PHASES = (\"inspect\", \"reconstruct\", \"compile\", \"reproduce\", \"patch\", \"verify\")"))
        assertTrue(runner.contains("FAILURE_REASON_PREFIX = \"reconstructed program did not reproduce CWE-\""))
        assertTrue(runner.contains("\"reconstructed sanitizer build\""))
        assertTrue(runner.contains("PATCHED_BUILD = \"patched sanitizer build\""))
        for ((name, text) in fixtures) {
            val path = fixtureDirectory.resolve(name)
            if (writeFixtures) path.writeText(text)
            assertEquals(text, path.readText(), "summary fixture $name differs from the real writer")
        }
    }

    private fun fullSummary(result: String, failure: String?, phases: List<Phase>, checks: List<String>): String {
        val parent = Path.of("build/test-tmp/mvp-patch-corpus-summary").createDirectories()
        val root = createTempDirectory(parent, "writer-")
        val evidence = MvpRunEvidence(emptyMap(), "fixture-harness", "fixture-profile", "a".repeat(64))
        evidence.isolation = "fixture-boundary; networkIsolated=true; credentialsIsolated=true"
        phases.forEach { phase ->
            if (phase.passed) evidence.passPhase(phase.name, "fixture phase completed")
            else evidence.failPhase(phase.name, "fixture phase failed")
        }
        checks.forEach { evidence.check(it, true, "fixture check completed") }
        val missing = root.resolve("missing")
        val summary = root.resolve("SUMMARY.md")
        writeMvpSummary(summary, root, missing, missing, missing, missing, missing, result, failure, evidence)
        return summary.readText()
    }

    private fun shortSummary(): String {
        val evidence = MvpRunEvidence(emptyMap(), "fixture-harness", "fixture-profile", "a".repeat(64))
        evidence.passPhase("compile", "fixture phase completed")
        evidence.failPhase("reproduce", "fixture phase failed")
        evidence.failPhase("verify", "fixture phase failed")
        evidence.check("reconstructed sanitizer build", true, "fixture check completed")
        evidence.check("patched sanitizer build", true, "fixture check completed")
        val artifacts = MvpSummaryArtifact.entries.map { MvpSummaryArtifactFact(it, null, false) }
        return MvpSummaryFacts.capture("unknown", true, false, artifacts, evidence).render(MVP_SUMMARY_FACTS_BYTES)
    }
}
