# decomp_engine

LLM-assisted binary-to-C reconstruction tooling for Linux x86-64 ELF binaries.

## Built-in model route

The application has one model route. Set `BASE_URL` to an HTTPS API base, `MODEL` to the model identifier, and `API_KEY_FILE` to an absolute private regular file owned by the current user with no group or other permissions. `API_KEY` is rejected. Optional `REASONING_EFFORT` accepts `low`, `medium`, `high`, `xhigh`, or `max`.
The route allows 10 minutes per request, 10 minutes between stream events, 20 minutes overall, and up to 128,000 output tokens,
subject to the selected workflow's stricter limits.

```bash
export BASE_URL=https://api.example.invalid/v1
export MODEL=your-model
export API_KEY_FILE=/absolute/private/path/model-api-key
./gradlew installDist
build/install/llm_bin_patch/bin/llm_bin_patch doctor --output ./output
```

Doctor reports the selected model, configured limits, and usage-recording status without sending a model request. `API_USER_LABEL` enables private JSONL usage recording; `API_RUN_ID` is optional. `doctor --tools-only` stays agent-free and does not read model settings. `--harness`, `ACP_HARNESS`, and `ACP_CONFIG_FILE` are obsolete and stop with a fixed message that does not show their values.

Doctor's `--profile generated-c-make-v1|generated-c-ninja-v1` selects compiler and build-tool diagnostics. The default Make profile probes its configured `cc`; see [profile-selected diagnostics](docs/profiled-doctor-diagnostics.md) for API use and verification limits.

### Docker

Compose provides one application service and one separate runner. The application gets network access to the configured model API and reads its key from the mounted `API_KEY_FILE`. The runner has no network, receives no model credentials, mounts input and output read-only, and has only a narrow writable request volume. Both services keep read-only roots, dropped capabilities, `no-new-privileges`, and memory-only `/tmp`.

Copy `.env.example` to a private `.env`, fill in the built-in model settings and key-file path, then run `docker compose run --rm llm-bin-patch doctor --output /output`. The application service mounts the key file read-only at `/run/decomp-engine/api-key`; the private host path is never passed through as an application setting.

## Ten vulnerability cases

The patch command also accepts `--case 01` through `--case 10` (or the matching
`CWE-...` identifier) for the pinned C vulnerability corpus. The default remains
CWE-787. For example, `llm_bin_patch patch binary_10 --output output --case 10`
uses a literal-message repair contract and a harmless command-interpretation
probe. Other cases use the appropriate ASan, UBSan, leak, or compiler diagnostic
checks, with explicit safe behavior where the original execution is undefined.
Clang and LLVM source-mapping tools are required for the supplemental checks;
unsupported tools or isolation boundaries fail validation. Approval and
complete release evidence are still required.

See [the ten-case qualification contracts](docs/c-vul-qualification.md) for
expected outcomes and limitations. Authored-reference and workflow control tests
do not establish live model reconstruction quality or all-input equivalence.

## Browser GUI

Building the application now also builds its embedded Preact UI. Use the pinned
Node/npm toolchain in [frontend/README.md](frontend/README.md), or pass
`-PfrontendNodeHome=/absolute/path/to/node-v24.20.0-linux-x64` to Gradle. Node is
not needed to run the installed application.

Start the local workbench and open `http://127.0.0.1:8000`:

```bash
./gradlew installDist
build/install/llm_bin_patch/bin/llm_bin_patch web
```

On supported Linux hosts, `installDist` also builds and verifies the sandbox gate helper at
`build/install/llm_bin_patch/libexec/decomp-acp-gate-helper`, with its content digest beside it. A static libc-capable
`/usr/bin/cc` is required; use `-PacpGateHelperCompiler=/absolute/path/to/cc` only when provisioning an explicit
alternative compiler. Containment deployment guidance is in [docs/containment.md](docs/containment.md#production-gate-helper-artifact).

The GUI provides persistent ELF uploads, recent-job navigation, metadata inspection, background automatic exploration, archival source-tree reconstruction, live status refresh, source browsing, coverage and confidence evidence, repair history, and verified archive downloads. Uploaded binaries are only executed after selecting **Start automatic exploration**, using the same mandatory sandbox as the CLI. Job data defaults to `.decomp_engine/jobs`; change it with `--data-dir`.

For a non-Docker angr installation, set `ANGR_PYTHON` to the Python executable that can import angr before starting the GUI.

An embedded SPA preview is available with `web --ui spa`. It uploads binaries and browses jobs, attempts and runtime
status, but does not yet start workflows; the default remains the existing workbench. Choose a `--data-dir` whose
absolute path has no dot-prefixed component: bundled Ghidra rejects such project paths, including the default
`.decomp_engine/jobs` ([#1785](https://github.com/minsago-elite/decomp_thing/issues/1785)). See the
[workbench user guide](docs/workbench-user-guide.md) for launch, sessions, the end-to-end legacy walkthrough, data,
support information and Git, and [packaging and preview usage](docs/web-packaging.md) for building it.

Ghidra 12.1.3 is a hash-locked, bundled dependency. `installDist`, ZIP/TAR distributions and Docker include its Java libraries, processor data, native decompiler and licenses. An application-owned JVM worker links directly to the Ghidra APIs; no separate Ghidra installation, `GHIDRA_HOME`, or runtime download is used. The first build downloads the pinned 569 MB archive into the Gradle cache. See [bundled Ghidra](docs/bundled-ghidra.md) for offline builds and verification.

## Archival source-tree reconstruction

Generate a buildable multi-file project and deterministic ZIP bundle with Ghidra evidence and optional bounded LLM reconstruction:

```bash
export BASE_URL=https://example.invalid/v1
export MODEL=your-model
export API_KEY_FILE=/absolute/private/path/model-api-key
llm_bin_patch reconstruct ./input/program --output ./output/program-source
```

Functions are assigned to deterministic modules before any LLM request. Each request may replace only its planned C file and is bounded by `--max-context-chars`. A module is accepted only when every owned function has attributable provenance and a non-placeholder definition using portable types. Failed, partial, and oversized results remain explicitly unresolved.

Pass `--evidence-only` to build a diagnostic inventory while retaining the complete recovered model and module ownership in the archive. Raw type names, prototypes, and initializer displays remain evidence rather than guessed C declarations. The diagnostic executable reports unresolved implementations and does not invoke a recovered entry point. A successful build does not accept implementations or establish recovered ABI or behavior.

For web reconstruction, set `WEB_RECONSTRUCTION_MODE=evidence-only` to select the same diagnostic policy.

The output includes `source-tree/` for normal editing, `source-tree.zip` for archival, and `reconstruction.json` for automation. The tree contains shared types, module headers and implementations, a parallel incremental Makefile, the whole-program recovery model, module ownership plan, unresolved entities, per-module prompt budget, prompt hash, acceptance decision, source hash, confidence limitations, tool versions, and build logs. Checkpoints are reused only when their recorded source hash still matches, so an interrupted run preserves accepted module bytes. `ARCHIVE_MANIFEST.sha256` verifies the archive payload.

When the same output directory is used with another input binary, its analysis, source tree, archive, progress snapshot, run history, and compiler feedback are preserved under `input-cache/<input-sha256>/` and restored when that input is selected again. Existing output is migrated without replacing its input-bound checkpoints. Full run histories are bounded, redacted observations tied to the analyzed input and profile; they do not grant acceptance authority. Inspect them without rerunning a workflow:

```bash
llm_bin_patch runs list ./output/program-source
llm_bin_patch runs replay ./output/program-source [run-id]
llm_bin_patch runs follow ./output/program-source [run-id]
```

## Development

`./gradlew` keeps Gradle, in-process Kotlin compiler and native compiler temporary
files under `.gradle/tmp` instead of `/tmp`; see
[docs/ci.md](docs/ci.md#build-tool-temporary-files). `./gradlew` requires `JAVA_HOME`
(or `java` on `PATH`) to be Java 21.

The required LLVM lanes validate the checked source/build/artifact manifest and
recompute both complete ELF files plus their exact twin-equivalence commitments
through the Kotlin/JVM `verifyLlvmOracleArtifacts` gate. The fixed command takes
no arguments and reads only an absolute `LLVM_ORACLE_ARTIFACT_ROOT` containing
the authenticated release layout:

```bash
LLVM_ORACLE_ARTIFACT_ROOT=/absolute/path/to/llvm-oracle-release \
  ./gradlew --no-daemon verifyLlvmOracleArtifacts
```

This gate authenticates one manifest boundary; it does not build LLVM, validate
a fresh container identity, generate downstream truth, score a reconstruction,
or authorize a Kotlin-only release by itself. The retained Python LLVM manifest
verifier is non-authoritative migration compatibility.

The required LLVM lane now regenerates the historical LLVM function-recovery
oracle v1 bytes through the bounded Kotlin/JVM
`generateLlvmFunctionRecoveryOracle` task. It accepts only the raw manifest,
reviewed exclusions, artifact root, and an absent output path, and the checked
rich/stripped pair has exact byte parity with the frozen oracle. The retained
Python entrypoint is non-authoritative differential/unit compatibility and its
output does not feed the required workflow or a Kotlin-only release. See
[docs/llvm-function-oracle-kotlin-generation.md](docs/llvm-function-oracle-kotlin-generation.md).

The required LLVM push/pull-request lane admits the checked Clang behavior
corpus, its complete 48-case report, and the 16-case diagnostic ownership
matrix through the Kotlin/JVM `verifyLlvmBehaviorReferenceEvidence` gate. That
gate also binds the behavior executable to the manifest's stripped artifact;
it exposes only authenticated immutable reference identities. It does not run
Clang, replay the historical sandbox, compare a reconstruction, score behavior,
or authorize a release. The retained Python offline checker is a compatibility
cross-check and is not authority for this admission.

Initialize the pinned vulnerability fixture after cloning:

```bash
git submodule update --init --recursive
```

Run the full local CI suite:

```bash
scripts/ci.sh
```

Run the opt-in real-Ghidra adapter tests using the bundle built by Gradle:

```bash
RUN_REAL_GHIDRA=true RUN_REAL_GHIDRA_CALL_SITES=true ./gradlew test \
  --tests 'decompengine.mvp.GhidraDecompilerTest' \
  --tests 'decompengine.project.GhidraProgramModelExporterTest' \
  --tests 'decompengine.project.RecoveredCallSitesTest'
```

This executes the Kotlin/JVM test suite. Project planning and progress are tracked in [GitHub milestones](https://github.com/minsago-elite/decomp_thing/milestones) and [issues](https://github.com/minsago-elite/decomp_thing/issues). `ROADMAP.md` is deprecated and retained only as a migration pointer.

Trace-guided repair iterates over compile and behavior failures while retaining every regression input in `repair_history.json`:

```bash
llm_bin_patch repair ./original ./generated-project --max-iterations 5 --explore
```

Inspect durable repair history after reconnecting without starting another repair:

```bash
llm_bin_patch repair-history ./generated-project
```

This read-only command distinguishes published, provisional and fully accepted
recorded revisions, restoration failure/recovery and unavailable history. It
withholds prompts, source bodies and peer text. Each page contains at most 20
finalized attempts and runs, plus a pending attempt on the latest page. Older and
newer navigation prints the options to reuse with the same project directory:

```bash
llm_bin_patch repair-history ./generated-project --page 2 --graph <recorded-graph-sha256>
llm_bin_patch repair-history ./generated-project --case-page 2 --graph <recorded-graph-sha256>
```

Continued pages require the graph identity printed by the first read and refuse a
changed history. Case pages expose at most 20 public references per attempt, bound
to that attempt's retained corpus; private case IDs, arguments and stdin stay
withheld. The default legacy web history provides equivalent bounded navigation
and checked evidence links. Recorded metadata does not revalidate current source
or execution, and the CLI does not independently read or verify receipt contents.

With `--explore`, all automatically generated L4 inputs become persisted L3 regression cases and are re-run after every repair attempt.

Automatic exploration combines bounded symbolic argv/stdin execution, static string hints, and mutations. It writes generated cases, observed output signatures, exploration diagnostics, and an evidence-bounded confidence score to `exploration.json`:

```bash
llm_bin_patch explore ./binary --reports ./reports
```

See [docs/ci.md](docs/ci.md) for CI/CD requirements, GitHub Actions usage, and downstream validation guidance.
