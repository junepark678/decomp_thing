# MVP Patch Summary

- Result: NON_RELEASE
- Failure phase and reason: none
- Approval decision: approved interactively
- Execution isolation: deterministic test boundary; networkIsolated=true; credentialsIsolated=true
- Agent harness: `agent-harness-v1:legacy-openai:contract-1:acp-none:sdk-none:implementation-legacy-openai-compatible:configuration-none:deprecated`
- Reconstruction profile: `generated-c-make-v1` (`a448a139a09f28ad9f2e08bfcebcb9d85765a0a557ebb11db6d7634bc145f28f`)
- Verified final binary: `not published`

## Executed Phases

| Phase | Status | Evidence |
|---|---|---|
| inspect | PASS | ELF metadata inspected and default behavior retained |
| reconstruct | PASS | Ghidra export converted to standalone decompile/decompiled.c |
| compile | PASS | reconstructed source compiled with sanitizers |
| reproduce | PASS | CWE-787 reproduced using AddressSanitizer overflow WRITE |
| patch | PASS | non-empty source diff approved and retained at evidence/approved.patch |
| verify | PASS | all sanitizer, hardening, security, and behavior checks passed |

## Artifact Hashes

| Artifact | Path | SHA-256 |
|---|---|---|
| Input ELF | `../original` | `e26f9c99902318535e7345cb8a8f64363095faa8ec1044366086582a47401d13` |
| Raw Ghidra export | `.work/ghidra_decompiled.c` | `904e2a44e95d394e7f53037709a85665d75790d5002f672b2942d576a793e56b` |
| Reconstructed C | `decompile/decompiled.c` | `af65f8fd3eec5a8d30f80b74119f6cf6c47ab574c45148bc6a1473f1ae46fdaf` |
| Approved patch | `evidence/approved.patch` | `dc3225eadd2cd87f0cf261dcda3c8041905c4ff4d15ddb8a35cc13d5ef06431f` |
| Patched C | `patched_c/patched.c` | `b31da58a55c46f81b0bf04400b184325bc93b3b53585de4060b29d82f0c0dc52` |
| Patched binary | unavailable | unavailable |
| Sanitizer finding | `evidence/cwe-787-sanitizer.txt` | `04129a84a10adfe2f375b82e89dbd54f60dc91a8fa4a97e3daceb2b3b4ca69df` |
| Reconstruction request | `evidence/reconstruction-request.md` | `350ea8621a38f41417d49bb4ecbb8b71655046d0211fc9141be0842ee189afcc` |
| Reconstruction response | `evidence/reconstruction-response.md` | `e896bf035d008945d8417181b5f5f1d7e78ee6c5315e3fd600dd9b2244ed6d08` |
| Reconstruction agent execution | unavailable | unavailable |
| Reconstruction agent assessment | unavailable | unavailable |
| Patch request | `evidence/patch-request.md` | `65917768eb055109ff96310eb084d4536c62c032ab3a6093c2cbc170ea7ae4d0` |
| Patch response | `evidence/patch-response.md` | `3ad727ce8f591277e5fcb38b608855dea677289f2d6e3be38949a728901ecca4` |
| Patch agent execution | unavailable | unavailable |
| Patch agent assessment | unavailable | unavailable |

## CWE-787 Evidence and Source Mapping

AddressSanitizer overflow WRITE mapped the selected weakness to `decompiled.c:6:14` in `decompile/decompiled.c`. Selected bounded case: 01; evidence method: AddressSanitizer overflow WRITE. Exact retained output: `evidence/cwe-787-sanitizer.txt`.

## Approved Source Change

bounded compatibility patch

```diff
--- [REDACTED]/build/archive-compat-gen/mvp/output/decompile/decompiled.c	2026-12-30 06:52:12.813429111 +0900
+++ [REDACTED]/build/archive-compat-gen/mvp/output/patched_c/patched.c	2026-12-30 06:52:12.906764549 +0900
@@ -1,10 +1,5 @@
 #include <stdio.h>
 int main(void) {
-    char badge[8];
-    const char *message = "[03] Alexandria Stone";
-    for (volatile int i = 0; message[i] != '\0'; i++) {
-        badge[i] = message[i];
-    }
     puts("[03] Alexandria Stone");
-    return badge[0] == 0;
+    return 0;
 }
```

## Build and Validation Results

| Check | Status | Evidence |
|---|---|---|
| original behavior observation | PASS | exit=0, stdoutBytes=22 |
| meaningful standalone reconstruction | PASS | source has main, control/data behavior, and no generic placeholder shape |
| reconstructed sanitizer build | PASS | compiled with case-specific instrumentation; AddressSanitizer overflow WRITE |
| CWE-787 reproduction | PASS | CWE-787: AddressSanitizer overflow WRITE; exit=1 |
| source patch approval | PASS | approved interactively |
| patched sanitizer build | PASS | compiled with -Werror and case-specific instrumentation |
| sanitizer security validation | PASS | CWE-787 repaired contract and case-specific security regression passed |
| hardened release build | PASS | compiled with FORTIFY_SOURCE=2, stack protector, PIE, RELRO, and immediate binding |
| binary hardening inspection | PASS | ELF is PIE with GNU_RELRO and immediate binding |
| behavior validation | PASS | exit code and stdout satisfy the selected repaired behavior contract |

## Output Paths

- Reconstructed source: `decompile/decompiled.c`
- Patched source: `patched_c/patched.c`
- Patched binary: `not published`
- Logs: `logs/`
- Retained evidence: `evidence/`

## Residual Risks

Validation covers only the selected pinned corpus case, retained case-specific evidence and explicit safe behavior contract; compiler diagnostics are diagnostic-level evidence and behavioral probes do not prove all-input security; it does not prove correctness for unobserved inputs. Decompiled names and source structure may differ from the original source. A final binary is published only after case-specific evidence, hardening, security, and behavior checks pass. Authored fixture controls do not qualify live reconstruction or ACP interoperability.
