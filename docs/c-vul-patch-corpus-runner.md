# C vulnerability patch corpus

Put the pinned inputs in a directory as `binary_01` through `binary_10`, then run the installed application:

```sh
python3 scripts/run-c-vul-patch-corpus.py --input-dir build/c-vul-input
```

Use `--programs 01 02`, `--repeats N`, or `--output-dir build/c-vul-patch-corpus` to select work. The report has one row for each of ten programs and each repeat. `not run` means it was not selected, its input was missing, or the runner had not reached it. Resume skips terminal rows and keeps every attempt.

Each attempt reads only the application’s `summary/result.json`. `validated` means the process exited successfully, all six phases and required checks passed, isolation was recorded, and the weakness was `seen` before and `not-seen` after. `failed` means a check failed or the evidence contradicted the process. `refused` records an explicit refusal. `interrupted` means a signal stopped an attempt. `not run` has no attempt yet.

`seen` means the case-specific weakness was observed. `not-seen` before patch means the recovered program ended cleanly without the finding; it does not say why the finding was absent. A timeout, runtime error, sandbox failure, or other nonzero exit is `undetermined`. After patch, `not-seen` requires the sanitizer security check to pass; matching the original finding is `seen`.

Sanitizer cases use the case-specific sanitizer matcher. Compiler-diagnostic cases use the matching compiler diagnostic; a clean diagnostic run is `not-seen`. For command injection, the safe literal output is `not-seen`, while the canary output is `seen` after patch or `undetermined` before patch if reproduction did not pass.

Inputs are copied into a private output subfolder and checked before each launch. A changed copy, or an input that no longer matches its copy, stops the run. Resume also checks a salted configuration fingerprint for the harness settings, timeout, launcher, and installed JARs. The report names the model from the usage record; it stores no address, key path, label or other setting. Usage totals include every attempt; interrupted attempt tokens are shown separately. Unknown token counts are reported separately from known totals.

The runner locks its output folder and terminates the child process group after completion, timeout, or interruption. Its output and errors contain no provider settings or application output. The offline check uses a fake installed CLI:

```sh
python3 scripts/test-run-c-vul-patch-corpus.py
```
