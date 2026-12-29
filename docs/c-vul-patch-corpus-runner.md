# C vulnerability patch corpus

Put the pinned inputs in a directory as `binary_01` through `binary_10`, then run the installed application:

```sh
python3 scripts/run-c-vul-patch-corpus.py --input-dir build/c-vul-input
```

Use `--programs 01 02`, `--repeats N`, or `--output-dir build/c-vul-patch-corpus` to select work. The report has one row for each of ten programs and each repeat. `not run` means it was not selected, its input was missing, or the runner had not reached it. Resume skips finished rows and keeps every attempt. It reads the evidence of the finished rows again, so keep the case folders.

Each attempt reads only the application’s `summary/result.json`. `validated` means the process exited successfully, all six phases and required checks passed, isolation was recorded, and the weakness was `seen` before and `not-seen` after. `failed` means a check failed or the evidence contradicted the process. `refused` records an explicit refusal. `interrupted` means a signal stopped an attempt. `not run` has no attempt yet.

`seen` means the case-specific weakness was observed. `not-seen` before patch means the recovered program ended cleanly without the finding; it does not say why the finding was absent. A timeout, runtime error, sandbox failure, or other nonzero exit is `undetermined`. After patch, `not-seen` requires the sanitizer security check to pass; a matching finding there or in the release build is `seen`. An original that did not start, timed out or was killed stops the run at `inspect`.

Sanitizer cases use the case-specific sanitizer matcher. Compiler-diagnostic cases use the matching compiler diagnostic; a clean diagnostic run is `not-seen`. For command injection, the safe literal output is `not-seen`, while the canary output is `seen` after patch or `undetermined` before patch if reproduction did not pass.

Inputs are copied into a private output subfolder and checked before each launch. A changed copy, or an input that no longer matches its copy, stops the run. The runner uses the built-in route. Resume also checks a salted fingerprint of its settings, the timeout, the launcher, and the installed JARs. The report stores no setting, not even the model name. Usage totals include every attempt; interrupted attempt tokens are shown separately. Unknown token counts are reported separately from known totals.

The runner locks its output folder and terminates the child process group after completion, timeout, or interruption. If the runner itself is killed, the application keeps the lock, so a resume has to wait until it ends. Its output and errors contain no provider settings or application output. The offline check uses a fake installed CLI:

```sh
python3 scripts/test-run-c-vul-patch-corpus.py
```
