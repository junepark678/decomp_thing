# c-vul patch corpus runner

Place the selected pinned inputs as `binary_01` through `binary_10` in an
input directory, then run the installed application from the repository root.
`scripts/validate-mvp-docker.sh` prepares only `binary_01`; prepare other inputs
with the no-network `fixture-builder` service and its pinned fixture submodule.
For example, override the service command to compile a selected source into
`/input/binary_NN` using the same flags shown in that script. Then run:

```sh
python3 scripts/run-c-vul-patch-corpus.py --input-dir build/c-vul-input
```

The command runs each selected `binary_01` through `binary_10` with `patch
--yes --case NN`, using the application’s sandbox and configured harness. It
inherits the provider environment unchanged and never prints or writes it. Set
`--harness legacy-openai` while that route is needed; the default is `builtin`.
Use `--programs 01 02` to select cases, `--repeats N` to repeat each, and
`--output-dir build/c-vul-patch-corpus` to choose a repository-local output.

`report.json` is atomically updated after each case. Completed cases are skipped
when the same command is restarted; unfinished cases are retried. Unselected
cases remain in the report as `not run` and in the denominator. The report
records process exit, summary build and behavior checks, elapsed time, token
availability, parsed sandbox network and credential isolation flags, and
weakness status before and after the patch. The patch
workflow’s recovered-source sanitizer build and reproduction check are the
pre-patch control. A failed or absent reproduction is `could not be checked`,
with a reason, and is never credited as repaired.

The current summary does not expose token usage to this runner, so tokens are
reported as `not available`. Reports are limited to fixed status fields,
case identifiers, hashes and timings. Effective compiler arguments are also
`not available` because the application summary does not publish them. CLI
output and provider responses are discarded. The offline test uses a local
fake API and fake installed CLI:

```sh
python3 scripts/test-run-c-vul-patch-corpus.py
```
