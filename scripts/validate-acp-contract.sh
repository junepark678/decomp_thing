#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

if (($# != 0)); then
  echo "usage: scripts/validate-acp-contract.sh" >&2
  exit 64
fi
: "${DECOMP_TEST_ACP_QUOTA_TMPFS:?provision the dedicated finite ACP quota fixture first}"
export DECOMP_REQUIRE_LIVE_ACP_CONTRACT=1
# The report check has offline controls of its own. A check that cannot refuse must not qualify anything.
python3 -B scripts/test-check-acp-contract-reports.py
# The full oracle CI role owns GCC planning's isolated JVM. This qualifier's
# required inventory below covers the containment and shared-agent suites only.
./gradlew --no-daemon test --tests 'decompengine.acp.*' --tests 'decompengine.agent.*' \
  --exclude-task :gccCompilerEnginePlanningIsolated

# scripts/acp-contract-suites.json names every containment suite and the exact number of cases it must execute.
# A missing report, a partly executed or unlisted suite, a failure and a skip each refuse the qualification.
python3 -B scripts/check-acp-contract-reports.py \
  --reports build/test-results/test \
  --output build/acp-contract-qualification/summary.json
