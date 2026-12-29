#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

if (($# != 0)); then
  echo "usage: scripts/validate-acp-contract.sh" >&2
  exit 64
fi
: "${DECOMP_TEST_ACP_QUOTA_TMPFS:?provision the dedicated finite containment quota fixture first}"
export DECOMP_REQUIRE_LIVE_ACP_CONTRACT=1
./gradlew --no-daemon test \
  --tests 'decompengine.acp.AcpExecutionSchedulerTest' \
  --tests 'decompengine.acp.AcpSandboxPolicyTest' \
  --tests 'decompengine.acp.AcpCleanupFailureContextTest' \
  --tests 'decompengine.acp.AcpFilesystemBrokerTest' \
  --tests 'decompengine.acp.AcpTerminalBrokerTest' \
  --tests 'decompengine.acp.AcpCapturedRepairFilesystemTest' \
  --tests 'decompengine.acp.AcpFilesystem*Probe' \
  --tests 'decompengine.acp.LinuxBubblewrapBoundaryTest' \
  --tests 'decompengine.builtin.BuiltinFilesystemToolsTest' \
  --tests 'decompengine.builtin.BuiltinTerminalToolsTest' \
  --tests 'decompengine.acp.LinuxFilesystemSyscallsTest' \
  --tests 'decompengine.acp.LinuxBoundedSessionProcessTest' \
  --tests 'decompengine.acp.PinnedSystemdBusEndpointTest' \
  --tests 'decompengine.acp.CandidateValidationMountPolicyTest' \
  --tests 'decompengine.acp.AcpGateHelperArtifactTest' \
  --tests 'decompengine.acp.AcpRuntimeManifestConsistencyTest' \
  --tests 'decompengine.acp.AcpWorkspaceMountIsolationTest' \
  --tests 'decompengine.acp.AcpLiveContractHostTest' \
  --tests 'decompengine.acp.WorkspaceSnapshotLinkPolicyTest' \
  --tests 'decompengine.acp.WorkspaceSnapshotLimitsTest' \
  --tests 'decompengine.acp.WorkspaceChangeSetTest' \
  --tests 'decompengine.acp.AcpHarnessFactoryTest'

python3 - <<'PY'
import json
import pathlib
import subprocess
import xml.etree.ElementTree as ET

reports = pathlib.Path('build/test-results/test')
expected = {
    'AcpExecutionSchedulerTest', 'AcpSandboxPolicyTest', 'AcpCleanupFailureContextTest',
    'AcpFilesystemBrokerTest', 'AcpTerminalBrokerTest', 'AcpCapturedRepairFilesystemTest',
    'LinuxBubblewrapBoundaryTest',
    'BuiltinFilesystemToolsTest', 'BuiltinTerminalToolsTest', 'LinuxFilesystemSyscallsTest',
    'LinuxBoundedSessionProcessTest', 'PinnedSystemdBusEndpointTest',
    'CandidateValidationMountPolicyTest', 'AcpGateHelperArtifactTest',
    'AcpRuntimeManifestConsistencyTest', 'AcpWorkspaceMountIsolationTest',
    'AcpLiveContractHostTest', 'WorkspaceSnapshotLinkPolicyTest',
    'WorkspaceSnapshotLimitsTest', 'WorkspaceChangeSetTest', 'AcpHarnessFactoryTest',
}
suites = []
for path in sorted(reports.glob('TEST-*.xml')):
    suite = ET.parse(path).getroot()
    name = suite.attrib['name']
    if not name.startswith(('decompengine.acp.', 'decompengine.builtin.')):
        raise SystemExit(f'unexpected test report in containment qualification: {name}')
    suites.append({'name': name, **{field: int(suite.attrib.get(field, 0)) for field in ('tests', 'failures', 'errors', 'skipped')}})
missing = sorted(expected - {suite['name'].rsplit('.', 1)[-1] for suite in suites if suite['tests'] > 0})
totals = {field: sum(suite[field] for suite in suites) for field in ('tests', 'failures', 'errors', 'skipped')}
record = {'schemaVersion': 1, 'commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
          'requiredLiveHost': True, 'totals': totals, 'missingRequiredSuites': missing, 'suites': suites,
          'realAgentQualified': False, 'releaseQualified': False}
output = pathlib.Path('build/acp-contract-qualification')
output.mkdir(parents=True, exist_ok=True)
(output / 'summary.json').write_text(json.dumps(record, indent=2) + '\n')
print(json.dumps({'totals': totals, 'missingRequiredSuites': missing}))
if missing or totals['tests'] == 0 or any(totals[field] for field in ('failures', 'errors', 'skipped')):
    raise SystemExit('required containment contract qualification has missing, failed or skipped tests')
PY
