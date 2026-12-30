# Execution containment

This guide documents the host-side containment code: the sandbox gate helper, the Linux sandbox boundary, the admission
scheduler, the workspace snapshot, the filesystem and terminal brokers and the web job store. The built-in model route
is the only selectable route. No production code starts an external agent process; the client that did was removed in
[#2188](https://github.com/minsago-elite/decomp_thing/issues/2188).

The code still lives in the `decompengine.acp` package. Its class names, audit method names, evidence files and schema
names still begin with `Acp` or `acp`, because stored receipts, archives and histories use them. A name of that kind
does not mean that an Agent Client Protocol agent runs.

## What uses this code

| Part | Main classes | Production callers | Tests |
| --- | --- | --- | --- |
| Gate helper | Gradle tasks `buildAcpGateHelper` and `verifyAcpGateHelperDistribution` | Every sandbox launch, so none active today | `AcpGateHelperArtifactTest` |
| Sandbox document | `AcpHarnessProvisioning.parseSandboxConfiguration` | Gated: `GeneratedCRepairRuntimeConfiguration`, loaded only by generated-C validation | `AcpSandboxDocumentContractTest`, `AcpHarnessFactoryTest` |
| Sandbox boundary | `LinuxBubblewrapBoundary`, `AcpSandboxPolicy.kt`, `LinuxFilesystemSyscalls`, `LinuxBoundedSessionProcess` | None active. Gated: generated-C validation (`LinuxGeneratedCRepairValidationBoundary`). Not wired: built-in process tool (`BuiltinTerminalDispatcher`), full-tree Ninja query (`FullTreeNinjaCompdbIsolatedRunner`) | `LinuxBubblewrapBoundaryTest`, `AcpSandboxPolicyTest`, `LinuxFilesystemSyscallsTest`, `LinuxBoundedSessionProcessTest`, `PinnedSystemdBusEndpointTest`, `CandidateValidationMountPolicyTest`, `AcpWorkspaceMountIsolationTest`, `AcpContainmentSurfaceTest` |
| Admission scheduler | `AcpExecutionScheduler` | Gated: generated-C validation | `AcpExecutionSchedulerTest` |
| Workspace snapshot | `WorkspaceSnapshot`, `WorkspaceSnapshotBudget`, `WorkspaceChangeSet` | Active: built-in harness, ordinary run (`BuiltinProductionHarness.create`) | `WorkspaceSnapshotLimitsTest`, `WorkspaceSnapshotLinkPolicyTest`, `WorkspaceSnapshotBudgetTest`, `WorkspaceChangeSetTest`, `BuiltinProductionHarnessSnapshotTest` |
| Filesystem broker | `AcpFilesystemBroker`, `AcpCapturedRepairFilesystem` | Active: built-in harness. `AcpFilesystemBroker` serves an ordinary run, `AcpCapturedRepairFilesystem` a captured repair | `AcpFilesystemBrokerTest`, `AcpCapturedRepairFilesystemTest`, `BuiltinFilesystemToolsTest` |
| Terminal broker | `AcpTerminalBroker`, `AcpTerminalFailureContext.kt` | None. Not wired: built-in process tool (`BuiltinTerminalDispatcher`) | `AcpTerminalBrokerTest`, `AcpTerminalFailureContextTest`, `BuiltinTerminalToolsTest` |
| Web job store | `JobStore`, `WorkflowAttemptStore`, `UploadServer` | Web server | See [the recovery matrix](#reproducing-the-web-job-recovery-matrix) |

The `required-contract` job of `.github/workflows/acp-contract.yml` runs the `decompengine.acp.*` and
`decompengine.agent.*` suites on a live host. `scripts/acp-contract-suites.json` names every suite and every case that must run there.
It fails when one of them is missing, fails or skips a case.

### Which callers are active

The table above names a caller for each part. They are not all reachable in a production run today:

- **Active** means that the application reaches the code in a normal run.
- **Gated** means that production code calls it, but an explicit check refuses before the code runs.
- **Not wired** means that the entry point exists in the production sources and no production code calls it. Its tests
  do.

| Caller | State | Working directory | Read-only mounts | Writable mounts |
| --- | --- | --- | --- | --- |
| Built-in harness, ordinary run (`BuiltinProductionHarness.create`) | Active | No process is started. The JVM takes workspace snapshots and reads and writes the request's workspace roots through `AcpFilesystemBroker` | None | None |
| Built-in harness, captured repair (`BuiltinProductionHarness.createCapturedRepair`) | Active | No process is started. `AcpCapturedRepairFilesystem` serves captured bytes from memory. The workspace root `/decomp-acp-captured/project` is a name only; nothing is created at that path | None | None |
| Built-in process tool (`BuiltinTerminalDispatcher.open`) | Not wired | The matching rule's working directory, which must be exactly one staging root | The launcher runtime mounts, the rule's executable and the rule's runtime mounts | The policy's staging roots, each read-only or read-write as granted, at their own absolute path |
| Generated-C validation (`LinuxGeneratedCRepairValidationBoundary`) | Gated | Build: the source snapshot directory. Program run: that run's output directory | Build: the launcher runtime mounts, the configured tools and the build runtime. Program run: the launcher runtime mounts, the program runtime and the captured executable at `/decomp-generated-c-program` | Build: the source snapshot root read-only and the output root read-write. Program run: the output root read-write |
| Full-tree Ninja query (`FullTreeNinjaCompdbIsolatedRunner.generateAndPublish`) | Not wired | The working directory of the pre-start record | The pinned Ninja runtime, the Ninja executable and the private manifest tree at the working directory | None; stdin is closed before exec |

The built-in harness opens file tools only. `BuiltinAgentHarness` receives `openFilesystemTools` from
`BuiltinProductionHarness.create`, and no production code builds a `BuiltinProcessToolSession` or calls
`BuiltinTerminalDispatcher.open`, so a model has no process tool and the terminal broker starts nothing in production.

Generated-C validation is gated by `requireProductionQualification` in `LinuxGeneratedCRepairValidationBoundary`. Both
entry points, `requireAvailable` and `validateCandidate`, call it first, and it always throws
`SandboxUnavailableException`. The sandbox document is therefore not loaded, no scheduler permit is taken and nothing
is launched. `productionQualified()` reports the same answer to the web readiness check without launching anything.

It follows that no production run starts a process through `LinuxBubblewrapBoundary` today. The sections on the
sandbox boundary, the scheduler and the terminal broker describe code that is kept, tested on a live host by the
`required-contract` job, and ready for those callers; they do not describe something a production run currently does.

This guide does not cover the separate and simpler sandbox of the `patch` command. `BubblewrapBinaryExecutionBoundary`
in `decompengine.mvp` runs the input and the rebuilt programs under bubblewrap without a network and with a cleared
environment, and it is active.

## Production gate-helper artifact

The static sandbox gate helper is a production native artifact, not a test fixture. `buildAcpGateHelper` invokes an
explicit compiler executable (`/usr/bin/cc` by default, overrideable with
`-PacpGateHelperCompiler=/absolute/path/to/cc`) using a fixed argument vector and static link. The build then checks
that the result is a bounded little-endian ELF64 executable for the build host, contains neither `PT_INTERP` nor a
`DT_NEEDED` entry, and exits with the fail-closed protocol status when invoked without its gate inputs.

`installDist`, `distZip`, and `distTar` all include the verified files at:

```text
libexec/decomp-acp-gate-helper
libexec/decomp-acp-gate-helper.sha256
```

The helper is installed mode `0755`; the sidecar authenticates its content bytes. Set the sandbox document's
`sandboxGateHelperExecutable` to the helper's final absolute installed path and copy the sidecar digest into
`expectedSandboxGateHelperSha256`. During trusted provisioning, compute
`expectedSandboxGateHelperManifestSha256` for that final installed inode with
`calculateAcpRuntimeManifestSha256`; do not recompute either expected value during a sandbox launch. The manifest binds
final ownership, mode, metadata, size, and (for a user-owned installation) content, so a manifest computed in the
Gradle build directory is intentionally not presented as portable installation metadata.

`./gradlew verifyAcpGateHelperDistribution` checks the local `installDist` layout. The JVM test task consumes this same
Gradle-built helper; live containment tests no longer compile a separate security-boundary executable ad hoc.

The Docker image copies the verified distribution as root and checks mode, ownership, and the content sidecar before
switching to the service user. Packaging does not weaken the runtime prerequisites: a container still needs supported
user namespaces, bubblewrap, a user systemd manager and cgroup-v2 authority. If those authorities are unavailable, boundary
preparation and launch fail closed; the image does not add `SYS_ADMIN`, privileged mode, or a fallback sandbox.

## Sandbox document

Generated-C validation reads one operator-owned JSON document that describes the sandbox.
`GeneratedCRepairRuntimeConfiguration` takes the file named by `sandboxConfigurationFile` in its runtime plan, requires
it to be root-owned, and passes the bytes to `AcpHarnessProvisioning.parseSandboxConfiguration`.

The document has `schemaVersion` 2 and exactly five root fields: `schemaVersion`, `implementationId`, `agent`,
`session` and `sandbox`. The parser interprets only `agent.executable` and the complete `sandbox` object. The other
fields must be present, but their content is not interpreted. They still enter the canonical SHA-256 of the document
(compact JSON with sorted keys), so a change to any of them changes the digest that validation evidence records.

The parser is strict and bounded. It refuses unknown and duplicate keys, a missing required key, wrong types, values
outside their ranges, trailing data, input above 4 MiB, nesting deeper than 16, more than 16,384 values, a string above
1 MiB and bytes that are not UTF-8. A refusal never repeats document content. The parser returns policy data only:
`LinuxBubblewrapBoundary.prepare` still authenticates every executable and mount that the document names.

`AcpSandboxDocumentContractTest` pins a complete document: the accepted input, every parsed field, the canonical form,
both digests and each rejection.

## Sandbox boundary

`LinuxBubblewrapBoundary` has no uncontained production mode. Before it starts a process it verifies an explicit
Linux boundary made from digest-pinned, canonical, root-owned `bubblewrap`, `prlimit`, `systemd-run`, `systemctl`, and
`bash` executables plus a digest/manifest-pinned static gate helper. Absence, replacement, an unsupported platform, a missing user systemd bus, or inability to create and
inspect the required cgroup-v2 scope is a configuration failure. The production artifact exposes no injected
boundary/launcher factory, test mode, or fake terminal-boundary entry point. Callers supply policy data and never an
execution boundary or launcher; tests exercise that same boundary. `AcpContainmentSurfaceTest` checks the compiled
terminal broker for such entry points.

The boundary can launch processes for three callers: the built-in process tool through the terminal broker,
generated-C validation, and the full-tree Ninja query.
[None of them runs in production today](#which-callers-are-active). The sandbox document and the evidence format still
use the word agent, as in `agentWorkingDirectory`, `agentRuntimeMounts` and `agentResourceLimits`.
`agentResourceLimits` are the limits that generated-C validation passes to each of its launches.
`agentRuntimeMounts` add nothing to a launch by themselves: every launch names its own read-only mounts. For a launch
with the purpose `OUTER_AGENT` the list says which of those mounts may cover a protected loader or helper destination.
`agentWorkingDirectory` must be `/tmp` but is read by no launch. No remaining caller uses that purpose. Below, a direct launch means a `launch` call
made by generated-C validation or the Ninja query, and a terminal launch means one made through the terminal broker.

The configured agent/terminal executable and ordered argument vector are explicit and are never parsed as shell
syntax. One separately pinned Bash invocation, already inside the transient scope, runs only the constant boundary
script `exec 4<"$1"; shift; exec "$@"`: the private environment-bootstrap path and exact bubblewrap argv are quoted positional
arguments, and no agent-, workflow-, or terminal-supplied byte enters shell syntax. The supervisor starts this fixed
launcher inside the verified scope; the launcher immediately replaces itself with bubblewrap, so only ordinary stdio
crosses the systemd boundary. Mutable
user-installed agent executables and runtime closures require a provisioning-time recursive manifest. At launch they
are copied through identity-bound descriptors into a private closure whose pinned outer container remains exact mode
`0700` for descriptor-relative cleanup; only the mounted `root` subtree is recursively made non-writable, rehashed,
pinned by an open descriptor, and mounted from that private snapshot path. Recursively root-owned,
non-group/world-writable closures may be mounted directly from their immutable path while an open descriptor anchors
identity revalidation. Cross-process `/proc/<pid>/fd` mount paths are not used because user-namespace access to them is
not portable. Links, special entries, mount transitions, excessive depth/count/bytes,
and closures containing bubblewrap, systemd scope tools, or user-namespace launchers are rejected.
Every security executable path is canonical and every ancestor from `/` to the executable is root-owned,
non-group/world-writable, and not writable by the current effective user. POSIX/NFS/rich ACLs and executable capability
xattrs are rejected as authority-bearing metadata. Permitted stable LSM labels and ordinary xattrs are included in the
pinned metadata digest rather than mistaken for write authority. This makes later path execution safe against a
same-UID rename or restored-path ABA within the process boundary, rather than relying on a digest check around a
mutable pathname.

Every launch uses `bwrap --unshare-all --unshare-user --new-session --die-with-parent --clearenv
--disable-userns --assert-userns-disabled`, all capabilities dropped, and private `/proc`, `/dev`, and `/tmp`. It sees
no host root, home, ambient secrets, or host network namespace. `--not-a-security-boundary` is never used. Beyond
that, a launch sees exactly what its caller names: the launcher runtime mounts and the launch's own executable and
runtime mounts, read-only; its staging roots, bound read-only or read-write at their own absolute path; and its
`emptyDirectories`, which create a path inside the sandbox without binding any host data. No current caller passes
empty directories. The removed client used them as private anchors for its session working directory, and the
boundary still validates and evidences them. The process starts in the launch's `workingDirectory`, which the boundary
passes to `--chdir`; [the caller table](#which-callers-are-active) gives it for each caller. Environment inheritance is
prohibited; only the explicit names and values of the launch are installed. `LinuxBubblewrapBoundaryTest` checks from
inside a running sandbox that a canary carried by the parent process is absent, that a supplied value arrives exactly,
and that arguments with shell syntax arrive unchanged.

Each process is placed in a random collision-checked transient systemd user scope whose manager metadata and actual
cgroup-v2 leaf files prove finite `pids.max`, `memory.max`, `memory.swap.max = 0`, `memory.oom.group = 1`, and `cpu.max`,
plus manager `OOMPolicy=kill`, `KillMode=control-group`, a finite runtime maximum, and no delegation. `RLIMIT_NPROC` is
only a loose host-UID backstop, never the process authority; its finite headroom is based on current same-UID Linux
tasks (threads), not merely process leaders. The outer, clean-environment `prlimit` invocation fixes
exact NOFILE, FSIZE, CORE, AS, and CPU limits before systemd creates the scope; the host verifies the helper's effective
soft and hard limits from `/proc` before authorization.

Launch has one post-mount authorization gate. Each launch creates an unnamed environment inode, forces and verifies
mode `0600`, materializes one unpredictable private bootstrap name, and lets the constant Bash launcher open that name
once as fd 4 before replacing itself with bubblewrap. Bubblewrap uses `--clearenv` and
`--ro-bind-fd 4 /decomp-acp-internal/environment`, completes namespaces and mounts, then starts the genuinely static
gate helper (verified ELF with neither `PT_INTERP` nor `DT_NEEDED`) at the reserved internal path. The helper begins
with no caller environment: it accepts only bubblewrap's unavoidable single `PWD` binding when its value exactly
matches `getcwd()` (the direct protocol probe may supply no binding), and rejects every other bootstrap variable.
That bootstrap value is never inherited by the target. The helper normalizes signals, closes surplus descriptors,
opens the exact native target as fd 3 and the environment bind as fd 4, and blocks in a raw one-byte read on its standard input.
It accepts only `G`; EOF, a wrong byte, or malformed environment records exits without executing the target. After
`G` it parses bounded, sorted, unique NUL
`NAME=VALUE` records and calls `execveat(fd3, "", ..., AT_EMPTY_PATH)`, so it performs no PATH lookup or post-check
target pathname resolution. Direct script targets are rejected; a workflow must authorize a native interpreter and
pass the script as an explicit read-only argv/data mount.

While the helper is blocked, the host proves its exact executable, fixed argv, process topology/start times and cgroup,
the exact single `PWD=getcwd()` bootstrap environment, namespace/capability state, `read(fd0, ..., 1)`,
target/environment descriptor identities,
and exact limits. It strictly bounds and parses mountinfo and stats every sandbox-visible runtime, staging, helper,
target, and environment bind below `/proc/<helper>/root`; device, inode, type, mode, mountpoint, and read-only/write mode
must match the pinned host authority (bind mount IDs may legitimately differ). The host then descriptor-relatively
unlinks the environment and single-file helper/target snapshots, proves link count zero, rehashes them through retained
descriptors, repeats all binding and waiter attestations, performs the final cancellation check, reserves bounded
launch-evidence capacity, and invokes the broker's internal write-ahead authorization/audit callback. Only then does it
record the authorized launch and attempt exactly one `G` byte. No cancellation, policy, or audit decision follows that
commit: an IOException
cannot distinguish a delivered byte from a peer close, so process outcome is authoritative. Independent or nested
launches use independent helpers and never share a global lock.

Every potentially multi-entry or multi-byte pre-authorization step uses the caller's shared cancellation/wall-deadline
checkpoint: initial boundary preparation and tool probes, policy-only runtime validation, recursive manifesting and
snapshot copy/hardening, the same-UID task scan used only to size the `RLIMIT_NPROC` backstop, systemd attachment
polling, environment validation/sorting/encoding, multi-mount command construction, staging-quota identity checks,
helper/process/mount attestation, bounded `/proc` reads, exact rlimit verification, and canonical policy/evidence
construction. Environment, argv, runtime-mount, staging-root, empty-anchor, command-rule, launch-evidence, audit, and
canonical-metadata collections also have explicit aggregate count and byte ceilings before materialization. A checkpoint failure
enters the same proven cleanup path; cleanup itself is intentionally non-cancellable and retains resources if absence
cannot be proved.
Each runtime manifest and snapshot copy refuses on any host mount event in its own window. Before a boundary's first
authorization commit, and during trusted provisioning, a refused unit may be rebuilt from a fresh scope at most twice;
see [host mount churn during ACP sandbox setup](acp-host-mount-churn.md).
If cancellation wins immediately after `systemd-run` starts but before it publishes `ControlGroup`, cleanup first
terminates the still-unreleased process and accepts success only when the exact unit is `not-found` and a bounded,
exhaustive cgroup-v2 hierarchy walk proves that no directory bearing that random unit name remains. A discovered path
is never used for signaling unless it came from the exact unit metadata; an oversized or deep hierarchy fails closed.

Private cleanup is descriptor/name-bound and bounded across the whole tree by aggregate entry, logical-byte, and depth
budgets; excess retains the pinned tree and surfaces a cleanup-proof failure instead of recursing or allocating without
limit. Cleanup succeeds only after the scope/cgroup, environment, runtime snapshots, and control directory are proven
gone. Cleanup-proof failures are fatal and sticky across repeated release/close calls, retain the unresolved
terminal/scope record, and are never converted to an ordinary policy denial. After a boundary observes an unresolved
cleanup proof, later launches on that boundary fail with the same fatal cleanup state instead of silently starting
another process. Scope signaling and an independently retained pidfd for the exact launched supervisor process are both
attempted, so a scope-control failure cannot skip direct owned-process termination. Ordered pre-release cleanup signals
an attested bubblewrap process only through a `pidfd_open` handle
after start-time, cgroup-membership, and executable identity are rechecked around the open; `pidfd_send_signal` therefore
cannot target an unrelated process that reused the numeric PID. A kernel/libc without these pidfd primitives fails
boundary preparation closed.

The host trust boundary is the Unix account. A separate hostile process already running as the same UID can use
`ptrace`, `/proc/<pid>/fd`, or owner-only `chmod` powers to mutate otherwise private snapshots between the last
attestation and the one-byte commit, and Linux provides no general revocation of those same-UID powers. Production must
run the engine under a dedicated, uncompromised service UID. The implementation detects deterministic swaps and byte
mutation at every exposed pre-commit hook and never claims protection from an already-compromised peer process under
that UID.

Sandbox evidence lists a launch only after its verified gated launch was authorized; a launch that fails before that
point never claims containment. Exit status, containment provider, network isolation, cleanup-proof state and any
surviving PIDs are retained separately from the output of the contained process.

The boundary accepts an optional prelaunch observation (`RuntimeCopyStatistics.Prefix`) that records phase timing for
diagnosis. The removed client was its only production creator, so no production launch carries one now.
`LinuxFilesystemSyscallsTest` still covers the observation itself: it is emitted at most once, only to its owner
thread, never reads a caller's failure and never changes the result of an action. It is diagnostic data and proves
nothing about cleanup.

Double forks and `setsid` remain inside the verified cgroup and cannot escape teardown. There is deliberately no
portable fallback: contained execution currently requires supported Linux descriptor primitives, user namespaces,
bubblewrap, and a working user systemd manager with authority to create the verified scopes. A contained process
never shares the host network namespace, and no caller setting can add network access.

## Admission scheduler

Every generated-C validation shares one application-process scheduler, `productionAcpExecutionScheduler`.
`LinuxGeneratedCRepairValidationBoundary` acquires a permit before it creates its validation snapshot or prepares a
sandbox. That call sits behind the [qualification gate](#which-callers-are-active), so no production run takes a
permit today. At most four invocations run at once, with one active invocation per workspace group. The scheduler
holds at most 64 waiting invocations overall and eight per workspace group. Eligible waiters run in FIFO order; a waiter
whose workspace is already active cannot prevent another workspace from using a free global slot.

Capacity is reserved before the first caller observer runs, including when a global slot is free.
The active count includes these unused reservations until fresh cancellation/deadline observations
commit a permit or release its capacity. A waiter that acquires the fair mutex reserves an eligible
slot before refreshing observations; admission does not depend on finding an uncontended probe.
A bounded ingress token covers initial mutex contenders, waiting work and active/quarantined slots:
at most the active-plus-queued limits combined may be held. The waiting limits still charge only
queued work, so a busy workspace with a full waiting queue cannot consume an independent free slot.

Waiting consumes the original execution wall-clock budget and has a separate 30-second maximum.
Every missed initial lock polling slice checks explicit cancellation and the request deadline before
starting another wait. Cancellation and request expiry can leave that initial wait without acquiring
the mutex or consuming the full queue deadline.

Caller-provided cancellation/deadline observers run outside the shared scheduler lock. Initial lock
acquisition uses fair interruptible bounded polling slices, and elapsed observer/lock time is checked
against the original queue deadline before admission, even if capacity is available. Cancellation and
request expiry are observed before reporting an initial capacity or quarantine refusal. Observer callbacks must still return promptly:
the scheduler cannot preempt arbitrary caller code, and a blocked eligible FIFO head can delay later
waiters. A blocked workspace observer does not hold the mutex needed for other eligible work, state
inspection or permit release. Cancellation and
thread interruption remove a queued invocation without launching a process. Queue overflow, elapsed deadlines,
and unavailable cleanup capacity are reported as a typed `AgentExecutionException` whose details carry the phase
`scheduler` and one of the reasons `queueCapacity`, `queueDeadline`, `requestDeadline` or `cleanupUnverified`.
The scheduler creates no threads or secondary executor queue and does not retry work automatically. Admitted work
continues to use its own cancellation, terminal teardown, and process containment boundary.

The admission slot covers the full contained invocation through cleanup. A failed process
cleanup proof retains its slot and workspace reservation for the application process lifetime; another caller
cannot turn an unresolved process into fresh capacity. Such a workspace is unavailable for further turns,
and no new invocation is admitted when all global slots are retained. Quarantine invalidates unused
same-workspace reservations before publication, ordered atomically against final permit grant.
Unused reservations release their ingress and active capacity without asserting process cleanup;
a granted permit retains both until verified cleanup. Operators must resolve the process/cgroup
failure before restarting the application; this mechanism does not certify cleanup merely because a JVM exits.

Workspace grouping uses the exact group string that the caller supplies. Generated-C validation uses one group per
configured pair of source and output tmpfs, so validations that share those tmpfs mounts run one at a time. Separate
JVMs have separate schedulers. This checkpoint does not provide application-wide project identity,
cancellation of validation subprocesses, or persistent restart scheduling; those remain part of
issue #71. Admission does not reserve input memory. Per-invocation output, terminal, memory, and workspace limits
still apply independently.

The built-in model harness does not pass through this scheduler. Its file tools are bounded per
invocation by the filesystem broker below, and it has no process tool. The number of concurrent runs is bounded only
by the caller, for example by the web server's background executor.

## Workspace snapshot

`WorkspaceSnapshot` records the regular files that a request's path rules cover. Its `diff` turns two snapshots into the
change set that a run reports. The built-in harness (`BuiltinProductionHarness`) takes one snapshot before it opens the
filesystem broker and compares it with a later one. A captured repair does not use `WorkspaceSnapshot`; its change list comes
from the captured files in memory.

Workspace digests are computed with a fixed-size streaming buffer. Traversal, hashing, and diffing check a
`WorkspaceSnapshotBudget` at every entry. The budget holds a wall deadline, the cancellation to observe, and running
counts of visited entries, regular files and hashed bytes against fixed implementation caps of 8,192 visited entries,
4,096 unique regular files, 8 MiB per file and 64 MiB total hashed bytes.

The built-in harness uses two budgets, and which one applies depends on how the run ends:

- The first budget is created when the file tools open. Its deadline is the invocation's remaining wall time at that
  moment and it observes the caller's cancellation. The initial snapshot uses it. When the model finishes, `changes()`
  takes the completion snapshot and the diff under this same budget object. Its counts are not reset, so the
  initial and the completion snapshot together share one set of caps, and both share one deadline.
- A second, separate budget exists only in `finalChanges()`, and only when no change list was computed before, that
  is, when the run stopped before `changes()` succeeded. It ignores the caller's cancellation, has its own 30-second
  deadline and starts its counts at zero, so a cancelled or timed-out run still accounts for its changes.
  When `changes()` already succeeded, `finalChanges()` returns that cached list and takes no further snapshot.

An oversized snapshot is refused with `WorkspaceSnapshotLimitExceeded`, which names only the exceeded limit
(`entry-count`, `file-count`, `file-bytes` or `total-bytes`, and also `directory-depth` or `root-count`); no partial
snapshot or change set is returned. A snapshot stopped by cancellation or by the deadline also returns nothing. The
snapshot assigns no agent failure kind to these stops; the calling harness reports them. These observation limits do
not establish aggregate staged-storage/inode quotas, descriptor-bound inventory completeness or concurrent-workflow
resource accounting. Those broader #63/#71 requirements and stress qualification remain open.

Workspace snapshots admit regular files only when their observed link count is exactly one,
matching the filesystem broker's read/replacement policy. Other link counts are refused as
an invalid entry with the reason `unsupported-link-count` before the file-budget/hash callback runs.
This applies to both initial and final snapshots, including aliases whose names are all
allowlisted. Existing descriptor/path revalidation, metadata comparisons and mutation authority
checks still apply to admitted files.

## Filesystem broker

`AcpFilesystemBroker` performs every workspace file read and write for the built-in file tools
(`BuiltinFilesystemDispatcher`). Captured repairs use `AcpCapturedRepairFilesystem`, which applies the same path and
limit rules to an in-memory copy of the sources. The request types and the method names `fs/read_text_file` and
`fs/write_text_file` follow the [ACP v1 file-system](https://agentclientprotocol.com/protocol/v1/file-system) schema,
because audit records and stored receipts use them. The broker's capability record is computed once, when the broker
is opened, from that execution's immutable `AgentAccessPolicy`:

- `readTextFile` is true only if at least one effective path rule grants `READ_FILE`;
- `writeTextFile` is true only if at least one effective path rule grants `WRITE_FILE` or `CREATE_FILE`; and
- the whole capability is null when neither operation is enabled.

The broker does not treat the capability record as authorization. Every call must use an absolute, already
normalized path. It is mapped to exactly one declared workspace root and then to an `AgentWorkspacePath`; the
workflow's exact or recursive path rules must grant the requested read, or the actual create/replace operation for a
write. Relative paths, dot/dot-dot traversal, paths outside a declared root, ambiguous equal roots, unrelated evidence
or generated paths, and workspace-root links fail closed.

Enabled filesystem sessions require the default filesystem provider on Linux `x86_64`/`amd64` or `aarch64`, a mounted
`/proc/self/fd`, stable Unix device/inode identities, and libc `openat`, `linkat`, `renameat2`, `unlinkat`, `fchmod`,
`fsync`, and `listxattr`. The broker pins each canonical root and every child directory as a descriptor, opens path
components with `O_DIRECTORY | O_NOFOLLOW`, and rechecks each descriptor binding through the declared path. Every opened descendant
must retain the root descriptor's `/proc/self/fdinfo` mount ID, so nested filesystem mounts and directory or file bind
mounts fail closed even when they expose the same device/inode numbers. A final read target is first authorized as an
`O_PATH | O_NOFOLLOW` descriptor and then reopened through `/proc/self/fd/<fd>`; the descriptor used for `read` is
compared to the pinned regular-file and mount identity. Consequently a final-name swap cannot redirect the actual read
or turn it into a blocking FIFO open, even if the original name is restored around that open. Reads also require a
stable single-link file; a contained hard link cannot be used as an alternate name for data outside the root.

Writes first create an unnamed inode with `O_TMPFILE`, force its mode to `0600`, and revalidate its descriptor identity.
Only then does `linkat(AT_EMPTY_PATH)` materialize it under an unpredictable parent-relative transaction name. Thus an
open, `fchmod`, or identity failure cannot strand a named temporary; failures after materialization use the same
descriptor/name-bound cleanup as the transaction. The broker writes and `fsync`s through the descriptor. Creation uses
`renameat2(RENAME_NOREPLACE)`, so an entry appearing at the last syscall gap is never overwritten. Replacement uses an
atomic `RENAME_EXCHANGE`, opens both resulting names, and commits only when the displaced entry is the authorized
identity and the installed entry is the prepared temporary with the expected metadata. A mismatch is exchanged back,
the restored identities are verified, and the temporary is removed. Every fallible step after a create rename or
replacement exchange is inside that rollback boundary, including descriptor opens and metadata inspection. The old
replacement inode is moved to a random quarantine name, revalidated immediately at unlink, and only then removed;
there is no rejection point after that irreversible unlink. Cleanup uses the same quarantine-and-revalidate operation
instead of a check/close/path-unlink sequence. Cancellation is rechecked after the final test/race hook and immediately
before both rename commit syscalls. A descriptor reserve is acquired before any named transaction entry exists; it is
released before rollback or cleanup so even a real post-commit `EMFILE` cannot prevent restoration. Deterministic tests
inject failures after each transaction step and temporary-setup step, force native `openat` failures under a low
`RLIMIT_NOFILE`, and place target, cleanup-name, and cancellation changes at the actual syscall gaps.

Plain POSIX replacements preserve the existing permission and special-mode bits and require unchanged ownership.
Hard-linked files and files carrying any extended attribute fail closed: on Linux this includes POSIX ACL, capability,
SELinux, and user-xattr state that an atomic temp-file replacement would otherwise discard. Creation remains `0600`.
Timestamps are those of the newly written file rather than copied from the old inode. This intentionally narrow
metadata contract avoids claiming preservation for ACLs or arbitrary filesystem/provider metadata.

There is deliberately no Java-NIO or path-based fallback. An enabled session receives a configuration failure on
Windows, macOS, unsupported Linux architectures, custom providers, or hosts without the descriptor/syscall primitives
above. Individual filesystems can also reject `O_TMPFILE`, `linkat(AT_EMPTY_PATH)`, or a rename flag; that operation
then fails without falling back to an unsafe move. This portability boundary is stricter than `SecureDirectoryStream` because Java NIO exposes neither an
identity-bound final read reopen nor atomic no-replace/exchange installation.

Reads require regular UTF-8 files and implement the optional one-based `line` and maximum-line `limit`. Writes reject
malformed Unicode, links, non-regular existing targets, and byte-limit violations. `AcpFilesystemLimits` bounds both
directions independently. Each attempted call produces an immutable `AcpFilesystemAuditRecord` available from
`AcpFilesystemAuditRecorder.snapshot()`: sequence, session ID, method, SHA-256 of the requested path, resolved root-relative
policy path when available, outcome, and stable reason. Absolute host paths and file content are never copied into the
audit records.

The filesystem broker authorizes each call independently. The model never receives a file descriptor or a host
path that it can open itself: the JVM performs each read and write through the broker. In production no contained
process runs beside the broker. The broker does not rely on that: a terminal launch sees a workspace only if a staging
root is granted to it, and `openTerminalBroker` refuses a request whose filesystem grants could reach the boundary's
private control directory.

## Terminal broker and staging authority

`AcpTerminalBroker` runs commands for the built-in process tool (`BuiltinTerminalDispatcher`), which offers the model
only a fixed list of operations that are each bound to one policy rule. That tool is
[not wired into the production harness](#which-callers-are-active), so no production run opens a broker.
`LinuxBubblewrapBoundary.openTerminalBroker` is the only way to open a broker. The broker executes nothing unless a
verified boundary and an explicit immutable `AcpTerminalExecutionPolicy` both exist and the request's
`AgentAccessPolicy` grants `EXECUTE_COMMAND`. An open broker is not authorization. Every `terminal/create` must exactly match one rule's command, ordered argv, absolute normalized
cwd, and complete environment map. Shell expansion, PATH lookup, partial argument matches, extra variables, and
alternate cwd values are rejected. Environment names use portable syntax, credential-like names are forbidden, and a
terminal policy may not contain the raw bytes of any non-empty outer value explicitly marked `SECRET`. This raw-byte
check covers command/argv, environment names and values, cwd, executable/runtime mount paths and manifests, and staging
identifiers/paths. `PUBLIC` values are not treated as secrets based on naming heuristics.

This is deliberately not a general information-flow proof. The broker cannot infer arbitrary encodings, hashes, or
other transforms of a secret, nor can it recognize secret-derived data that a trusted workflow already placed in a
staging root. Policy construction, transformation logic, and staged input provenance therefore remain trusted workflow
responsibilities. The sandbox prevents ambient host/API-secret inheritance and the raw-byte check blocks literal
secret authority, but neither mechanism claims semantic taint tracking.

Command executables and runtime mounts use the authenticated closure rules above. The only writable mounts are
explicit workflow staging roots, and authority is honestly the whole mounted root. A production writable root must be
a fresh mode-0700 directory created by `AcpWorkflowStagingRoot.createQuotaBacked` on an otherwise empty dedicated tmpfs.
Its exact mount identity, finite `size`, finite `nr_inodes`, ownership, mode, byte capacity, and inode capacity are
pinned and reverified at use time. A factory-created ordinary root may be granted read-only, but there is no
main-artifact factory or policy mode that upgrades an ordinary directory to writable terminal authority. This
aggregate quota combines with
cgroup pids/memory/CPU, per-file size, open-file, output-retention, produced-output, wall-time, concurrent-terminal, and
total-create limits. It therefore bounds many-small-file, directory, sparse-file, and background-writer attacks without
claiming that `RLIMIT_FSIZE` is an aggregate disk quota. The workflow owns eventual staging-root deletion.

Terminal IDs carry a session-derived tag and random nonce. Calls reject cross-session, unknown, released, and
unbound IDs. A created terminal must be bound to exactly one tool-call ID through `observeToolCall`; rebinding,
orphaning, or finishing the session with an unreleased terminal is a protocol failure. Output retains a bounded tail
and separately counts all produced bytes. Wait, idempotent kill, and release follow ACP v1 semantics; release invalidates
the ID. Timeout, overflow, cancellation, release, session failure, and teardown terminate and prove cleanup of the full
cgroup.

`AcpTerminalAuditRecorder.snapshot()` retains only sequence, session, method, hashes of request/terminal/tool IDs, decision reason,
network-isolation state, retained bytes, saturated total-produced bytes, and truncation. It never retains command text,
argv, cwd/host paths, environment values, or output. `LinuxBubblewrapBoundary.evidence` binds every security tool's canonical
path hash/content digest/mode/metadata digest, effective outer and terminal resource limits, runtime-closure limits, the exact manifested
agent executable and runtime mounts, actual per-launch cgroup controller values, namespace settings, every staging
identity/mode/quota proof, aggregate outer stdout/stderr production, and canonicalized terminal command authority.
Each successful launch additionally binds the canonical environment content, working directory, stdin disposition,
stderr-merge choice, staging-root and private-empty-anchor digests/counts, and both the configured source manifest and
effective mounted closure manifest for every executable/runtime mount. A length-delimited canonical SHA-256 binds the
complete metadata record. Evidence is absent for every launch that fails before the write-ahead authorization callback;
after the one-byte commit attempt, delivery is inherently outcome-ambiguous and the launch is treated and evidenced as
authorized rather than misreported as a denial.

## Web job store

### Background work and shutdown

The web server's owned background executor separately bounds exploration and reconstruction to two active
operations and 32 pending operations per server instance. Its FIFO queue rejects overflow immediately with HTTP
503 and `Retry-After: 1`; it never executes rejected work on the HTTP handler. A job may have only one pending or
active operation. Rejected jobs retain a failed status explaining that admission can be retried. Shutdown interrupts
active workers and marks discarded pending jobs failed with an explicit never-started message. This is background
job admission, not a bound on network connections, uploaded job storage, or cross-process resources. Injected
executors remain caller-owned. Interrupting active workers is not proof of validation subprocess cleanup.

The web CLI registers a JVM shutdown hook before starting its listener. Normal JVM shutdown (including
SIGTERM) calls the same stop path: close the listener, interrupt owned workers, and persist discarded jobs.
After attempting every discarded-job update, stop waits up to five seconds for owned workers to terminate.
A timeout or cleanup error is reported with a fixed diagnostic; it never establishes subprocess cleanup.
Shutdown and successful job-status publication share a lock: once shutdown begins, a worker that catches
interruption and returns normally is recorded as failed with an explicit shutdown diagnostic. Previously
published completion remains intact. This controls the web status only, not artifact acceptance or rollback.
Injected executors are not shut down. The server tracks and discards its pending operations independently
of executor ownership, so late or repeated callback delivery cannot start cancelled work or change a new
owner's job status. Already-claimed work still requires its caller's cancellation/cleanup cooperation.
SIGKILL, power loss, stalled filesystem writes, and
durable recovery of indeterminate external work require the separate #68/#71 recovery mechanisms.

### Job-store ownership and initialization

The supported web-store path uses the default filesystem provider on Linux. The
native descriptor adapter admits `amd64`, `x86_64` and `aarch64` and requires its
Linux descriptor/rename operations to be available. Store and ancestor directories,
stable lock files and reserved upload names are application-controlled. The local
filesystem must support exclusive JVM file locks, directory force and the required
atomic moves. Locking or publication failure is a refusal; there is no non-atomic
fallback. Network filesystems, concurrent namespace replacement and arbitrary
noncooperating writers are outside this contract. These prerequisites describe
admission, not qualification of every filesystem or power-loss durability.

| Writer or operation | Required participation |
| --- | --- |
| `UploadServer` and its `WebJobService` uploads, lifecycle changes and maintenance | Hold the web root owner through initialization, admitted requests and owned work. The service acquires the workflow root owner before recovery or publication and retains it until quiescence. |
| `WorkflowAttemptStore` state, acceptance and pin mutations | Hold its exclusive root lease and lifetime transactions. A closed store cannot authorize another write. An independently opened store conflicts with an active service owner. |
| Low-level `JobStore.createFromUpload`, `updateStatus`, `recoverInterruptedJobs`, and report-directory creation | The caller must already own the root, directly through `WorkflowAttemptStore` or through the service's tracked lifetime. Per-instance `@Synchronized` methods do not establish cross-instance or cross-process ownership. Bypassing that participation is unsupported. |
| Workflow/report callbacks and their progress writers | Finish writes inside their owned operation lifetime. An untracked background writer or subprocess cannot inherit a right to mutate storage after the callback returns. External process recovery remains separately unqualified. |
| `UploadStagingRecovery` | Run before request/work admission under root ownership. Reclaim only the private versioned stage namespace after complete inspection; retain unknown data and published jobs. Reads never invoke this cleanup. |

A web server acquires a nonblocking exclusive `.web-owner.lock` before binding its
listener. The workflow store also retains `.workflow-owner.lock`; the two files
serve distinct ownership layers. Same-JVM web owners use the canonical existing
store path to reject contenders before opening another lock channel (see the
[JDK FileLock platform notes](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/nio/channels/FileLock.html)).
A missing root is keyed by resolving its nearest existing ancestor and appending
the missing names. A stable parent alias therefore uses the same key after root
creation. Only known absence permits walking to a parent; an indeterminate lookup
must resolve or fail instead of selecting an unverified lexical key. Discovery
does not create storage. A missing root initially has in-process web exclusion only;
creating it upgrades
to the cross-JVM lock before application work. Neither lock file is deleted or
replaced as a stale-lock cleanup operation. A pathname, PID or leftover lock file
alone never proves that another writer is absent. Provisioning/durability of
symlink aliases and hostile path replacement remain outside the directory
confirmation contract; canonical lock identity does not establish namespace fencing.

Under its acquired workflow lease, shared-service initialization confirms the
store and every canonical ancestor before upload-stage cleanup or workflow
recovery. This covers the streamed publisher as well as the legacy upload path.
Failure retains prior job/input bytes and any newly created empty directories,
releases the failed admission's lease, and reports fixed
`STORE_DURABILITY_UNAVAILABLE` without provider exceptions or paths. A later
explicit attempt reconfirms the full chain. The streamed-upload tests require
ownership before confirmation, no stage/body consumption on refusal, complete
ancestor confirmation on retry and byte-identical prior evidence. Their bounded
fixture receipt records the runtime, filesystem provider and observed filesystem
types; source edits alone do not qualify a host or filesystem.

Production server initialization uses `WorkflowAttemptStore.recoverForStartup`.
It validates every bounded legacy/workflow record and prepares recovery replacements
before confirming directories, reconciling private upload stages or publishing recovery
state. Malformed startup records, incomplete reads, exhausted limits and unknown/unsafe
staging refuse initialization; they do not authorize guessed repairs or analysis replay.
After initialization, newly unavailable records retain isolated diagnostic rows for
runtime inspection. Legacy active statuses are projected as interrupted using workflow
recovery state while the original `job.json` remains unchanged. The separate explicit
`recoverAll` operation retains its per-record inspection contract.

The separate low-level `JobStore.recoverInterruptedJobs` legacy API retains its
4,096-entry, 64 MiB aggregate metadata and 256 KiB per-record bounds. It completes
inspection and encodes proposed replacements before changing statuses. Invalid
records, exhausted bounds or unencodable replacement data refuse the scan without
status writes; a later publication failure may leave already reconciled records.
Those legacy scan semantics are not the current server startup path and do not
supply a deadline for stalled native I/O or fencing of direct concurrent writers.

Failed binding releases the acquired web owner. Failed storage initialization
closes admission before starting the unconfigured JDK dispatcher only to release
its bound listener; no application context is installed yet. Independent cleanup
steps preserve the original failure and retain distinct secondary failures. Outer
ownership is retained if service close cannot confirm completion. Failed `start`
unwinds its lifecycle lock before dispatcher cleanup; queued requests cannot
force cleanup to wait on that same lock. Duplicate start refusal leaves a running
server intact. Stop-before-start and interrupted start preserve original metadata
and refuse later admissions.

Stop releases ownership only after owned workers, scheduled operations and admitted
HTTP handlers finish. Upload publication and error handling remain inside the
handler lifetime. A timed-out handler causes an explicit incomplete-stop result
and retains ownership until its final exit; other incomplete cleanup requires a
successful retry or JVM exit. Cancellation is requested once. A late old-owner
cleanup retry must leave a replacement owner's lease and bytes intact, and old
requests remain refused after handoff.

`WebRecoveryAdmissionTest` covers queued requests, duplicate start, stop-before-start,
initialization refusal, interrupted start, stop/admission races and listener bind
failure. Its seven scenarios must be actual discovered JUnit methods; four formerly
nested local functions supplied no executed coverage. `WebRequestLifetimeTest`
retains a final admitted-handler write and exception across a failed stop, then
checks replacement ownership, refused old writes and late cleanup retry.
`WebShutdownTest` covers competing benign JVMs, propagated/swallowed interruption,
the grace-period timeout and abrupt JVM death. These controls do not establish
orphaned external-process cleanup, stalled-kernel-I/O deadlines, power loss, ACP
session recovery or release qualification. Complete current Actions results and
supported configuration evidence remain required.

Job metadata updates write and force a temporary file in the job directory, atomically replace `job.json`,
then force the directory. There is no non-atomic fallback. An existing reader retains its previous complete
snapshot. Before publication, the writer enforces the same 256 KiB encoded UTF-8 JSON limit as the reader,
including escaping overhead; oversized records fail without replacing an existing record or publishing an upload.
Upload admission also encodes a reservation record before staging: the longest supported status, a
40-character timestamp allowance, and a 500-character status message at worst-case JSON escaping size.
Thus an accepted filename leaves room for later bounded status updates; existing oversized legacy
records are not rewritten or migrated by this admission check.
The bounded canonical encoder stops at that output limit, and a filename character cap bounds its preliminary
string-byte accounting. It no longer builds the entire encoded JSON string before checking the limit. New records
use canonical field ordering; existing pretty-printed records remain readable without migration.
A failure before replacement leaves the published record intact. Temporary files are removed on
ordinary failure. A failure after replacement, including directory-force failure, may have published the new
record and is not proof of rollback. Tests cover held readers and interruption before publication.
`JobMetadataPublicationTest` injects exceptions before writing, after a partial write, before/after file force,
before/after replacement, and before/after directory force. A fresh store reads the exact prior record for
pre-replacement failures and a complete new record for post-replacement failures; the input remains intact
and ordinary cleanup removes the temporary file. These exception cases run cleanup and therefore do not
substitute for process death during I/O, abandoned-file reclamation, or power-loss qualification.
`JobMetadataCrashTest` separately halts a benign child JVM at the same eight application I/O boundaries,
including after writing half a private record. It verifies terminal process state and absence of `finally`
cleanup before opening a fresh store. The old or new published record remains complete and the input is
unchanged. Pre-replacement temporary files remain private and are not promoted by interrupted-job recovery.
These files are deliberately retained pending qualified reclamation. The test covers process death at controlled
publication boundaries, not interruption inside a kernel syscall, whole-upload crash publication, or power loss.

Uploads stage their input and metadata together in a private `.upload-` directory beneath the job store.
Before parsing or staging, JobStore rejects input above its 32 MiB read limit and takes an owned byte-array
copy. Metadata, declared size and persisted input all derive from that copy, so later caller mutation cannot
change what is published. This bounds the retained input per upload, not aggregate request memory or storage.
Before staging, the store creates missing directories, resolves the canonical store path, then opens and
forces that directory and each canonical ancestor through the filesystem root, in leaf-to-root order.
Every upload repeats confirmation, including when all directories already exist: a prior failed attempt
may have created them without completing confirmation. Failure to open or force an ancestor stops the
upload before private staging or final publication; existing jobs and newly created empty directories
are retained. There is no fallback that silently accepts unsupported directory-force operations.
The original configured path remains the metadata identity. Provisioning/durability of symlink aliases,
concurrent path replacement and noncooperating filesystem writers remain outside this confirmation
contract. Directory force calls on the tested local filesystem are not a power-loss qualification.
`JobStoreDirectoriesCrashTest` halts a benign child JVM before the first directory force, after the
store force, after its parent force, and after all ancestor forces. The parent observes the exact halt
marker and terminal exit, verifies that ordinary cleanup did not run and that the newly created store
contains no upload or private stage, then starts another JVM. That process must reconfirm the full
existing canonical chain and publish one complete input/metadata record. These are application-boundary
process-death tests; they do not interrupt directory creation or force inside a kernel syscall.
The input and metadata are forced before the directory is atomically renamed to its final job ID; the store
directory is then forced. Metadata records the final input path. Ordinary failures before publication clean
up the staging directory; failures after rename may leave a complete published job even when the caller
receives an error. Startup does not treat staging directory names as job IDs. Tests verify interrupted input
writes leave no partial job and preserve prior jobs. Power-loss injection, abandoned staging/temporary-file
reclamation, and the full supported-filesystem/ancestor-durability qualification remain open requirements.

The publication outcomes below apply to the existing atomic local-store protocol. “Visible” describes
process-observable state, not proof of power-loss durability.

| Boundary | Published state and failure handling |
| --- | --- |
| Store/ancestor preparation, before private staging | No candidate job is published. A preparation failure retains existing jobs and any newly created empty directories; retry repeats all confirmations. |
| Metadata before/during write, before/after file force, before replacement | The old published record remains complete. The candidate is private. Ordinary cleanup removes its temporary file; abrupt exit leaves it retained. |
| Metadata atomic replacement attempt | An exception does not prove whether replacement occurred. Re-read the published record before deciding its state; no non-atomic fallback or rollback is claimed. |
| Metadata after replacement, before/after directory force | The complete new record is visible. A force/confirmation error does not restore the old record or confirm durability. |
| Upload input/metadata writes and forces, before/after private-stage force | No final candidate job is visible. Existing jobs remain intact. Ordinary cleanup removes private staging where possible; abrupt exit retains it without promotion. |
| Upload atomic rename attempt | Any rename exception is an uncertain-publication outcome carrying the generated job ID, even if the destination is absent when checked. |
| Upload after rename, before/after store-directory force | The complete input and matching metadata are visible together. A confirmation error returns uncertainty and does not delete the published destination. |
| Upload after successful confirmation | Return the published job. This is one submitted upload's result, not deduplication of independently repeated submissions. |

For an uncertain upload, HTTP returns 409 with `Location` and a “Check job” link; JSON also supplies
`job_id`, `job_url` and `retry_upload:false`. Inspect that same job rather than automatically submitting
another upload. A missing or unreadable result leaves the outcome unresolved and requires operator
investigation; it does not establish rollback or authorize a duplicate-free retry. Explicit resubmission
can create another job. Job publication does not establish analysis completion or an accepted source revision.

The clean-commit consolidated run at `0cd6f6a` passed 100 tests with no failures/errors/skips on
Temurin 21.0.12+8, Linux 7.1.8 and XFS. Evidence is retained at
[the tracked manifest](evidence/web-job-recovery/20260905T142816Z-g5bs2nae/manifest.json) and matching JUnit XML reports with exact commands,
suite results, XML digests and runtime/filesystem identity. `JobMetadataPublicationTest` covers eight
exception boundaries; `JobMetadataCrashTest` covers eight abrupt-exit boundaries including a half-record;
`JobUploadCrashTest` covers fourteen upload boundaries including partial input/metadata. Fresh readers
verify complete old/new metadata, complete published inputs and matching metadata, unchanged existing
jobs, terminal child state and absence of ordinary cleanup after abrupt exit. HTTP uncertainty tests
verify the reconciliation response and exclude private I/O diagnostics. These prove #242's publication
outcome and complete-record criteria at the tested application boundaries. They do not close writer
ownership, safe reclamation, power-loss/kernel-I/O qualification or the entire recovery milestone.

`GET /api/recovery` exposes a read-only schema-v1 recovery inventory for #242. It reports retained
upload-stage and metadata-temporary counts, scanned entries, observed bytes as a decimal string,
uninspected entries and `inventoryComplete`, with `displayOnly: true`. It returns no paths, filenames,
file contents or I/O exception details. Inspection charges every encountered directory entry against
a 4,096-entry budget, counts at most 128 candidates and accumulates at most 64 MiB of regular-file
lengths. It reads attributes rather than file contents, scans one level inside private stages and job
directories, and does not descend into job reports. Descriptor-relative inspection does not follow child
symlinks. Unknown candidate layouts, inspection errors, unavailable secure directory streams or exceeded
budgets make the inventory incomplete; observed counts and bytes then give lower bounds. An oversized
file is omitted from the byte sum rather than clamped. `uninspectedEntries` counts encountered inspection
failures/unsupported entries, not the unknown number remaining after budget exhaustion.

This is an observation, not an atomic filesystem snapshot or a wall-time bound on filesystem I/O.
The configured root follows the existing store path contract; this does not fence raw filesystem writers.
A complete inventory says only that the scoped scan finished, not that candidates are abandoned or safe
to delete. No files are reclaimed or promoted. Safe reclamation and aggregate storage quotas remain
#242/#71 requirements; #69 may display this summary without interpreting it as completed cleanup.
The web workbench now renders this summary when candidates are retained or inspection is incomplete,
including incomplete scans with zero counted candidates. Incomplete results use an explicit lower-bound
label and explain that additional files or bytes may remain. Complete results still state that retained
files may belong to active work. The panel links to the JSON summary, omits private names and contents,
and reports that no files were deleted. A complete empty scan omits the panel. Refresh performs a new
bounded scan; the job list and recovery inventory are separate observations, not an atomic snapshot.
The metadata and upload abrupt-exit tests also compare the inventory against the actual retained files
after each child JVM terminates. They assert exact candidate counts and byte totals, then verify that
interrupted-job recovery leaves the inventory and private file contents unchanged. A metadata temporary
inside an upload stage contributes to that stage's byte total; the separate metadata-file counter covers
temporaries within published job directories. These checks establish diagnostic coverage for those
controlled crash layouts, without establishing abandonment or permission to reclaim them.

`JobUploadCrashTest` halts a benign child JVM at fourteen controlled input/metadata write, force and
directory-publication boundaries. Before final rename the candidate remains a private stage; afterward a
fresh store sees a complete input and matching metadata. Existing jobs remain unchanged and recovery does
not promote private stages. This covers application-boundary process death, not power loss, interruption
inside kernel I/O, safe stage reclamation or uncertain-response retry deduplication.

Once the final upload-directory rename is attempted, a failure is reported as
`UploadPublicationUncertainException` with the generated job ID. This includes an exception from rename
itself; it does not assume that an exception proves the destination is absent. The web endpoint returns
HTTP 409 with a `Location` for inspecting that job. JSON clients receive `upload_publication_uncertain`,
`job_id`, `job_url`, and `retry_upload: false`; the HTML response offers a Check job link. Underlying I/O
error text is excluded. Inspect the referenced state before another upload; this is not an exactly-once
retry protocol, and a missing record after a crash still needs recovery reconciliation.
`UploadUncertaintyHttpTest` exercises the shared production upload handler over local HTTP with a
directory-confirmation fault. JSON and HTML both return 409 with the same review location as the complete
published job, no private I/O diagnostic and no `Retry-After` header. The fixture verifies each submitted
request creates one job; it does not qualify uncertain-response retry deduplication.

`web --listen-backlog` requests a TCP listen backlog of 64 by default and accepts values from 1 to 4096.
Invalid values fail before the server binds or opens job storage. The underlying TCP implementation controls
overflow refusal or dropping, as described by the [JDK HttpServer contract](https://docs.oracle.com/en/java/javase/21/docs/api/jdk.httpserver/com/sun/net/httpserver/HttpServer.html).
This setting covers connections waiting to be accepted; it does not cap already accepted connections,
idle keep-alive connections, request duration, or stored uploads. Those bounds remain required under #71.

## Reproducing the web job recovery matrix

The selected storage/web classes are declared in `SUITES` in
`scripts/verify-web-job-recovery.py`. Required case names come from each class's literal zero-argument
`@Test` declarations. The corpus covers publication, controlled JVM exits, ownership/shutdown,
retained-file inventory and HTTP presentation; it also retains supporting integration checks. A complete
case inventory supplies the inputs to the supported fault/configuration acceptance audit.

### Reuse existing core reports

Primary Actions verification reuses the core JVM invocation. While its reports are still at their
original location, the report-only command is:

```sh
python3 scripts/verify-web-job-recovery.py \
  --reports build/test-results/test \
  --output build/web-job-recovery-inventory.json
```

Use `build/test-results/full-suite` after the CI retention step renames the directory. For downloaded
reports, point `--reports` at their repository-local `test-results/full-suite` directory. `--reports` and
`--output` must be supplied together and resolve inside the repository. This mode inspects XML without
invoking Gradle and permits unrelated core suites alongside the required corpus.

The schema-3 inventory records every required method, declaration-source commitment, suite XML
byte/hash commitment, actual outcome and matching per-case configuration record. Missing, duplicate,
malformed, failing or skipped required cases and missing/misbound records fail verification. Retain the
CI checkout/compile evidence separately: the inspector's source snapshot does not authenticate which
source produced supplied reports.

### Run an isolated reproduction

From a provisioned checkout with cached Gradle dependencies, run:

```sh
python3 scripts/verify-web-job-recovery.py
```

This offline mode invokes Gradle for the declared corpus, with fresh JUnit/HTML reports, Gradle output,
JVM temporary storage and a schema-2 terminal manifest under a unique
`build/web-job-recovery-verification/` directory. Fixture factories retain their repository-local roots
and explicit parents; those roots need not be inside the invocation's evidence directory. Their actual
filesystem observations are attached to their own case records.

The manifest retains source commit/tree, dirty-worktree and tracked-diff bindings, exact command,
declaration/report commitments, observed runtime/filesystem details and outcomes. Use a clean committed
checkout; the tracked-diff digest does not capture untracked source contents. The runner disables test
output reuse and refuses nonzero builds, unexpected/missing/duplicate suites, malformed or empty
reports, failures, errors, skips and missing case configuration. An interrupted run without a terminal
manifest is incomplete. Its lock serializes this runner; keep unrelated Gradle invocations separate.

Both modes keep no-root cases and unsupported block-size observations explicit and retain
`fullMatrixQualified=false`. Record the tested native-host architecture, filesystem properties,
fault/restart boundaries and unsupported/skipped cases in the acceptance matrix. The store contract
admits `amd64`/`x86_64` and `aarch64`; compiler-target coverage does not establish native-host coverage.
Observed fixture facts do not grant immutable-host, process execution or safe reclamation authority.
Neither mode selects the patch reproduction lane or certifies B-series release readiness.

## What left with the external-agent client

The former client started an Agent Client Protocol agent inside the sandbox and exchanged JSON-RPC messages with it.
That code is gone: the harness, its protocol session and pipes, the permission answers, the preflight, the
authentication and configuration inventories, and the provider broker with its TLS code. The settings `ACP_HARNESS`,
`ACP_CONFIG_FILE` and `--harness` are refused with one fixed message before any configuration is read; see
[the agent execution contract](agent-execution-contract.md).

Receipts, archives and repair histories that earlier runs wrote stay readable. Their readers and verifiers are
unchanged, and frozen copies under `src/test/resources/archive-compat/` keep them tested. The writer for that receipt
format left the program with the client. The reconstruction, repair and patch workflows write a receipt for the
built-in route only. Provider evidence of any other kind is a defect in the caller: the workflow stops with a fixed
internal error and does not continue without a receipt. The tests keep a copy of the old writer so that the readers
can be checked against receipts with chosen contents.

The Agent Client Protocol library is no longer a dependency. The brokers and the built-in tools exchange small value
types that `decompengine.acp` declares itself, with the same names and fields as before
(`ReadTextFileResponse`, `CreateTerminalResponse`, `AcpExpectedError` and the like). `AcpExpectedError` is still the
checked refusal a broker throws. Tests pin three places where a coroutine cancellation stays a cancellation and does
not become a refusal: a terminal wait that is cancelled, a captured file read whose caller was cancelled, and a
cancellation that a broker call raises inside a built-in file tool. This does not hold everywhere. A cancellation
that arrives while a terminal is being created is recorded as `LAUNCH_FAILED` and reported as a refusal, as it was
before this change. The coroutine library the brokers use is now declared directly, in the version that was locked
before.
