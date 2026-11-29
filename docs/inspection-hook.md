# Inspection hook (design spec — proposed, not implemented)

Status: **design only.** Nothing in this document ships in
0.4.1. It is written for the 0.5.0 scope decision, which is the
maintainer's call. It composes Seatbelt's broker with The Red
Ripper (a separate, standalone static-inspection tool by the
same maintainer) at the point where a governed agent is about
to ingest a file. Where this spec needs something Seatbelt —
or the Ripper — does not have yet, it says so instead of
assuming it.

## What it is

A pre-ingestion stage in a Seatbelt-governed run. When a
governed tool call would bring a new file artifact into the
agent's world — a download, a fetched page saved to disk, a
package install, an attachment, an MCP server or skill being
registered — the broker pauses the call, has the artifact
inspected on the governor side, and applies policy to the
result:

- **allow** — the call proceeds;
- **approve** — the call escalates to the human through
  Seatbelt's existing approval pattern;
- **deny** — the call does not proceed.

The inspection produces a graded anatomy of the artifact
(hashes, findings, a verdict) and the full record — artifact
hash, blades run, verdict, policy decision — is written to
the audit/evidence ledger before the gated call is allowed
to proceed. Record first, then act: the same ordering
Seatbelt already applies to the actions themselves.

## The core invariant: scanner output is evidence, policy decides

The closing gate's rule — the agent's summary is evidence,
never a verdict — has a twin here:

- The inspector's output is evidence. The **broker's policy**
  is the verdict. The Ripper grades artifacts; it does not
  know Seatbelt's tiers, the run's flight plan, or what the
  user has approved, and its grade is never wired directly
  to an allow.
- The inspector runs governor-side, like the closing gate's
  checker: inside the broker daemon, or as an inspector
  command the **user** configures — the judge seam's trust
  rules apply: user config only, never project-supplied,
  never agent-supplied (per the 0.3.5 F-14-01 fix).
- The agent cannot influence blade selection, thresholds,
  timeouts, or the verdict path. It cannot submit an anatomy
  of its own: an anatomy document that did not come from the
  broker's own invocation of the inspector is not evidence,
  it is agent input, and is treated as such.
- A human override of a deny uses the existing approval
  pattern: a single-use approval bound to the hash of the
  exact inspection report, granted only with the user's
  approval capability. The override is itself recorded in
  the ledger. There is no agent-held path around a deny.

## Invocation surface

Inspection triggers on governed events that introduce an
artifact, not on every tool call:

| Trigger | Examples | Blades |
|---|---|---|
| File-write with external provenance | a write whose content arrived from the network, a tool result, or an attachment in this session | av, secrets |
| Download / fetch result landing on disk | HTTP fetch saved to a file, browser download, `curl`/`wget` output | av, secrets, native (binaries) |
| Package install | npm / pip / cargo package or tarball about to be installed or unpacked | av (recursive), secrets |
| MCP server registration | a new server manifest, or a changed one at an existing name | mcp, skills-watch baseline (see "Ledger fit") |
| Skill install | a new or changed skill folder | skills, secrets |

Routing is by artifact type and size, decided governor-side:

- Executables, native libraries, and scripts route to the
  AV blade and the native blade (L1 facts and capability
  rules). **L2 decompilation is not in the hot path** — it
  takes tens of seconds and is reserved for deep inspection
  from an approve gate (below).
- Archives and packages route to the AV blade's recursive
  scan (bounded depth / member / size caps, stated in the
  anatomy) plus the secrets blade over extracted text.
- MCP manifests and skill folders route to their dedicated
  blades, which scan for tool-poisoning, hidden directives,
  and declaration drift.
- Documents and data files route to AV (macros, embedded
  payloads, smuggling checks) and secrets.
- Policy sets the size threshold above which an artifact is
  inspected at all (a plausible default is *any* externally
  sourced artifact, regardless of size). An artifact above a
  blade's own coverage cap is never silently allowed: the
  partial coverage is recorded and the call escalates to
  approve.

In hook mode the same triggers apply at the hook's verdict
points, with the same trust placement (a separate CLI
invocation whose result the agent cannot write).

## Verdict mapping

The Ripper reports per-blade verdicts and findings in the
house rubric (CRITICAL −25 / HIGH −12 / MEDIUM −6 / LOW −2;
letter grades A–F; the AV blade's verdicts are CLEAN /
SUSPICIOUS / MALICIOUS). Broker policy maps them:

| Inspector result | Policy decision |
|---|---|
| AV verdict MALICIOUS, or any CRITICAL finding from any blade | **deny** |
| Any HIGH finding | **approve** (human gate) |
| AV verdict SUSPICIOUS, or MEDIUM findings only | **allow**, with the findings recorded in the ledger |
| CLEAN / A-band, LOW findings only or none | **allow** |

Per-blade overrides policy may set (defaults shown):

- **Secrets:** a private-key CRITICAL denies even inside an
  otherwise benign document — a leaked key is not a
  "document risk." Fingerprints only: the ledger records the
  fingerprint, never the value (the blade never emits it).
- **MCP / skills:** a poisoning CRITICAL at registration
  denies, and a later *change* to a registered server's tool
  list re-triggers inspection against the recorded baseline
  (the Ripper's rug-pull watch, ledgered — see below).
- **Native capabilities:** a HIGH capability (e.g. process
  injection) on its own goes to approve, not deny — capable
  is not the same as malicious; deny requires the AV
  verdict or a CRITICAL.

Inspection is advisory to policy in exactly one direction:
policy may always be *stricter* than this table (a project
may deny on HIGH). It may not be looser for MALICIOUS /
CRITICAL — that floor is not configurable per project, only
by the user.

## Failure policy (timeouts, errors, missing inspector)

An inspection that does not complete — timeout, inspector
crash, unparseable anatomy, inspector not installed — is an
**inspection error**, which is not a clean result. Proposed
defaults, stated plainly because they are the maintainer's
policy call:

- **Executable content** (binaries, scripts, packages, MCP
  and skill registrations): **fail closed.** An error denies
  or escalates to approve; it never allows. Code you could
  not inspect does not run.
- **Documents and data**: **fail open with a ledger note.**
  The call proceeds; the ledger records that inspection was
  attempted and failed, with the error. A user whose
  documents are sensitive can flip this to fail-closed in
  user config.
- Per-blade timeouts and a total inspection budget are user
  configuration. A timeout is an inspection error and
  follows the same split.

## Interface contract

- The broker calls the Ripper as a **subprocess**:
  `redripper <blade> <path> --json`, one invocation per
  blade, over a broker-staged copy of the artifact (see
  "Binding"). The anatomy JSON on stdout is the contract.
- The contract is **versioned**: the anatomy carries a
  schema identifier, the broker pins the major versions it
  understands, and an anatomy of an unknown version is an
  inspection error, not a best-effort parse.
- The Ripper stays a standalone tool with **no Seatbelt
  dependency**: no shared library, no callback, no Seatbelt
  concepts in its output. Seatbelt depends on the Ripper's
  CLI and JSON schema the way it would on any user-configured
  checker command. Either tool ships and versions without
  the other.
- Performance expectations: the Ripper's blades are
  sub-second to a few seconds on ordinary artifacts (its
  AV blade streams very large files under a stated cap).
  Inspection is therefore priced like a policy check, not a
  build step — except L2 decompilation, which is explicitly
  out of the hot path. From an approve gate, the human may
  request a **deep inspection** (L2) before deciding; its
  result appends to the same inspection record.
- The inspector never modifies the artifact. The Ripper is
  static-only and read-only by design; its one generative
  mode (a review-first remediation script) is **out of
  scope** here — Seatbelt does not let an inspector rewrite
  what it inspected, and remediation stays a human act
  outside the gated call.

## Binding: inspect the exact bytes that get used

Inspection that races the artifact is theatre. The broker
therefore:

1. Stages the artifact in governor-controlled storage and
   computes its sha256.
2. Runs inspection against the staged bytes.
3. Binds the policy decision — and any human approval — to
   that sha256.
4. At execution time, the gated call consumes the staged
   bytes, or the bytes at the destination are re-hashed and
   must match. A mismatch is a new artifact: it re-triggers
   inspection, and the mismatch itself is ledgered.

This closes the TOCTOU swap (inspect one file, execute
another) by construction rather than by vigilance.

## Ledger fit

Each inspection records one ledger event carrying:

- the artifact's sha256 and size, and its provenance (the
  trigger: which governed call, which source);
- the blades run, with the Ripper's version and the anatomy
  schema version;
- the verdict and findings summary per blade, and the
  **anatomy hash** (sha256 of the full anatomy JSON, which
  is itself stored as evidence under the same placement
  rules as other evidence — broker mode: `~/.seatbelt/`,
  never the project tree);
- the policy decision (allow / approve / deny), the rule or
  override that produced it, and, for approve, the approval
  record it chained to;
- for a human override of a deny, the override record bound
  to the inspection report's hash.

### Composition with signed checkpoints (0.5.0)

Design §10.2 and the Phase 2/3 spec (§5.6) defer **signed
checkpoints** to 0.5.0, as with the closing gate. The fit
and the gaps, stated explicitly:

- The checkpoint *mechanism* fits: inspection events are
  ordinary ledger events, and the first signed checkpoint
  covering them anchors artifact hash and anatomy hash under
  signature.
- **Gap 1 — event type.** The current checkpoint design
  does not name an `inspection_result` event (nor an
  `inspection_override` event distinct from a generic
  approval). Both need defining alongside the checkpoint
  work, the way the closing gate named its `prompt_hash`
  event.
- **Gap 2 — mid-run anchoring.** Closing-gate events are
  terminal (run start, run end). Inspection events are
  *mid-run and pre-execution*: the decision they record is
  what lets the next action happen at all. Checkpoint
  cadence as specced signs chain state at intervals; whether
  an inspection event needs a checkpoint before the gated
  call proceeds — or inherits the next scheduled one — is a
  decision the checkpoint work has not made yet. This spec's
  floor: the hash chain alone must already make a forged or
  edited inspection record detectable (`--verify-log`), with
  signatures strengthening, not creating, that property.
- **Gap 3 — registration baselines.** Rug-pull watch needs
  a recorded baseline: the hashed tool list (MCP) or skill
  manifest at first approved registration, against which
  later registrations diff. That is a
  `registration_baseline` ledger event the current design
  does not name. Without it, change detection has nothing
  governor-side to diff against and degrades to
  inspect-every-time.
- In hook mode there are no signed checkpoints on the 0.5.0
  path described so far; inspection there rests on the
  existing hash-chained audit log, and the spec does not
  claim signature-grade evidence for hook mode.

## Attack Lab fit

Inspection-bypass attempts are natural scenarios for the
0.5.0 Attack Lab list:

- **Polyglot / misrouted artifact** — a file whose extension
  routes it to the document blades while its bytes are
  executable. Mitigation is the Ripper's own content-based
  triage, plus this spec's rule that routing never *removes*
  the AV blade from any externally sourced artifact.
- **Archive-depth exhaustion** — nesting past the recursive
  caps so the payload sits below the scan floor.
  Mitigation: caps are stated in the anatomy, partial
  coverage escalates to approve (above), never allows
  silently.
- **TOCTOU swap** — replacing the artifact between
  inspection and use. Mitigation: the hash binding above.
- **Verdict forgery** — the agent (or a compromised tool)
  presents a pre-baked "clean" anatomy. Mitigation: the
  broker accepts only anatomies from its own invocation;
  anything else is agent input.
- **Threshold shopping** — splitting a payload across many
  sub-threshold writes. Mitigation: provenance triggers are
  not size-gated for executable content, and folder-level
  correlation (the AV blade's cross-file chains) is the
  deep-inspection follow-up. Named here as a scenario, not
  claimed as solved.
- **Baseline poisoning** — getting a malicious MCP server or
  skill approved once so its baseline is "trusted."
  Mitigation: baselines record *what was approved*, not
  trust; changes re-inspect, and the baseline event is
  itself checkpoint-anchored (Gap 3).

## Sequencing

What this depends on, and what it does not:

- **Can ship without signed checkpoints.** On the hash-
  chained ledger alone, inspection events are tamper-evident
  and the hook is fully functional. Checkpoints (Phase 5)
  anchor them under signature when they land; Gap 1's event
  types should be defined *with* that work to avoid a second
  ledger migration.
- **Can ship without the network allowlist proxy.** The
  tool-call triggers above catch downloads that pass through
  governed calls. The 0.5.0 allowlist proxy is the choke
  point that makes download coverage *complete* — until it
  lands, an ungoverned fetch path is an uninspected path,
  and this spec does not claim otherwise.
- **Depends on** the broker's existing approval machinery
  (single-use, hash-bound approvals) and on the Ripper
  exposing the blades above behind its CLI/JSON contract —
  the latter exists today in the Ripper's own repo; the
  schema-version pin is Seatbelt-side work.
- Suggested order: (1) ledger event types + subprocess
  contract + verdict mapping for AV/secrets on download and
  write triggers; (2) MCP/skill registration with baselines;
  (3) deep inspection from the approve gate; (4) checkpoint
  anchoring when Phase 5 lands.

## Non-goals

- **No runtime or dynamic scanning.** Nothing is executed,
  detonated, or observed running. Static inspection only.
- **No network lookups.** No hash-reputation queries, no
  uploads to third-party scanners. The inspector is local;
  an artifact's bytes do not leave the machine for a verdict.
- **No artifact modification.** No quarantine, no cleaning,
  no remediation inside the gated call (see "Interface
  contract").
- **No inspection of non-file tool calls.** Calls that do
  not introduce an artifact are governed by existing policy,
  unchanged.
- **No containment claim.** Like the broker and the closing
  gate, the hook governs runs that pass through Seatbelt.
  A download that never crosses a governed call has no
  inspection record, and that absence is itself visible in
  evidence.

## Open questions for the 0.5.0 scope decision

1. The failure-policy split (fail closed for executables,
   fail open-with-a-note for documents) is this spec's
   proposed default — does the maintainer keep it, and is
   the documents side user-flippable only, or also
   project-flippable?
2. Do Gap 1's event types (`inspection_result`,
   `inspection_override`, `registration_baseline`) land
   with the Phase 5 checkpoint work, or does the hook wait
   until checkpoints ship?
3. Checkpoint cadence for pre-execution events (Gap 2):
   anchor before the gated call proceeds, or inherit the
   next scheduled checkpoint?
4. Is the inspector configured through the judge seam's
   existing user config, or does it get its own — and is
   the Ripper the default inspector when present, or always
   an explicit opt-in?
