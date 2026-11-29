# Closing gate (design spec — proposed, not implemented)

Status: **design only.** Nothing in this document ships in
0.4.1. It is written for the 0.5.0 scope decision, which is the
maintainer's call. It adapts one pattern from pi-gauntlet
(staged gates; a closing check that confronts the finished work
against the original verbatim prompt) to Seatbelt's existing
machinery. Where this spec needs something Seatbelt does not
have yet, it says so instead of assuming it.

## What it is

An optional final stage in a Seatbelt-governed run. When the
agent declares its work complete, the gate — running on the
governor side, not inside the agent's session — loads three
things:

1. **The original task prompt, verbatim**, captured when the
   run started and made tamper-evident (see "Prompt record").
2. **The finished work product**: the final diff for code runs,
   or the run's action log for non-code runs.
3. **The run's own stage artifacts**: the flight plan if one
   was declared, the audit/ledger events for the run, and any
   test executions and their results.

The gate checks the work against the prompt, requirement by
requirement, and records one of three outcomes (pass,
pass-with-gaps, fail). Only a gate outcome — never the agent's
own declaration — can mark the run complete in the evidence
record.

## The core invariant: no self-approval

The agent that did the work cannot grade it. Concretely:

- The checker is a separate process and context from the
  working agent. In broker mode it runs inside the broker
  daemon (or as a checker command the **user** configures —
  the judge seam's trust rules apply: user config only, never
  project-supplied, per the 0.3.5 F-14-01 fix). In hook mode it
  is a separate CLI invocation whose result the agent cannot
  write.
- The agent may *request* a gate run and may submit its own
  summary as an input. Its assertions are evidence to be
  checked, never verdicts.
- The gate result is written by governor-side code to the
  audit chain (hook mode) or the evidence ledger (broker
  mode). Seatbelt's existing self-protection already denies
  the agent edits to those files; the gate report inherits
  that protection.
- A human override of a failed gate uses the existing
  approval pattern: a single-use approval bound to the hash
  of the exact gate report, granted only with the user's
  approval capability. The override is itself recorded in the
  ledger. There is no agent-held path around a fail.

## Prompt record

The gate is only as honest as its copy of the prompt, so the
prompt is captured before work begins:

- At run start (broker session open, or SessionStart / first
  gated invocation in hook mode), the governor side stores a
  **prompt record**: the prompt text verbatim, its sha256,
  a timestamp, and the capture source.
- Capture is recorded immediately as an audit/ledger event
  carrying the prompt hash, so later edits to the stored text
  are detectable: at gate time the text is re-hashed and
  compared. A mismatch fails the gate closed — a tampered
  prompt is a failed run, not a re-check.
- Prompts are the user's words and may contain anything the
  user typed; the record gets the same sanitization and
  home-directory placement rules as other evidence (broker
  mode: `~/.seatbelt/`, never the project tree).

## The check

The checker walks the prompt requirement by requirement:

- Where the prompt carries explicit structure (numbered or
  bulleted items), those items are the requirements, quoted
  verbatim. Where it does not, the checker derives
  sentence-level items and marks them *extracted* in the
  report, so a human can see which requirements were the
  user's words and which were the checker's reading of them.
- Each requirement gets exactly one status:
  - **met** — and only with a cited evidence anchor: a diff
    hunk, a ledger/audit event id, a test execution and its
    exit result, a file's presence at a stated path. **No
    anchor, no met.** A requirement the evidence does not
    touch cannot be argued into this column.
  - **partially met** — some anchors exist; the report names
    what is missing.
  - **not met** — evidence contradicts it, or the work it
    asks for is absent.
  - **unverifiable** — the available evidence (diff, action
    log) cannot settle it either way. Unverifiable is a
    reported outcome, never silently upgraded.
- The deterministic evidence checks come first and are the
  floor, exactly as with the judge seam: any language-model
  assistance in extraction or matching may add scrutiny, but
  it can never raise a status past what the anchors support,
  and it can never lower or suppress a not-met the anchors
  establish.

## Stage mapping

pi-gauntlet's stages, mapped to what Seatbelt actually has:

| Stage | Seatbelt equivalent | Status |
|---|---|---|
| brainstorm | — | **Out of scope.** Seatbelt governs actions, not ideation; nothing exists before a prompt and a session. |
| plan | Flight plan (`.seatbelt/plan.json`) declared scope; brain baselines | Real, partial. The gate reads the flight plan as an artifact when one exists; runs without one are still gated, against the prompt alone. |
| implement | The governed tool-call stream: hook verdicts, broker executions | Real. This is Seatbelt's core; the gate changes nothing here. |
| verify | Per-execution VERIFYING state (broker); test executions in the action log | Real but narrower than the gate. VERIFYING settles that *an execution* did what it reported. The closing gate is run-scoped and terminal: it settles that *the work* matches *the prompt*. The gate consumes verify-stage evidence; it does not redo it. |
| ship | The run's completion record | Adapted. Deploy/publish *actions* are already deny/escalate-tier tool calls and stay governed per-call. The gate's "ship" is the completion declaration itself: on fail, the run cannot be recorded complete, and the gap list escalates to the human. |

## Outcomes

- **Pass** — every requirement met, each with its anchor.
- **Pass-with-gaps** — no requirement not met, but some are
  partially met or unverifiable. The gap list is part of the
  record, not a footnote. The run may be recorded complete;
  the gaps stay in evidence.
- **Fail** — any requirement not met, a prompt-hash mismatch,
  or the evidence inputs missing (no diff and no action log:
  there is nothing to check, and "nothing to check" is a
  fail, not a pass). The run cannot mark itself shipped. The
  human gets the gap list through the existing ask/approval
  surfaces and can fix-and-rerun (the agent may request a new
  gate run after more work; every run appends a new event —
  earlier failures are never rewritten) or override as
  described above.

## Composition with signed checkpoints (0.5.0)

Design §10.2 and the Phase 2/3 spec (§5.6) defer **signed
checkpoints** to 0.5.0: signatures over the hash-chained
ledger's state, with external export and truncation detection
by checkpoint comparison.

The fit, stated explicitly:

- The checkpoint *mechanism* fits unchanged. The prompt
  record's capture event is an ordinary ledger event; the
  first signed checkpoint that covers it anchors the prompt
  hash under signature, and every gate event after it chains
  from the same history.
- The one addition the current checkpoint design does **not**
  yet name is the run-start event itself: a ledger event type
  carrying `prompt_hash` (and the gate's later
  `gate_result` events referencing it). Checkpoints as specced
  sign chain state, not run structure — so the gate needs
  that event type defined alongside the checkpoint work, not
  assumed from it.
- In hook mode there are no signed checkpoints on the 0.5.0
  path described so far; the gate there rests on the existing
  hash-chained audit log and `--verify-log`. The spec does
  not claim signature-grade evidence for hook mode.

Gate-bypass attempts — prompt tampering after capture, a
forged completion declaration, evidence-free "met" claims —
are natural scenarios for the 0.5.0 Attack Lab list.

## Non-goals

- **No vibes scoring.** There is no percentage grade and no
  quality judgment. Statuses are per-requirement and
  evidence-anchored or they do not exist.
- **Not a test runner.** The gate consumes test evidence the
  run produced; it does not invent, select, or substitute
  tests.
- **No blocking of interactive chat.** The gate is opt-in per
  run or project and fires at a completion declaration, not
  per message or per tool call.
- **No new network surface.** The checker is local. If the
  user configures a model-backed checker command, it is
  their command under the judge trust rules — Seatbelt
  itself still phones nothing home.
- **No containment claim.** Like the broker, the gate governs
  runs that pass through Seatbelt. A run that never opens a
  governed session has no prompt record and nothing to gate;
  the absence of a gate result is itself visible in evidence.

## Open questions for the 0.5.0 scope decision

1. Does the run-start `prompt_hash` event land with the
   Phase 5 checkpoint work, or does the gate wait until
   checkpoints ship?
2. Hook mode: is a gate whose evidence is hash-chain-only
   (no signatures) worth shipping, or is the closing gate a
   broker-mode feature?
3. Who can configure the checker command — user config only
   (this spec's assumption, following F-14-01), and does it
   share the judge seam's configuration or get its own?
