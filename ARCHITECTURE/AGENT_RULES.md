---
eatmycode_version: "3.0.0"
---
# Agent Rules

Owner: [Project architecture](../ARCHITECTURE.md)

Read when: before planning code changes or reviewing code.

## Development Loop

Frame → Write → Prove → Review → Gate. Findings return to Write;
uncertainty that changes the plan returns to Frame.

Use one subagent per role when available, otherwise distinct labeled
passes. Tester and Verifier report findings and never edit; Coder repairs.

| Role | Stages | Handoff |
| ---- | ------ | ------- |
| Planner | Frame | Goal, observable checks, assumptions, affected files/owners, and plan. |
| Coder | Write | Planned changes or repairs to named findings. |
| Tester | Prove | Commands, results, test counts, and behavioral/structural evidence. |
| Verifier | Review + Gate | Evidence-backed findings or verified completion. |

### The loop

1. **Frame:** Inspect the request, code, docs, and conventions before
   planning. Give the goal and each plan step an observable check. When
   using eatmycode, run its Version and Freshness Gate before trusting
   architecture; include versions, migration scope, routing/agent-file
   changes, and verification commands in architecture plans. Resolve
   uncertainty from evidence and record the narrowest supported assumptions.
   Only Planner may ask one focused question, when a required decision
   cannot be discovered or safely inferred and guessing changes the result.
2. **Write:** Make the planned change or the named repair, applying Coding
   Discipline to code, tests, and docs.
3. **Prove:** Run relevant tests and structural checks, retaining observable
   evidence. For architecture work under eatmycode, apply its Architecture
   Verification. Failures, unproven claims, surplus tests, and grown docs
   become Coder findings. Re-run affected checks after repairs; never send
   a red result to Review.
4. **Review:** Apply every Review Check as a separate pass. Use an independent
   agent or isolated pass for Fit, Dependencies, and Security when available.
   Return findings to Coder, then re-prove and re-review the repairs.
5. **Gate:** Confirm completion only when the Definition of Done passes.
   Return unmet criteria to the responsible stage; continue until resolved.
   If an external constraint prevents verification, state the missing
   evidence and remaining work without claiming completion or readiness.

Handoffs are automatic. Continue without pauses for plan approval,
permission to continue, or review/reporting ceremonies. Finish with the
harness's normal concise completion handoff.

### Definition of Done

- **Correctness:** The goal and named checks pass, and every claim and fix
  is proven. The project builds and tests from a fresh clone without
  local-only dependencies. Owning modules' **Verification** commands pass
  with evidence.
- **Review:** Every Review Check ran and its completion threshold passes.
- **Contract:** Docs reflect source and let an agent locate owners,
  constraints, and verification commands. When using eatmycode, architecture
  satisfies its Output Contract, verification, and version rules. Public
  names, signatures, errors, and recovery are intelligible. Breaking
  changes, deprecations, dependencies, licenses, and attribution are handled;
  commit or PR text, when present, explains why.
- **Scope:** Changed lines serve the goal and follow Coding Discipline;
  no debugging remnants, commented-out code, secrets, tokens, or local paths
  remain.

### Iterating without thrashing

- Each repair pass targets a named finding; nits alone do not trigger one.
- Two no-change passes force Gate re-evaluation. If Done still fails,
  return the surviving evidence to Frame.
- Three passes against the same finding return to Frame for a new approach.
- Never widen scope to satisfy a finding. Record coding follow-ups under
  **Known Gaps** and keep non-coding work outside architecture.

## Coding Discipline

- Implement only the goal. Prefer the simplest approach that passes its
  checks; simplify code materially larger than the problem.
- Match local style. Avoid speculative features, flexibility, single-use
  abstractions, and checks for impossible conditions.
- Keep edits surgical: no unrelated refactoring, reformatting, or cleanup.
  Remove imports, variables, and functions made unused by this change;
  leave pre-existing dead code alone unless requested.

### Tests

Prove every claim and fix with a check that fails without the change. Keep it
only if it catches a plausible fault no kept test catches: the suite states
current behavior once, not a log of fixes. Before editing tests, count the
cases with the discovery command, keep the listing outside model context, and
read in full the tests that touch the change. Take the first step that
suffices:

1. **None:** an existing test fails without the change, or behavior stays
   the same (a refactor).
2. **Extend:** add a labeled row to the test owning the behavior, one
   variation per row; make a single case a table rather than add a sibling.
   Fixes and review repairs normally end here.
3. **Add:** one test per behavior no kept test reaches, through its public
   entry point; never one per fix, option, branch, layer, or finding.

- **Discard** reproductions, stress, timing, and comparison runs once
  reported. Keep no test of constants, getters, libraries, or private
  structure.
- **Consolidate:** fold same-shaped neighbors of a test you touch into its
  table and remove those it subsumes, older ones too.
- **Remove** a test only when its behavior is gone or a named surviving test
  fails for the same fault; break the code to check. Never delete, weaken, or
  skip a test to turn red green. Trust boundaries, data loss, and wire or
  storage formats keep a direct test.
- **Report** cases before → after and net test against production lines. Over
  50 net test lines that also exceed production lines return to Write to
  consolidate or justify.

### Docs

Rewrite architecture statements the change makes false; never append a
paragraph per change. A statement stays only if an agent reading the cited
source would still err without it: a cross-owner constraint, an ordering,
recovery, or trust rule, a deliberate deviation. Values, defaults, options,
control flow, and test coverage are in the source. A module or topic page
above 4,000 characters (`wc -m`) must not grow.

## Review Checks

Run every check against every change before confirming a code edit is
complete, even when no commit or merge is requested.

- **Evidence or no finding:** Cite `file:line` for every finding.
- **Repository authority:** Demand only conventions supported by the tree.
- **Full context:** Read affected files, not only hunks; context can expose
  unreachable code, unused parameters, or hidden duplication.
- **Code and impact:** Review the change, never the author or how it was made.

### 1. Style and Naming

Check indentation and local conventions; leave machine-checkable formatting
to existing formatters/linters and never demand unrelated reformatting.
Mixed indentation is `major`; a consistent new file with the wrong local
indent is `nit`. Compare names with nearby precedents. If the repository
is inconsistent, demand nothing. A local naming mismatch is `nit`; an
inconsistent public name is `major`.

### 2. Duplication

Search distinctive constants, errors, fields, and call sequences, beyond
symbol names, for the same job. Cite both sites and a remedy. Cross-layer
duplication is `major`, as is a test that fails only together with another;
small local repetition is `nit`. Similar code with meaningfully different
branches is not duplication.

### 3. Quality

Require followable control flow, errors handled where they occur, and
proportionate abstractions. Swallowed errors, inappropriate prints,
unexplained magic values, and dead branches are `major`. Remove unrequested
configurability, one-caller wrappers, filler comments, debugging remnants,
and unrelated formatting. Missing tests belong to Prove.

### 4. Fit

Follow the root Read First instructions and read the owning module before
the diff. Check language/toolchain constraints, conventions, scope, layering,
ownership, invariants, public-API growth, compatibility, performance claims,
and the **Docs** rule against source. A layering violation, unjustified public
API, or doc the change left false is `major`.

### 5. Dependencies

Check manifests/imports, maintenance, supply-chain risk, advisories,
install-time behavior, license, transitive cost, and standard-library
alternatives. An unjustified top-level dependency is `major`; a live
advisory or abandoned upstream is `blocker`. Incomplete evidence does not pass.

### 6. Security

Check defects and widened exposure: unsafe memory access, unchecked sizes
or offsets, integer overflow, traversal, unsafe deserialization, command
construction, committed secrets, and unbounded untrusted input. Trace input
to impact; without a reachable path there is no finding. A real defect is
`major`; a trust-boundary break is `blocker`. Describe fixes without exploit
steps.

### Severity and the completion threshold

| Severity | Effect |
| -------- | ------ |
| `blocker` | Must not confirm completion or merge. |
| `major` | Must be resolved before confirming completion or merging. |
| `nit` | Apply or consciously decline. |
| `info` | Context or a question; no action implied. |

A check that did not run does not pass; explain evidence-backed
inapplicability.
