# ADR 0032: Keep verdicts deterministic, additive, and fail-closed

- Status: Proposed
- Date: 2026-11-25
- Related: ADR 0023, ADR 0028, ADR 0030

## Context

The scanner combines static findings, guest behavior, host-side evidence, and
an optional model. A scoring system must be explainable, reproducible, and
unable to turn missing or inconsistent telemetry into a Safe verdict.

## Decision

Version deterministic rules and their configuration. Each finding has a
stable rule identifier, severity, evidence references, and a bounded additive
score contribution. Cap the final score at 100 and retain the contributing
reasons. High-confidence malicious rules determine Malicious regardless of
the score. A versioned upper threshold may also determine Malicious; the
middle band is Suspicious.

Safe is permitted only when no medium-or-higher finding exists and integrity
is healthy: the guest is alive, protocol is valid, event loss is below the
approved limit, host/guest evidence has no unresolved mismatch, and execution
completed or reached an explicitly defined steady state. Low activity or
immediate exit is a report note, never positive evidence by itself. Any
missing report, timeout, unsupported type, static-analysis/rule failure, or
unresolved integrity condition remains unpublished and cannot default to Safe.

The deterministic rules analyzer is authoritative. A model receives only
bounded structured features and may raise concern; it cannot lower a
rule-based verdict. Model failure records `model_unavailable` and uses the
rules result. Natural-language generation, if later added, explains a verdict
already decided by rules and cannot affect scoring.

## Rationale

Stable rules and evidence references make decisions auditable and suitable
for a marketplace publish gate. Explicit health requirements distinguish
absence of evidence from evidence of safety.

## Consequences

- Rule IDs, severity, score contributions, and thresholds are versioned with
  the report and tested with benign corpus cases and signed simulators.
- Evaluation must report false-positive and detection measurements before a
  model can influence enforcement; the acceptable false-positive target and
  corpus ownership remain Gate 1 confirmations.
- Threshold values, event-loss limit, and steady-state criteria are
  intentionally not guessed here; they must be approved and locked in a
  versioned rules configuration before verdict implementation.
- Suspicious stays unpublished for administrator review; no administrative
  action bypasses ADR 0028's verified-Safe publishing invariant.
