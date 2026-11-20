# ADR 0023: Deterministic rules are authoritative

- Status: Accepted for design
- Date: 2026-11-20

## Decision

Static and behavior rules determine the minimum verdict. An AI analyzer receives
bounded structured features and may raise concern, but it may never downgrade a
rule-based verdict. Model failure is recorded as `model_unavailable`.

## Rationale

Attacker-controlled strings must not prompt-inject the model or manipulate a
verdict.

## Consequences

Reports must identify rule, model, scanner, and base-image versions. The model
is optional behind an `Analyzer` trait.
