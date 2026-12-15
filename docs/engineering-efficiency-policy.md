# FileTrust Engineering Efficiency Policy

Status: founder-mandated engineering acceptance policy, effective 15 December 2026.

This policy applies to every FileTrust component and future change: security
remediation (H/M/L), contracts, upgrades, features, applications, deployment,
packaging and maintenance. Functional success alone is not final acceptance.
Correctness, security, privacy, financial rights, performance and long-term
scalability must hold together.

## Baselines and reproducibility

Record the source revisions, dependency versions, compiler/optimizer/EVM policy,
configuration, input sizes and measurement method. Compare before and after using
equivalent workloads and state, including warm/cold storage, calldata and active
versus completed obligations. Keep unsuccessful attempts and raw evidence private.
Label estimates, measured gas, actual receipt gas and inherited results separately.
Do not present incomparable workloads or a short run as a stability result.

## Complete operational costs

Measure who pays and how often: deployment and initialization, admission/index
creation, normal processing, renewals, updates, expiry, cleanup, reports, retries,
withdrawals, claims and settlement. Include extra transactions, maintenance and
application/RPC work. An inexpensive read does not justify excessive preparation
or an unbounded maintenance obligation. Check CPU, memory, latency, disk and
network costs where applicable, alongside gas and fees.

## Scale and alternatives

Vary Guardian, VK, policy, file, request, committee and historical-record counts
relevant to the change. Separate lifetime history, simultaneous active work and
work in the queried epoch. Exercise out-of-order registration, overlap, gaps,
expiry, renewal, failures and restart. State asymptotic bounds and measured scale;
never call a history scan bounded because a small fleet passed.

Prefer the simplest correct implementation with reasonable cost. If overhead is
significant, compare plausible alternatives, including no-change costs and the
cost of initialization or migration. Do not remove historical evidence, omit
pending liabilities, truncate checks to a first page, weaken verification or
impose an arbitrary new capacity limit to obtain a better measurement.

## Operation-specific budgets and acceptance

There is no universal FileTrust gas ceiling. For each important operation record
its purpose, payer, frequency, supported scale, cold/warm conditions, maximum gas
or other resource/latency target, reference test and approval provenance. Existing
approved compiler, contract-size, gas and performance limits remain binding.

A gas increase requires a technical justification, comparison with reasonable
alternatives and an explicitly approved budget for that operation/workflow.
New proposed budgets must be labelled **proposed**, not silently approved by the
implementer. Exceeding an approved budget or lacking approval for a significant
increase is a review gate: report PARTIAL/BLOCKED or approval required, not an
unconditional PASS. Never relax assertions, stress levels or existing limits to
manufacture acceptance. Allocation or supplied transaction gas is not evidence
of actual consumption; measure both and explain safety margins.

## Compatibility and regression prevention

Preserve existing storage slots and types, interfaces, authorization, privacy,
financial obligations, recipients, historical evidence and application behavior.
Verify layout and ABI changes mechanically. A source change does not upgrade a
deployed address. Document new generation, binding and migration requirements;
never infer missing historical obligations or treat incomplete migration as empty.

Add deterministic functional and performance regressions for important paths.
Retain security assertions and test both successful and failed operations with
actual state and balances. Reuse earlier results only for unchanged code and
dependencies; identify affected checks requiring fresh execution. Distinguish
local controlled-verifier tests from genuine cryptographic/native-chain results.

## Required change and phase reporting

Every phase/change report must include the baseline, before/after table,
operation-specific approved/proposed budgets, scale tested, full workflow costs,
alternatives/tradeoffs, compatibility results, reproducible commands/evidence,
regressions, coverage limits and unresolved gates. Public reports and publication
must exclude keys, private identities, operational endpoints and validation state.
Reviewers must assess these items before final acceptance or publication.

The policy also applies to the separate pending Mainnet economic reviews:

- E-01: PRE funding gas, including 272,023 to 1,084,089 and the existing requester
  estimate. No pricing or allowance decision is implied by these measurements.
- E-02: PRE expiry gas, original REQ compensation and Guardian deductions.

Neither economic formula is changed by this policy or by Phase 4B-27.
