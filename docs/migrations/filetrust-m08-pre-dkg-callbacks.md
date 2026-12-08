# PRE expiry and DKG callback reliability

This change needs a coordinated new development contract generation. Updating
an ABI does not update an existing deployment. Preserve older generations'
stakes, escrows, claims and settlement routes; do not import historical failed
actions as if their assessment or backing were known.

## PRE expiry

TElGv2 keeps the original fully funded admission, deadline, absence/activity
rules and compensation formula. Configured reputation and compensation actions
have independent outcomes under the existing access-request ID and Guardian:
None (0), Applied (1), Credited (2), Skipped (3), transient Pending (4), or
Unassessed (6). None means the program/action was not applicable. For
compensation, a known zero amount or zero stake is Skipped; an unavailable
assessment is not a successful zero. A compound reputation update may still be
Applied when its original monetary charge is forgiven at zero stake; Skipped
there means its event was already handled. Original dependency addresses are
retained in the outcome record.

The mandatory ACL release and principal refund are atomic with expiry. An
unrelated compensation-assessment or reputation failure no longer prevents a
valid refund. A failed mandatory refund rolls back all nested deductions,
credits and reputation updates, allowing the original expiry transaction to be
retried without extending its deadline or duplicating effects.

The existing authorized StakingManager `slashTo` transfers capped compensation
to TElGv2 in a self-only execution frame. Only funds actually received enter its
payment/credit accounting. The original requester receives payment, or retains
a fully backed `preCompensationCredit` if that wallet rejects delivery. Anyone
may trigger `withdrawPreCompensationCredit(recipient)`, but cannot substitute
another beneficiary. Failure preserves credit; success clears it once. Funds
have already left stake, and remain separate from RewardManager's principal
refund claims and VK-dispute credits. No historical stake collection is added.

The StakingManager `StakeSlashed` event names TElGv2 as the immediate payment
destination on this path. It is not evidence that the final requester already
received cash. Inspect the TElGv2 outcome and current credit balance; Credited
is a historical funding result, not a current outstanding balance. Principal
refund delivery/claims remain in RewardManager. A successful expiry receipt
does not imply that every reputation consequence was applied.

The receive hook only accepts the configured staking callback during this
execution. Reentrant expiry/credit withdrawal and external calls to self-only
execution hooks fail. Callback budgets reserve bookkeeping gas; ordinary
estimation must cover them. No transaction/block gas limit changes are needed.

## Assessed Guardian reputation payments

The keyed ReputationManager methods `recordPreFailureFor`,
`recordDkgFailureFor` and `recordVerifiedDkgComplaintFor` reuse its existing per-caller/function/subject/
event deduplication. Their counters, points, serious thresholds and complaint
fine credit arithmetic match the original methods. Successful duplicate calls
return Skipped without another score update or deduction.

StakingManager `slashGuardianPenaltyWithCredit` uses the existing authorized
slasher boundary and treasury. Complaint fines retain their original admission
ceiling; serious-point charges retain the original ordinary stake cap. Only
actual deductions can create `guardianPenaltyCredit` for the treasury selected
at assessment. These backed funds are separate from stake, VK-dispute credits,
DKG attempt budgets/bonds and requester compensation. Anyone can deliver them
with `withdrawGuardianPenaltyCredit(originalRecipient)`; changing treasury does
not redirect old credits. Failed payment preserves credit and successful
withdrawal consumes it once.

For a compound reputation consequence, Credited means that the reputation
update succeeded and an actually deducted treasury payment was retained as
credit. It does not mean reputation is pending or that the treasury has cash
already. Inspect current StakingManager credits separately. Unknown assessment
or revoked authority still rolls back the compound callback and is Unassessed.
Legacy unkeyed reputation and non-M08 slashing methods keep their original
atomic payout behavior. No historical monetary replay endpoint is added.

## DKG

Authenticated encrypted-share judgments retain their proof checks, identities,
deadlines, exclusion rules and financial attempt isolation. A complaint outcome
records its original reputation dependency and None (0), Applied (1),
Credited (2), Skipped (3), or Unassessed (6). Failed compound callbacks are not reported as
applied. There is deliberately no new complaint replay endpoint: current stake,
rates and accumulated scores cannot reconstruct an unknown historical charge.

DkgAttemptController's pinned reputation callback isolates execution and return
decoding in a self-only frame with its existing pending marker. A no-code dependency
no longer causes a typed-call failure outside the catch to roll back valid
attempt settlement. Existing escrow work credits, accepted-bond compensation,
unused-budget refunds and bond return remain their atomic, once-only routes.
Their backed claimant withdrawals retain the original claimant's authorization.

`syncReputation` now permits only the existing unconditionally free first DKG
failure warning, and only while the original reputation manager still reports
zero recorded DKG failures. That counter never decreases in the approved
implementation, and the warning returns before any monetary assessment under
all settings. Restoring a callback therefore cannot collect an old unknown
penalty from a new deposit, or reinterpret an earlier warning after another
failure was recorded. Current callback authorization remains required.

`reputationRecoveryState` is None (0) when no report is pending, Pending (4)
when this provably nonmonetary retry is available, and Unassessed (6) otherwise.
Unassessed historical consequences remain pending and cannot be replayed as
new monetary assessments. Synchronous original-event charges use the funded
fallback; only fixed-recipient credit delivery and the safe warning can retry.
Do not interpret pending reports as effective enforcement or returned credits
as delivered cash. Collecting additional unknown historical penalties needs an
approved original-assessment/backing policy, not a generic retry system.

## Compatibility and privacy

Existing selectors and storage prefixes remain. TElGv2 and the DKG dispute
manager append outcome/credit state. StakingManager appends the separately
backed Guardian credit pool; controller and ReputationManager layouts are unchanged.
Deploy and bind the family through the existing governance/deployment workflow,
regenerate actual ABI/address/runtime manifests, and retain signed-release
verification. Do not silently substitute new dependencies in old records.

New records reuse admitted PRE request/Guardian or authenticated DKG dispute
identifiers. They do not add a VK identity, VK-to-requester index, or active
DO-to-VK directory. All contract storage and self-call calldata are observable;
private variables are not a confidentiality mechanism. Broader pre-existing
privacy and historical-context findings are outside this correction.

No proof circuit, verification key, public input, consensus setting, economic
formula, compiler setting or bytecode budget changes are part of this update.
