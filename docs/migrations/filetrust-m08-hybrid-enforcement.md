# FileTrust VK-dispute enforcement generation

This contract generation adds funded VK-dispute payout credits and explicit
enforcement outcomes. It does not upgrade an existing deployed contract, change
proofs, or introduce historical debt collection.

## Deployment

Compile the canonical EVM tree with Solidity 0.8.38, viaIR, optimizer runs 1 and
Prague. Deploy the coordinated contract family with the existing deployment
script, permissions, governance handover and runtime/ABI manifest generation.
Staking slasher and reputation protocol lists are locked; the escrow dispute
binding and DKG escrow staking binding also prevent arbitrary replacement of one
address. Preserve old-generation funds and settlement routes. Do not import old
terminal disputes as if their missing assessments were known.

No existing network address, signed release selector or trust root should be
changed merely because these sources or ABIs are available.

## Outcomes

`StorageReceiptDispute.enforcementStatus(id)` returns whether an authenticated
enforcement record exists, packed states, original-context commitment, financial
amounts, original reputation points and original suspension deadline. The five
four-bit fields are, from least significant:

1. Direct stake penalty.
2. Admission compensation.
3. Compound reputation consequence.
4. Temporary registry suspension.
5. Existing deactivation decision.

State codes: 0 None/not applicable; 1 Applied; 2 Credited; 3 Skipped under an
existing zero/capped-stake rule; 4 Pending; 5 Blocked; 6 Unassessed; 7 Unfunded;
8 Expired. Not every state is emitted by every action in this generation.
An unknown assessment and its zero amount are **not** a successfully assessed
zero penalty. Credited is a historical funded-payment outcome, not a claim that
cash was delivered or that the credit remains outstanding today.

`EnforcementOutcome(id, states)` reports actual outcomes separately from the
valid judgment. Existing enforcement summaries report actual deductions and
completed reputation/restriction effects. A retry is not another offense and
does not repeat judgment events or increment offense counters.

## Funded money

Only the new VK-dispute path uses `assessVKDispute` / `slashForVKDispute`.
Existing non-VK `slash` and `slashTo` behavior remains atomic/push-only. A failed
recipient payment in the VK path retains exactly the deducted money in
`vkDisputeCredit(recipient)`, with aggregate `vkDisputeCreditLiability`.
This money is not stake and cannot back another withdrawal or slash.

Anyone can call `withdrawVKDisputeCredit(recipient)` to pay that same fixed
recipient. There is no alternate payee, caller fee or bounty. A refusing payment
rolls back the credit deletion; repeated successful withdrawal cannot pay twice.
Credits remain in their original StakingManager and do not follow a changed
treasury or a later deployment.

## Safe retries and blocked cases

`retryEnforcement(id)` only retries originally pending registry actions at their
original registry. It does not call money or reputation callbacks. Original
amounts/points cannot be repriced and later deposits cannot fund an older failed
assessment. Revoked authority is never bypassed.

A suspension retry preserves its absolute deadline, never shortens a longer
existing restriction and becomes Expired when its original window is over.
Expiry is not enforcement. A missing stake-exhaustion assessment is not a
permanent-removal decision. This generation does not resolve M-06 policy.

The `executeFinancial`, `executeReputation` and `executeRestriction` hooks are
self-only initial/retry execution boundaries, not public authorization or
collection routes. They isolate return-data decoding failures as well as
ordinary reverts, and roll back callee effects when decoding fails. External
operators must use `retryEnforcement`; they cannot invoke these hooks directly.

The initial enforcement checks that the transaction supplies applicable callback
budgets plus bounded bookkeeping gas. Otherwise it reverts atomically with
`InsufficientEnforcementGas`. This prevents `eth_estimateGas` from selecting a
low-gas path that succeeds only by starving a nonfatal callback. Callback budgets
do not change chain/block gas limits, and unused supplied gas is not consumed.

Reputation uses its existing event-deduplication namespace through a keyed
VK-dispute method. A successful compound callback applies once. If its monetary
assessment/callback fails, the dispute records Unassessed; it must not be replayed
against current balances or settings. Such approved unresolved outcomes remain
visible rather than being represented as paid.

## Privacy and monitoring

Only authenticated dispute/deletion/settlement context is used. Status/retry
interfaces contain no file-policy, CID, PRE request or requester identity. No
early W6 depositor lookup is performed; original escrow-linked settlement still
selects the real beneficiary. A context commitment is provenance, not a claim
of secrecy: all Solidity storage and transaction calldata are observable.

Do not publish private receipt/journal contents or require a DO/REQ to disclose
an active service relationship to trigger enforcement. Independent operators can
observe status and trigger fixed-recipient payments or registry retries. A valid
judgment/submission receipt does not mean all mandatory consequences completed.
The original principal refund remains required and atomic; an unrelated payout,
reputation or registry failure must not be confused with that refund failing.
