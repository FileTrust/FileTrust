# Guardian history index generation

Status: validated development candidate; write/workflow performance budgets require
review before final M-11 acceptance and component publication. Follow the
[Engineering Efficiency Policy](../engineering-efficiency-policy.md).

`GuardianShareProof` keeps its existing two-argument constructor and deploys a
`GuardianPolicyIndex` bound to itself. For a new contract generation, bind
`AccessControlFT.setGuardianPolicyIndex(shareProof.policyIndex())` **before the
first Guardian registration**. The production deployment script does this and
checks reciprocal parent/ACL bindings. The index is an auxiliary ordered interval
index, not a financial ledger or a replacement for original evidence.

The ACL binding is one-time and refuses an index with prior registrations. Do not
bind a newly empty index over an existing history or treat missing registrations
as no obligations. The generation manifest includes the index address, and native
validation checks its deployed runtime against the compiled artifact. Existing
release signatures and deployment bindings do not authorize a new generation;
release binding updates remain a separate coordinated operation.

All original ACL and GuardianShareProof storage slots/types and old ABI entries
are retained. New fields are appended: ACL index at slot 25, share-proof index at
slot 26. The original PRE context and pending-obligation mappings remain at ACL
slots 23 and 24. RewardManager and StakingManager storage and formulas are
unchanged. Index/proof callbacks are atomic with their authoritative updates.

This is not a proxy upgrade or an automatic historical-data migration. A source
or ABI update does not modify deployed contracts. Existing contract generations
and their funded obligations, receipts, pending consequences and claims must
remain available at their original addresses until legitimately settled. Do not
copy monetary balances, infer missing obligations, reset proof outcomes or delete
historical keys as part of deployment. A future migration of live history would
need a separately verified complete rebuild and binding procedure.

An unbound candidate uses an exact full legacy-history fallback. That path preserves correctness but has linear cost;
it is not the scalable accepted deployment configuration. Do not market the
fallback or older deployments as having the new performance guarantee. GuardianShareProof retains its existing owner-authorized `setAccessControl`
setter. The helper must preserve current/previous ACL callback authorization and
exact unbound fallback during such a change. One-time ACL index binding rejects
prior registrations; switching the ACL is not a supported way to rebuild an
existing index. A scalable replacement requires a coordinated fresh generation.

Reporter keeps fresh missed-epoch judgments batched. An already partial outcome
uses the existing single `markMissedEpoch` entry point, which requires progress on
retry. Reporter confirms both completion flags from contract state; a successful
receipt alone is insufficient. A failed retry leaves the original outcome and
completed effects intact. No automatic replay changes penalty amounts, authority,
beneficiary, offense count or timing policy.

Applications retain existing history/eligibility APIs. Export the current ACL
and share-proof artifacts to their existing application locations and deploy the
matching full family. Guardian Fleet/Standalone protocol modules remain identical
apart from their established layout adapters. No cryptographic artifact, proof
format, fee formula, DO–VK or VK–REQ identifier is added by the index.

## Phase 4B-27B candidate

The optimized helper retains the parent's append-only registration IDs rather
than writing a second ID array. `Tree.ids` remains reserved at its original slot;
node ordinals must match the complete parent history. Tree nodes retain their
original two-slot layout. End updates build a temporary ancestor path sized by
AVL height, then propagate exact subtree maxima until no ancestor changes. No
persistent parent links or maintenance transaction are required.

A new tail mapping stores four uint64 first-attempt ordinals per word, indexed by
proof epoch divided by four. Existing uint64 node bounds apply. Other-policy and
unbound attempts retain the original per-epoch arrays; current key-epoch checks
and immutable parent proof evidence remain authoritative. Refreshing a policy's
key does not need another pointer to that same policy. This is a query summary,
not another proof, obligation, reward or penalty record.

ACL and GuardianShareProof slots and external ABIs remain unchanged. The new
helper has additional internal state and different creation code. These are
fresh-generation deployment changes, not an update to an already deployed
helper. Keep existing generations and their obligations available; no live
history import or automatic contract migration is provided. Final acceptance
and component publication remain gated on measured performance and P-01 approval.

## Phase 4B-27D policy-ID cache candidate

The complete-generation fast path now reads authenticated registration IDs from
an index-local ordinal mapping. It writes one policy ID per Guardian registration
without a duplicate dynamic-array length write. The original parent history,
reserved `Tree.ids`, two-slot nodes, registration order, coverage guard, temporary
ancestor paths and packed epoch summaries remain intact. Missing/unbound coverage
still uses the complete parent fallback; a zero-valued policy ID is not a cache
miss. The cache creates no new proof authority or reward eligibility.

The helper appends `_cachedPolicyIds` at slot 8. Its existing eight storage
entries and nested layouts are unchanged; ACL/GSP storage and all three external
ABIs are unchanged. This append-only compatibility is **not** permission to
replace code over populated old helper state: an old generation has no cache.
Use a fresh coordinated generation, bind before registration, verify every
runtime and reciprocal binding, and retain the original addresses and outstanding
obligations. No automatic live-history import or backfill is provided.

The matched lifecycle benchmark supports an optional
`FILETRUST_M11_POLICY_CACHE_TARGETS=1` reference guard for five Guardians, zero
completed history and 16/64 active policies. It checks both complete committee
rounds against the prior indexed recurring costs. Run with the canonical `node`
local test network and equivalent frozen reference artifacts, windows and clock;
controlled-verifier benchmark receipts are not genuine cryptographic acceptance.
These comparison guards do not approve P-01 or change an existing budget.

P-01 approval and final M-11 acceptance remain pending. Component publication is
held until explicitly approved; source or ABI changes do not update a signed
release binding or an existing deployment.

## P-01 approval — 26 December 2026

The founder explicitly approved the cumulative M-11 implementation selected at
`1eba1461787d00c5839403a94fc75f63bc06f966` within the Final Acceptance Report dated
18 December 2026. Earlier candidate/pending statements above record the design's
pre-approval stages. P-01 is now approved for the following scoped engineering
budgets and disclosed tradeoffs; publication/closure still requires verified
signed component commits and merges. It does not update an existing deployment.

The operating model is the existing 30-day default service with one accepted
Guardian proof per daily epoch across eligible policies, not one proof per policy.
Measured committees are 3/5/20, completed histories 0/16/64/256 and simultaneous
active-policy counts 1/4/16/64. Numeric budgets attach to the equivalent matched
fixtures; they are not new protocol caps or universal native Gas guarantees.

| Consumed-Gas review budget | 3 Guardians | 5 Guardians | 20 Guardians |
|---|---:|---:|---:|
| One Guardian registration | 430,000 | 430,000 | 430,000 |
| Last renewal consent | 500,000 | 750,000 | 2,650,000 |
| Complete renewal workflow | 1,000,000 | 1,500,000 | 6,000,000 |
| One authorized status update | 450,000 | 700,000 | 2,600,000 |

Retain the existing scoped 180,000 selection, 100,000 expired local poll/withdrawal
and 120,000 historical-gap guards. For five Guardians/H=0 retain complete first
and subsequent committee-round targets of 6,401,193/6,143,045 at K=16 and
20,714,170/20,456,010 at K=64; other matched recurring cases must not regress
against the frozen Phase27B reference. These are controlled-verifier benchmark
budgets, not native high-overlap transaction allowances. RPC estimation and the
existing sender margin remain; no block or transaction limit is increased.

Approval accepts the extra registration/cache storage, startup and short-service
costs, payer-specific renewal costs and historical-construction tradeoffs stated
in the acceptance report. High-overlap native performance, long-duration proof
campaigns and future fee affordability remain disclosed limitations, not claims
of measured Mainnet performance. Financial formulas, signed releases, trust roots
and production deployment settings are unchanged. E-01 and E-02 stay pending.
