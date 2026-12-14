# B-02: new V2 bond funding window

For this generation, `depositEscrowBondV2` stores:

```
finalizeBy = signed registrationDeadline + finalizeRegistrationTimeoutSeconds
```

The configured timeout is read once at deposit (currently 600 seconds). Checked
arithmetic rejects overflow. Creation rejects unless `finalizeBy < serviceEnd`;
it does not lengthen the signed registration deadline or commercial service.
Unsuitable new terms must be rejected/requoted before accepting funds.

This reserves the full funding window after the latest permitted registration.
Funding remains an authorized, voluntary top-up by the original depositor; no
unpaid-price debt or later automatic collection is introduced. V1 bonds, fully
funded V2 deposits/batches, and existing records retain their original semantics.
Subsequent configuration changes do not rewrite stored cutoffs.

The registration cutoff is still binding while funding is open. The existing
worker checks registration time separately, including immediately before
broadcast/recovery. The DO now reuses authoritative registration classification
before automatically funding a new B-02 bond: only the original timely
registration qualifies; late, absent, unknown or unavailable evidence remains
pending without signing a top-up. This adds only private local/RPC checks, no
public party linkage. Already finalized/settled records and older funding
windows retain their recovery paths.

After the actual funding cutoff, approved B-01 default settlement still uses
only the deposited bond, original registered VK, original maturity and exact
M-07 current/historical proof. Existing deletion splits, principal refunds,
reclaim grace, beneficiaries, deduplication and storage obligations are unchanged.
Missing/late registration can still be resolved against its original signed
cutoff even while the later funding window is open.

## Deployment compatibility

This is a new direct-deployment generation, not an upgrade of existing code.
Use canonical deployment scripts and matching generated ABI/network bundles;
verify runtime hashes and reciprocal bindings. Existing contract addresses,
funds and historical obligations remain on their original deployments and
retain their recorded deadlines. Never substitute a recalculated deadline or
silently move an old obligation. An ABI update cannot upgrade a deployed escrow.

There are no new storage fields, selectors, events, signature formats, proof
inputs or cryptographic artifacts. Existing views already expose registration,
funding and service deadlines separately. Fleet and Standalone consume those
actual values; their shared runtime does not need a new timing assumption.
Signed release bindings require their existing authorized workflow and are not
repointed by this source publication.

E-01 PRE funding gas and E-02 PRE expiry gas/compensation remain independent
pending economic reviews. No pricing, compensation, staking or proof formulas
change here.
