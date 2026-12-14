# Funded PRE context and share-refresh compatibility

This contract generation addresses M-02, M-03 and L-03. It requires the matching
Guardian Fleet, Standalone Guardian, DO and REQ interfaces. Publishing source or
an ABI does not update an existing deployed contract.

## Deployment boundary

Use the canonical complete-family deployment and its generated network-config
bundle. Revalidate runtime hashes, ABI hashes, authorized rewarders and reciprocal
bindings. Existing immutable and one-time bindings prevent treating the five
changed contracts as independently replaceable components of an old deployment.
Do not change compiler settings, contract-size budgets or signed release bindings.
The interface exporter does not approve a deployment or sign an installation.

Keep the original generation, its application profile, wallets and historical
shares available for its obligations and settlements. Drain legacy funded work
with its original committee and key context before changing those legacy
contexts. Do not copy an old contract's request state into a new deployment or
invent missing admission snapshots. Existing claims remain against the contracts
that actually hold their funds. Use matching state/configuration profiles for
each deployment; request IDs and local completion caches are not cross-deployment
identities.

## Admission and completion

The first successful fully funded admission captures the original protocol,
committee, exact share-index owners and public points, threshold, key epoch and
share version, dependencies and applicable pricing. The original requester key
and ciphertext selection remain attached to the DataVault request. A later
committee or share refresh does not substitute participants into that request.
Original authorization revocations and verifier-router security controls still
apply; a snapshot is not permission to bypass revoked authority.

A preparation whose authenticated key/policy/ciphertext context changed rejects
funding atomically. Use atomic preparation/funding for normal requests. A stale
unfunded preparation can use the existing neutral expiry/cleanup path; this
change adds no cancellation fee, migrated obligation or new cancellation policy.

Retain exact historical share files until the corresponding funded work is
completed or settled. The Guardian uses the original coordinator's explicit
custody scope on the same approved chain, verifies its public point, and never
substitutes a newer local share. Historical ciphertext records can be serviced
after valid replacement/invalidation without treating today's valid-CID list
as the original paid selection.

## Possession and invalid results

Current custody authenticates the authoritative share version and ownership.
Versioned proof records distinguish historical acceptance from possession of a
new share. The existing proof-period duty/reward deduplication remains in force;
a refresh does not create an extra paid duty. Use the version-explicit submission
wrapper to reject a refresh racing proof preparation before consuming an attempt.
The existing circuit, keys and proof input layout are retained; obtain the
version-bearing context hash from the matching contract.

Both PRE partial submission selectors now return an acceptance boolean. An
authenticated, well-formed negative verification result persists its existing
invalid-attempt evidence and returns false. It does not publish an accepted
partial, advance the threshold or receive a successful-work reward. Malformed or
unauthorized calls and verifier execution failures still revert. Clients must
check accepted partial state rather than treating receipt status 1 as acceptance.

## Financial compatibility

Original recipients, immutable deadlines, escrow conservation and settlement
rules remain in effect. Pricing uses the admission-time parameters while
retaining the existing lower-current-price/original-quoted-ceiling rule.
Completed and expired requests release their recorded PRE stake obligations
once; they retain their historical context. Compensation keeps its existing
formula. **PRE Expiry Gas & Compensation Review remains a later Mainnet economic
review item.**

No new public DO–VK or VK–REQ relationship is introduced by this context.
Existing authorized disclosure boundaries still apply; this is not a claim of
complete network anonymity.
