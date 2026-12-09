# M-12: unique logical capacity accounting

## Rule and evidence boundary

Within one VK, the same authenticated sector root and piece commitment receive
one capacity contribution. Sector labels, partition coordinates, content versions
and file-reference counts cannot multiply that contribution. Different VKs have
independent accounting. This is logical backing accounting, not an attestation of
independent physical devices or operators.

`StorageProofSC` retains the complete original manifest and committed-byte count.
Circuit padding, proof inputs, challenge and nonce authority, verifier routing and
accepted historical receipts are unchanged. Identical manifest entries are valid
proof data; they are not independent capacity credit. A single authenticated
backing must use a consistent byte geometry.

## Accounting

`CapacityCertificationSC` retains a bounded manifest-derived backing list for
each immutable version. Current references, current accepted proofs and actual
certificate expiry slots determine unique running contributions. A data reference
takes precedence over a free-capacity alias of the same backing. Removing one
alias preserves the remaining valid references and their own original proof
expiry; an unproved alias does not inherit a removed partition's certificate.

Registration, deactivation and accepted-current proof callbacks return the four
unique running totals to `CapacityProofSC` atomically. Initial registration also
requires this accounting callback. `CapacityProofSC`'s existing public registered
and proved totals, admission and capacity reward inputs therefore use the same
unique backing rule. Quote reservations and stored allocations keep their
original independent once-only state transitions and financial obligations.

Full epochs still require every authenticated raw manifest member. Their raw
`expectedBytes` and `provenBytes` describe proof workload, not capacity credit.
Accepted cutoff versions contribute to a separate unique epoch union; only a
sufficient union can complete a declared-capacity checkpoint. Historical proofs
do not certify an unproved current successor. Incremental selection and progress
also remain raw proof-work metadata; they do not independently mint capacity.

The original reward rate, cap and paid high-water formula are unchanged. Its
input is now unique proved backing. File-specific escrow beneficiaries, refunds,
service terms, allocation charges and historical payment evidence are unchanged.

## ABI, storage and deployment

- `CapacityProofSC` preserves its external function signatures and existing
  storage prefix. It appends a private raw-manifest-byte counter.
- `CapacityCertificationSC` preserves its existing storage prefix and appends the
  backing/version, reference, certificate-slot and epoch-union records.
- `certifyPartition` and `invalidatePartition` retain their function selectors,
  but now return a fixed array of four `uint64` totals. The new
  `countEpochVersion` mutator is callable only by the once-bound CapacityProofSC.
  The new `backingTotals` view exposes only the same per-VK aggregates already
  available from the capacity ledger.
- Per-partition certificates/events still identify their original raw proof
  statement. Their bytes must not be summed to reconstruct unique available
  capacity; use the authoritative aggregate getters and admission interface.

These are directly deployed contracts with immutable/one-time dependencies.
Deploy a coordinated new development generation and verify runtime hashes,
reciprocal capacity/certification, StorageProof, Snapshot, campaign, registration
and reward bindings. Do not mix old and new accounting generations. Replacing an
ABI does not upgrade a deployed contract, and append-only storage is not a proxy
upgrade mechanism.

Do not import arbitrary state or move existing stakes, escrow, reservations or
claims. Existing generations retain their original routes and obligations.
Disposable development environments may be redeployed through the existing
deployment workflow. Refresh signed release bindings only through the separately
authorized signing process; do not bypass runtime or signature verification.

No DO or REQ identity, file-access identifier, new party-linking event or payment
recipient is introduced into backing accounting. VK/root and partition identity
metadata were already present in the authenticated public proof context; private
Solidity mappings are not relied upon for secrecy.

## Validation

Run `test/m12_logical_backing.test.js` and the existing certification ring,
extraction, capacity Snapshot, admission, deletion, H-01/H-05/H-06 and M-07 tests.
`test/helpers/m12_real_fixture.js` reuses the existing pinned Gnark M-07 fixture
for genuine proof, duplicate-credit rejection, raw full-epoch work, live migration,
cross-VK independence, rewards and historical escrow payment. Native acceptance
must use a caller-supplied isolated Cosmos connection and real elapsed service
time. Mock-verifier unit results are not genuine cryptographic acceptance.
