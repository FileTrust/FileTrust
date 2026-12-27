# Ownership and dependency changes: coordinated contract generation

This generation preserves the Solidity 0.8.38, viaIR, optimizer-runs-1 and Prague
policy. It changes administrative behavior and observability, not proof formats,
financial formulas, service deadlines or historical beneficiaries.

## Two-step custom ownership

CapacityProofSC, DataVault, FileRegistrationSC, PartitionSnapshotProofSC,
StorageProofSC, StorageReceiptDispute, VKEscrow and VaultKeeperRegistry expose:

- `owner()`: the currently authorized owner.
- `pendingOwner()`: the nominated successor, initially zero.
- `transferOwnership(successor)`: current-owner-only nomination. Zero is rejected.
  Nominating the current owner cancels the pending nomination; a different valid
  nominee replaces it. The current owner retains authority throughout.
- `acceptOwnership()`: only the exact pending successor can accept. Acceptance
  changes the owner and clears the pending address. Duplicate acceptance fails.

`OwnershipTransferStarted(previousOwner, pendingOwner)` records nomination,
replacement or cancellation (zero pending address). Only completed acceptance
emits `OwnershipTransferred(previousOwner, newOwner)`. These contracts remain
non-renounceable. Existing owner slots and other storage fields are preserved;
one pending-ownership field is appended to each affected contract.

The canonical deployment completes initial wiring, nominates the timelock and
schedules its acceptance batch. The timelock's approved 172,800-second delay and
floor remain unchanged. **Scheduled or pending ownership is not accepted
ownership.** Do not activate a generation as fully governed before acceptance
and verification of both the owner and cleared pending owner for every target.

The handover helper preflights every target before any nomination: an ABI must
include two-step methods, and deployed code must answer `pendingOwner()`. This
detects a new ABI accidentally attached to historical one-step bytecode. It
does not replace deployed-runtime, ABI, identity and reciprocal-binding checks.

After the original operation becomes ready, use the existing supported command
from the contract workspace:

```sh
npx hardhat run scripts/accept_governance_handover.js --network filetrustLocal --no-compile
```

`FILETRUST_HANDOVER_FILE` may select the corresponding authenticated batch file.
Use the established signer/deployment workflow. The command does not lower the
delay or schedule a replacement operation. Historical generations retain their
own manifests and ownership semantics; the new deployment helper refuses legacy
targets rather than attempting an implicit upgrade.

## Dependency events

Scalar dependency setters emit exactly one canonical event per assigned address:

```solidity
event DependencyUpdated(bytes4 indexed setter,
    address indexed previousDependency, address indexed newDependency);
```

`setter` is the actual transaction's function selector. Both addresses reflect
the successful transaction's state. Permitted clearing and reassertion retain
their existing semantics: equal addresses indicate a successful reassertion,
not a claim that the address changed. Failed transactions retain no update log.

Two-address configuration operations use separately named events:
`RegistryDependencyUpdated` / `EscrowDependencyUpdated` for DKG configuration;
`IncrementalBatchDependencyUpdated` / `CertificationHasherDependencyUpdated`
for Snapshot configuration. Each carries previous and new addresses.

Verifier-profile mapping setters emit `ProfileVerifierUpdated(participantCount,
threshold, previousVerifier, newVerifier)`; threshold zero identifies the
participant-count-only fallback mapping. Existing authorization, one-time and
reciprocal restrictions are preserved.

Historical event declarations remain in ABIs for archived log decoding. New
setters emit the canonical events instead of duplicating legacy notifications.
Consumers must use the matching generation's ABI and watch both topic families
when indexing multiple generations. The Explorer's artifact-based decoder and
fallback catalog support this boundary. For additional setter parameters, such
as `setFileRegistrationGuard`'s `required` flag, decode the transaction calldata
using that ABI rather than inferring the parameter from an address update.

## Administrative diagnostics and compatibility

Compact `AdministrativeError(uint8 reason)` diagnostics replace selected
DataVault and FileRegistrationSC administrative strings to preserve existing
bytecode ceilings. Their predicates and authorization are unchanged. DataVault
reasons 1–6 identify owner authorization, zero owner, zero TElG, invalid reward
binding, zero DKG and zero DKGv2. FileRegistration reasons 1–11 identify owner,
zero owner, zero timeout resolver, zero/already-bound capacity, zero/already-bound
Snapshot, and zero/no-code/already-bound/nonreciprocal deletion dependencies.
StorageProofSC uses shared empty-revert owner checks within its existing strict
size ceiling. Clients must treat rejected transactions as failures and verify
state; administrative error text is not an authorization or completion signal.

All pre-existing external ABI entries and storage prefixes remain available.
The eight contracts add only the two ownership selectors above; no service-user
identity, file or requester identifier is added to administrative records.
Address dependencies were already public. No new DO–VK or VK–REQ directory is
introduced, and no complete-network anonymity claim is made.

These are directly deployed contracts: source or ABI changes do not upgrade an
existing address. Use a fresh, internally consistent family and generate its
addresses, runtime hashes, registry entries and application ABI bundle together.
Do not overwrite historical deployment records, move old liabilities, repoint
shared networks or bypass signed release verification. Existing obligations
continue under their original contracts and matching interfaces.

## Cost validation

Run the existing canonical regression selection and the L-02/L-04 tests with
unchanged gas/bytecode limits. `scripts/measure_l02_l04.js` measures equivalent
baseline/candidate deployment, dependency updates, both ownership transactions
and the complete timelock batch on the local EVM. It requires reviewed baseline
artifacts (`FILETRUST_ADMIN_GAS_BASELINE_DIR`) and an ignored result path
(`FILETRUST_ADMIN_GAS_OUTPUT`); it refuses a non-simulated chain.

Nomination and acceptance are constant-work administrative operations; the added
acceptance transaction and pending slot are the explicit cost of recipient
consent. Existing two-step targets and new targets share the normal timelock
batch. Preflight adds one unpaid getter read per target. No recurring history
index, service charge, reward or economic formula is introduced.

Component publication must follow the existing reviewed, signed workflow after
approval. Local validation or a prepared development bundle is not publication,
a signed installation or audit closure. E-01 PRE funding gas and E-02 PRE expiry
gas/compensation remain independent pending economic-review items.
