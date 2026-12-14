# M-04: default bond settlement (B-01)

This contract generation implements the approved B-01 storage settlement rule.
If the original registered Vaultkeeper registered by the escrow's immutable
registration deadline and the owner misses the immutable funding deadline, the
actual deposited bond becomes the maximum service consideration. The unpaid
quoted balance creates no debt. The escrow retains its original depositor,
service period, registration link, deposited amount and `finalized == false`.

Ordinary payment still requires service maturity, the original registered VK,
the existing payment/link secrets and M-07 exact-file evidence. Current and
historical claims share the same gate. A replacement partition proof does not
pay for the old file. Authorized deletion uses the existing proportional
settlement, admission-time deletion-cost snapshot, original VK payment and
original depositor refund, capped at the bond.

Missing or late registration retains authenticated registration-timeout
resolution. Timely registration cannot be refunded through that route. An unpaid
bond can be reclaimed by its original depositor at the original service end plus
reclaim grace. No capacity, file record or physical service obligation is
released simply because funding was missed. Completed settlements cannot repeat.

## Deployment and application compatibility

The new pure `supportsBondDefaultSettlement()` capability getter identifies this
generation. All previous selectors, events and storage slots are preserved.
Updating an ABI does not upgrade an already deployed contract. Deploy a new
coherent development contract family with the existing canonical scripts; verify
runtime hashes, FileRegistration bindings and reciprocal timeout-resolver
bindings. Generate matching development configuration and ABIs normally. Do not
repoint signed release bindings or bypass runtime verification.

Existing deployed contracts and their funds remain governed by their deployed
code. This change provides no in-place migration of old escrow balances or
historical obligations. Resolve those through their original supported paths or
a separately approved migration. Applications must use the contract address and
configuration belonging to each obligation, rather than silently moving it.

DO recovery reads the original on-chain record before attempting another top-up.
A supported expired bond is recorded locally as `bond-default`, not as paid or
proved. A settled record is recorded as `settled`, which may represent payment
or refund. An old generation without the capability getter is not relabeled as
supporting default settlement. Configured RPC failures remain errors for retry.
Both VK products include eligible default bonds in existing terminal proof
selection and use the existing current/historical claim paths and manifest
archive. No proof authority or reward mechanism changes.

For legacy new deployments with a registration interface but no timeout resolver,
`reclaimUnfinalizedEscrow` also observes the original service/grace cutoff, so it
cannot bypass a timely VK's entitlement. The old bare no-registration/no-resolver
fixture keeps its original funding-window refund. Canonical deployments should
bind the authenticated timeout resolver.

## Unchanged timing and economic rules

Default settlement begins strictly after `finalizeBy`; normal finalization is
still allowed at that timestamp. The pre-B-02 V2 generation can admit registration until an original
registration deadline later than `finalizeBy`. A transfer that uses that later
window may therefore enter bond-default service without ever offering a later
funding window. This usability difference is explicit; neither deadline is
extended here. Applications should present the original two deadlines distinctly.

No pricing, penalty, compensation, proof circuit, verification key, public input,
capacity formula or PRE economic parameter changes. E-01 PRE funding gas and
E-02 PRE expiry gas/compensation remain separate pending economic reviews.

New generations additionally apply [B-02](v2-bond-funding-window.md) at V2 bond creation.
The historical timing discussion above continues to describe the original M-04 generation.
