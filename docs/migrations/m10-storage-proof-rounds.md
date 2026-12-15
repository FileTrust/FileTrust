# M-10: recurring partition proof round admission

New missing shared round anchors may be established only while that exact round
is current according to `StorageProofSC.currentRound()`. Cached nonzero anchors
remain immutable and readable after the round ends. No new randomness source,
proof period, circuit, key, public input or proof encoding is introduced.

New deterministic acceptance requires the actual current round and nonzero
partition and shared round anchors. Input-building views remain mathematical
views; reading inputs before an anchor exists does not authorize their use.
Fleet and Standalone establish/read the shared anchor before preparing work,
recheck the chain round, and refuse a response that relabels the scheduled job.
A round transition requires a new current challenge, not reuse of an old seed.

This matches the existing recurring scheduler's end-of-window/end-of-round
budget. No post-round grace is invented. Retry and saved-proof recovery within
the same admitted round remain valid. Saved work superseded by a later round
is retired with its historical record; it is not relabeled or credited again.
Existing accepted proof records are not deleted or rewritten.

For supported legacy two-transaction partition proofs, new challenges likewise
open only in the current round. An already admitted challenge retains its
original absolute deadline and may finish across a normal round boundary.
Completion does not lower a newer `lastProofRound`. All partition submission
paths reuse the existing once-per-partition/round economic and reputation credit
guard, including legitimate same-round content changes and mixed proof paths.
There is no new rate, reward, debt or callback policy.

Snapshot authority, fixed campaign targets, sealing, nonce, incremental/full
capacity accounting, historical exact-file receipts and deletion/migration
rules remain unchanged. A duplicate acknowledgement of independently accepted
exact current content does not create another proof receipt, freshness update
or credit. Historical round records are evidence, not newly admitted current work.

## Deployment and application compatibility

This is a coordinated new direct-deployment generation. ABI selectors/events and
storage layout are unchanged; generated application interfaces must include the
already-existing round-anchor methods. Verify exact runtime hashes and reciprocal
bindings through the existing deployment and signed configuration mechanisms.
Publishing source or an ABI does not upgrade existing addresses or move funds.
Old deployments retain their original code, evidence and financial obligations.

The existing previous-block entropy and block-producer/governance trust model
remains. This correction prevents missing/backdated/future round admission; it
does not claim an unbiased randomness beacon or authorize live proof-clock
reconfiguration. E-01 PRE funding gas and E-02 PRE expiry gas/compensation remain
separate pending reviews. No M-11 or unrelated economic formula is changed.
