// SPDX-License-Identifier: FSL-1.1-ALv2
//
//███████╗██╗██╗     ███████╗████████╗██████╗ ██╗   ██╗███████╗████████╗
//██╔════╝██║██║     ██╔════╝╚══██╔══╝██╔══██╗██║   ██║██╔════╝╚══██╔══╝
//█████╗  ██║██║     █████╗     ██║   ██████╔╝██║   ██║███████╗   ██║
//██╔══╝  ██║██║     ██╔══╝     ██║   ██╔══██╗██║   ██║╚════██║   ██║
//██║     ██║███████╗███████╗   ██║   ██║  ██║╚██████╔╝███████║   ██║
//╚═╝     ╚═╝╚══════╝╚══════╝   ╚═╝   ╚═╝  ╚═╝ ╚═════╝ ╚══════╝   ╚═╝
//
// Contract: StorageReceiptDispute
// Purpose:  A Data Owner's complaint that a Vault Keeper broke its storage promise,
//           decided on evidence the Keeper itself signed.
//
// Project:  FileTrust -- decentralized file storage with proven custody
// Author:   Ali Farahpoor
// Company:  Electra Sphere Innovations (ElectraSI.es)
// Location: Barcelona, Spain
// Contact:  support@filetrust.io
//
// Version:      1.0.0
// Release Date: 29 October 2026
//
// Documentation: https://docs.filetrust.io
// Website:       https://www.filetrust.io
//
pragma solidity ^0.8.37;

import "./StorageProofSC.sol";

/// @dev Minimal interface — StorageReceiptDispute only needs slash, slashTo, stakeOf, minStake.
interface IStakingManager_W6 {
    function slash(address guardian, uint256 amount) external;
    /// @dev slashTo sends slashed stake directly to recipient instead of treasury.
    ///      Used to compensate DO for transaction costs on successful dispute.
    function slashTo(address guardian, uint256 amount, address recipient) external;
    function stakeOf(address guardian) external view returns (uint256);
    function minStake() external view returns (uint256);
    function assessVKDispute(address vk, uint256 bps, uint256 compBps, address depositor) external
        returns (uint32, uint256, uint256, uint256, bytes32);
}

/// @dev VKEscrow interface used by StorageReceiptDispute to refund DO on successful dispute.
interface IVKEscrow_Dispute {
    function refundDisputed(bytes32 paymentCommitment) external;
    function registrationDeadlineOf(bytes32 paymentCommitment) external view returns (uint64);
    function escrowStatus(bytes32 paymentCommitment)
        external
        view
        returns (
            uint256 totalAmount,
            uint64  serviceStart,
            uint64  serviceEnd,
            bytes32 sizeCommitment,
            bytes32 linkCommitment,
            uint256 claimedAmount,
            uint256 claimableNow,
            address depositor
        );
}

/// @dev ReputationManager records storage-dispute penalties under a dedicated VK function.
interface IReputationManager_W6 {
    function recordVKDisputePenaltyFor(address vk, uint32 points, uint8 level, bytes32 eventId) external returns (bool);
    function recordVKDisputePenalty(
        address vk,
        uint32  repPenalty,
        uint8   violationLevel
    ) external;
}

/// @dev VaultKeeperRegistry must support enforcer-initiated suspension and deactivation.
interface IVaultKeeperRegistry_W6 {
    struct Profile {
        address vkAddress;
        uint256 storageFee;
        uint256 stake;
        bool active;
        uint256 registeredAt;
        uint256 lastHeartbeat;
        uint64 suspendedUntil;
        uint32 maxServiceDays;
    }
    function getVaultKeeper(address vk) external view returns (Profile memory);
    function isRegisteredVaultKeeper(address vk) external view returns (bool);
    function suspendVaultKeeper(address vkAddress, uint64 until) external;
    function deactivateVaultKeeper(address vkAddress) external;
    function hasNewW6Evidence(address vk, bytes32 commitment, bytes32 sectorRoot,
                              uint8 deadline, uint8 partition) external view returns (bool);
    function admissionClosed(address vkAddress) external view returns (bool);
    function isAdmissionOpen(address vkAddress) external view returns (bool);
    function wasAdmissionOpenAt(address vkAddress, uint64 timestamp) external view returns (bool);
}

/// @dev W7+W8: FileRegistrationSC interface used by the dispute contract.
interface IFileRegistrationSC_W7 {
    /// @dev W7: confirms a DO-acknowledged sector migration for old (vk, sectorRoot, DL, PI).
    function migrationDeclared(bytes32 migKey) external view returns (bool);
    /// @dev W8: returns how many commitmentHashes were registered under a given sectorRoot.
    ///      Used to populate SectorRiskNotice without emitting unbounded arrays.
    function sectorCommitmentCount(bytes32 sectorRoot) external view returns (uint256);
}

/// @dev Extends W7 interface with deletion-facility queries used for:
///      (a) rejecting storage-failure disputes on DO-confirmed-deleted files, and
///      (b) evaluating deletion-failure disputes submitted by DOs.
interface IFileRegistrationSC_Deletions is IFileRegistrationSC_W7 {
    function registrationCommitmentExists(bytes32 registrationCommitment) external view returns (bool);
    function isDeletionConfirmed(bytes32 commitmentHash) external view returns (bool);
    function isDeletionDeclared(bytes32 commitmentHash) external view returns (bool);
    function getDeletionRecord(bytes32 commitmentHash)
        external view returns (uint64 declaredAt, uint64 graceSeconds, bool confirmed);
    function getFileRecordForDeletion(bytes32 commitmentHash)
        external view returns (address vk, uint8 deadlineIndex, uint8 partitionIndex, bytes32 zkPieceCommitment);
    function fileRecords(bytes32 commitmentHash)
        external view
        returns (
            bytes32 sectorRoot,
            bytes32 zkPieceCommitment,
            address vkAddress,
            uint8   deadlineIndex,
            uint8   partitionIndex,
            uint64  serviceEnd,
            uint64  registeredAt,
            bool    partitionLinked,
            bytes32 deletionAuthHash
        );
    function isDeletionAuthorized(bytes32 commitmentHash) external view returns (bool);
    function registrationCommitmentToCommitmentHash(bytes32 registrationCommitment)
        external view returns (bytes32);
    function capacityProof() external view returns (address);
}

/// @dev CapacityProofSC keeps the VaultKeeper that reserved a registration commitment in
///      every reservation state.
interface ICapacityProof_Dispute {
    function getQuoteReservation(bytes32 registrationCommitment)
        external view returns (address vk, uint64 reservedBytes, uint64 expiresAt, uint8 state);
}

/// @title StorageReceiptDispute — W6 enforcement
/// @notice Allows a Data Owner (DO) to dispute a VK's broken storage promise.
///         When a dispute is determined valid, automatic penalties are applied
///         on-chain without requiring any further action from the DO.
///
/// Normal operation
/// ----------------
/// After a successful store the VK signs a PrivateReceiptV1 and returns it to DO
/// off-chain.  The receipt is never published on-chain.  DO stores it locally.
///
/// Dispute path
/// ------------
/// If the VK never proves the promised partition (or the partition is gone/inactive),
/// DO calls submitDispute() with the receipt fields and VK signature.  The contract:
///   1. Verifies the VK's signature over the receipt digest.
///   2. Checks on-chain partition proof status.
///   3. If invalid: records DisputeInvalid, no action.
///   4. If valid:   records DisputeValid and immediately:
///        a. Slashes stake (StakingManager)
///        b. Reduces reputation (ReputationManager)
///        c. Restricts new business on Major or higher (fixed 72-hour W6 episode)
///        d. The registry checks the remaining stake at admission, without a ban.
///
/// Only a registered VK's receipt can be disputed, only until the service end it promised
/// (or the later one its registration was extended to), and only for a file that VK
/// registered, named by DO's commitment nonce, or for a sector nothing was ever registered
/// under. A deletion DO authorized, or one confirmed, makes the dispute Invalid.
///
/// A valid dispute moves no escrow: VKEscrow refunds any escrow it is told to, and nothing
/// in a receipt shows which escrow paid for it. settleDisputedEscrow refunds the escrow, and
/// pays DO's compensation, once the escrow's link commitment is opened to the registration
/// of the disputed file; the money goes to the escrow's depositor, whoever calls. Without
/// that link, DO's escrow stays where it is: the VK cannot claim it without a current proof
/// at service end, and DO reclaims it after the grace period.
///
/// Violation levels (cumulative valid dispute count):
///   0 = Warning   (offense 1)        slash 0.5%  rep -50
///   1 = Minor     (offense 2–3)      slash 1%    rep -100
///   2 = Major     (offense 4–5)      slash 5%    rep -200   temp 72 h
///   3 = Malicious (offense 6+)       slash 25%   rep -500   same 72 h episode
///
/// Anti-abuse
/// ----------
/// Each receipt has a unique (vk, receiptNonce, pieceRoot) — disputes are
/// deduplicated by receipt, so a DO can file at most one dispute per receipt.
/// A fabricated receipt requires a valid VK signature (ecrecover-verified).
///
/// Privacy
/// -------
/// The receipt does not include DO address, fileId, CID, or policyId.
/// Only during a dispute does the receipt become public on-chain.
///
/// Signature format (must match receipt.go)
/// -----------------------------------------
/// digest  = keccak256(abi.encodePacked(all receipt fields except vkSignature))
/// ethHash = keccak256("\x19Ethereum Signed Message:\n32" ++ digest)
/// sig     = secp256k1_sign(ethHash, vkPrivKey)   v ∈ {27, 28}
///
/// Packing order (matches receipt.go packReceiptForHashing):
///   uint16  receiptVersion
///   bytes32 receiptNonce
///   address vkAddress
///   bytes32 pieceRoot
///   uint64  pieceSize
///   bytes32 keccak256(sectorId)
///   bytes32 sectorRoot
///   uint8   deadlineIndex
///   uint8   partitionIndex
///   bytes32 partitionRoot
///   uint64  serviceEnd
///   uint64  timestamp
///   uint64  chainId
///   address storageProofContract
contract StorageReceiptDispute {

    error Unauthorized();
    error ZeroAddress();
    error InvalidParameters();
    error InvalidReceipt();
    error InvalidSignature();
    error DuplicateDispute();
    error ContractNotConfigured();
    error InvalidDeletionState();
    error GracePeriodActive();
    error UnknownVaultKeeper();
    error ServiceEnded();
    error RegistrationNotProven();
    error InvalidEscrowLink();
    error NotSettleable();

    StorageProofSC public immutable storageProof;

    // ─── Enforcement contracts (optional — enforcement skipped if unset) ───────
    IStakingManager_W6      public stakingManager;
    IReputationManager_W6   public reputationManager;
    IVaultKeeperRegistry_W6 public vkRegistry;
    /// @dev W7 + deletion: if set, used to distinguish legitimate migrations from silent
    ///      evictions (W7) and to evaluate deletion-facility disputes.
    IFileRegistrationSC_Deletions public fileRegistration;
    /// @dev VKEscrow: refundDisputed() is called by settleDisputedEscrow, for the escrow
    ///      proven to pay for the file of a valid dispute.
    IVKEscrow_Dispute        public vkEscrow;

    // ─── DO compensation parameters ───────────────────────────────────────────
    // When a valid dispute's escrow is settled, its depositor is compensated from VK stake
    // via slashTo(vk, doCompensationBps * minStake / 10000, depositor).
    // This is in ADDITION to the regular slash (which still goes to treasury).
    uint256 public doCompensationBps = 10; // 0.1% of minStake by default

    // ─── Deletion-dispute state ───────────────────────────────────────────────
    /// @notice Per-VK count of valid deletion-failure disputes (tracked separately from
    ///         storage-failure disputes so each violation type can be assessed independently).
    mapping(address => uint32) public validDeletionDisputeCount;

    /// @dev Deduplication: true once a deletion-failure dispute has been filed for
    ///      a given (vk, commitmentHash) pair. Prevents DO from re-filing the same dispute.
    mapping(bytes32 => bool) public deletionDisputeFiled;

    // ─── Admission-failure dispute state ────────────────────────────────────────
    /// @notice Per-VK count of valid admission-failure disputes (false-capacity claims).
    mapping(address => uint32) public validAdmissionDisputeCount;
    /// @dev Deduplication for (vk, paymentCommitment) admission disputes.
    mapping(bytes32 => bool) public admissionDisputeFiled;
    /// @dev Authorized off-chain reporters (Guardian-style submitters).
    mapping(address => bool) public authorizedDisputeReporters;

    // ─── Admission penalty parameters (lighter than storage-failure penalties) ─
    uint256 public admSlashBps_warning = 50;    // 0.50% of minStake
    uint256 public admSlashBps_minor   = 100;   // 1.00% of minStake
    uint32  public admRepPenalty_warning = 50;
    uint32  public admRepPenalty_minor   = 100;
    uint32  public admOffenseThreshold_minor = 3;

    // ─── Deletion penalty parameters (lighter than storage-failure penalties) ─
    uint256 public delSlashBps_warning = 25;   // 0.25% of minStake
    uint256 public delSlashBps_minor   = 50;   // 0.50% of minStake
    uint32  public delRepPenalty_warning = 25;
    uint32  public delRepPenalty_minor   = 50;
    // Threshold for escalation from warning to minor on deletion disputes:
    uint32  public delOffenseThreshold_minor = 3;

    // ─── Owner ────────────────────────────────────────────────────────────────
    address public owner;

    // ─── Violation level constants ────────────────────────────────────────────
    uint8 public constant VIOLATION_WARNING   = 0;
    uint8 public constant VIOLATION_MINOR     = 1;
    uint8 public constant VIOLATION_MAJOR     = 2;
    uint8 public constant VIOLATION_MALICIOUS = 3;

    // ─── Violation thresholds ─────────────────────────────────────────────────
    // Offense count at which each level is applied.
    uint32 public offenseThreshold_minor     = 2;
    uint32 public offenseThreshold_major     = 4;
    uint32 public offenseThreshold_malicious = 6;

    // ─── Stake slash parameters (basis points of minStake) ───────────────────
    uint256 public slashBps_warning   =   50;   // 0.5%
    uint256 public slashBps_minor     =  100;   // 1%
    uint256 public slashBps_major     =  500;   // 5%
    uint256 public slashBps_malicious = 2500;   // 25%

    // ─── Reputation penalty (points deducted) ────────────────────────────────
    uint32 public repPenalty_warning   =   50;
    uint32 public repPenalty_minor     =  100;
    uint32 public repPenalty_major     =  200;
    uint32 public repPenalty_malicious =  500;

    // ─── Suspension duration for MAJOR violations ─────────────────────────────
    uint64 public suspensionSeconds_major = 72 hours;

    // ─── W10: proof-lapse staleness threshold ────────────────────────────────
    // A "never lapsed" dispute is valid when currentRound() > lastProofRound + stalenessThreshold.
    // Default 2: VK may miss at most 1 full proof period before becoming disputable.
    uint64 public stalenessThreshold = 2;

    // ─── Per-VK enforcement state ─────────────────────────────────────────────
    /// @notice Total number of valid disputes confirmed against this VK.
    mapping(address => uint32) public validDisputeCount;
    /// @notice Timestamp of most recent valid dispute against this VK.
    mapping(address => uint64) public lastValidDisputeAt;
    /// @notice Authoritative W6 admission deadline, independent of registry callback delivery.
    mapping(address => uint64) public suspendedUntil;
    /// @notice Historical ABI only. New W6 decisions never impose a permanent exclusion.
    mapping(address => bool)   public permanentlySuspended;

    // ─── Dispute state ────────────────────────────────────────────────────────
    enum DisputeStatus { Pending, Valid, Invalid }

    struct DisputeRecord {
        address       vk;
        bytes32       sectorRoot;
        uint8         deadlineIndex;
        uint8         partitionIndex;
        bytes32       partitionRoot;
        uint64        serviceEnd;
        uint64        submittedAt;
        DisputeStatus status;
        string        reason;
        // Escrow integration: zero until settleDisputedEscrow refunds the file's escrow.
        bytes32       paymentCommitment; // the settled VKEscrow deposit commitment
        address       doAddress;         // the submitter, then the settled escrow's depositor
    }

    mapping(bytes32 => DisputeRecord) public disputes;
    bytes32[] public disputeIds;

    /// @notice The registered file a storage dispute is about (its FileRegistrationSC
    ///         commitmentHash), or zero for a piece that was never registered. Only a
    ///         dispute about a registered file can settle an escrow.
    mapping(bytes32 => bytes32) public disputeCommitmentHash;
    /// @notice True once a valid dispute's escrow was refunded through settleDisputedEscrow.
    mapping(bytes32 => bool) public disputedEscrowSettled;

    // Five independent four-bit states: direct penalty, admission compensation,
    // reputation, suspension, deactivation. Credits are funded, not cash delivered.
    enum EnforcementState { None, Applied, Credited, Skipped, Pending, Blocked, Unassessed, Unfunded, Expired }
    uint256 private constant MONEY_GAS = 450000;
    uint256 private constant REPUTATION_GAS = 600000;
    uint256 private constant RESTRICTION_GAS = 350000;
    error InsufficientEnforcementGas();
    struct Enforcement {
        address vk;
        uint32 states;
        uint64 until;
        IVaultKeeperRegistry_W6 registry;
        IStakingManager_W6 staking;
        IReputationManager_W6 reputation;
        bytes32 context;
        uint256 directAmount;
        uint256 compensationAmount;
        uint32 points;
    }
    mapping(bytes32 => Enforcement) private _enforcement;
    bool private _enforcing;
    event EnforcementOutcome(bytes32 indexed disputeId, uint32 states);

    // ─── Events ───────────────────────────────────────────────────────────────
    event DisputeSubmitted(
        bytes32 indexed disputeId,
        address indexed vk,
        uint8 deadlineIndex,
        uint8 partitionIndex,
        bytes32 partitionRoot
    );
    event DisputeValid(
        bytes32 indexed disputeId,
        address indexed vk,
        string reason
    );
    event DisputeInvalid(
        bytes32 indexed disputeId,
        address indexed vk,
        string reason
    );

    /// @notice Emitted once per valid dispute after all penalties have been applied.
    event W6EnforcementApplied(
        bytes32 indexed disputeId,
        address indexed vk,
        uint8   violationLevel,
        uint256 stakeSlashed,
        uint32  reputationPenalty,
        uint32  totalValidDisputes,
        uint64  suspendedUntil,
        bool    permanentlyRemoved
    );
    event VKSuspendedByDispute(
        address indexed vk,
        uint64  suspendedUntil,
        uint32  totalValidDisputes
    );
    event VKPermanentlyRemovedByDispute(
        address indexed vk,
        uint32  totalValidDisputes
    );

    /// @notice W8: emitted on every valid dispute so DO clients can detect sector risk
    ///         without reading unbounded arrays.  Interested parties query
    ///         FileRegistrationSC.getCommitmentsForSector / assessSectorRisk for details.
    event SectorRiskNotice(
        address indexed vk,
        bytes32 indexed sectorRoot,
        string  reason,
        uint256 commitmentCount
    );

    /// @notice A valid dispute's escrow was refunded to its depositor, with `compensation`
    ///         from the VK's stake.
    event DisputedEscrowSettled(
        bytes32 indexed disputeId,
        bytes32 indexed paymentCommitment,
        address indexed depositor,
        uint256 compensation
    );

    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    // ─── Deletion-dispute events ──────────────────────────────────────────────
    event DeletionDisputeSubmitted(
        bytes32 indexed delDisputeId,
        address indexed vk,
        bytes32 indexed commitmentHash
    );
    event DeletionDisputeValid(
        bytes32 indexed delDisputeId,
        address indexed vk,
        bytes32 commitmentHash,
        string  reason
    );
    event DeletionDisputeInvalid(
        bytes32 indexed delDisputeId,
        address indexed vk,
        string  reason
    );
    event DeletionEnforcementApplied(
        bytes32 indexed delDisputeId,
        address indexed vk,
        uint256 stakeSlashed,
        uint32  repPenalty,
        uint32  totalDeletionDisputes
    );

    event AuthorizedDisputeReporterUpdated(address indexed reporter, bool authorized);

    event AdmissionDisputeSubmitted(
        bytes32 indexed admDisputeId,
        address indexed vk,
        bytes32 indexed paymentCommitment,
        address doAddress
    );
    event AdmissionDisputeValid(
        bytes32 indexed admDisputeId,
        address indexed vk,
        bytes32 paymentCommitment,
        string  reason
    );
    event AdmissionDisputeInvalid(
        bytes32 indexed admDisputeId,
        address indexed vk,
        string  reason
    );
    event AdmissionEnforcementApplied(
        bytes32 indexed admDisputeId,
        address indexed vk,
        uint256 stakeSlashed,
        uint32  repPenalty,
        uint32  totalValidAdmissionDisputes
    );

    // ─── Modifiers ────────────────────────────────────────────────────────────
    modifier onlyOwner() {
        if (msg.sender != owner) revert Unauthorized();
        _;
    }

    // ─── Constructor ──────────────────────────────────────────────────────────
    constructor(address storageProof_) {
        if (storageProof_ == address(0)) revert ZeroAddress();
        storageProof = StorageProofSC(storageProof_);
        owner = msg.sender;
    }

    // ─── Admin ────────────────────────────────────────────────────────────────
    /// @notice Nominate a successor; nominate the current owner to cancel.
    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert ZeroAddress();
        _pendingOwner = newOwner == owner ? 0 : uint160(newOwner);
        emit OwnershipTransferStarted(owner, pendingOwner());
    }

    function acceptOwnership() external {
        if (msg.sender != pendingOwner()) revert Unauthorized();
        address previousOwner = owner;
        owner = msg.sender;
        delete _pendingOwner;
        emit OwnershipTransferred(previousOwner, msg.sender);
    }

    function setStakingManager(address sm) external onlyOwner {
        _dependencyUpdated(address(stakingManager), sm);
        stakingManager = IStakingManager_W6(sm);
    }

    function setReputationManager(address rm) external onlyOwner {
        _dependencyUpdated(address(reputationManager), rm);
        reputationManager = IReputationManager_W6(rm);
    }

    function setVKRegistry(address vkr) external onlyOwner {
        // The recovery checkpoint belongs to this generation. A different
        // registry cannot certify a new episode or erase a previous one.
        if (address(vkRegistry) != address(0) && address(vkRegistry) != vkr) revert InvalidParameters();
        _dependencyUpdated(address(vkRegistry), vkr);
        vkRegistry = IVaultKeeperRegistry_W6(vkr);
    }

    /// @notice Set the FileRegistrationSC address for W7 migration-aware and deletion dispute resolution.
    function setFileRegistration(address fr) external onlyOwner {
        if (address(fileRegistration) != address(0) && address(fileRegistration) != fr) revert InvalidParameters();
        _dependencyUpdated(address(fileRegistration), fr);
        fileRegistration = IFileRegistrationSC_Deletions(fr);
    }

    /// @notice Set the VKEscrow address for automatic escrow refund on successful dispute.
    function setVKEscrow(address _vkEscrow) external onlyOwner {
        _dependencyUpdated(address(vkEscrow), _vkEscrow);
        vkEscrow = IVKEscrow_Dispute(_vkEscrow);
    }

    /// @notice Authorize an off-chain reporter to submit admission-failure disputes.
    function setAuthorizedDisputeReporter(address reporter, bool authorized) external onlyOwner {
        if (reporter == address(0)) revert ZeroAddress();
        authorizedDisputeReporters[reporter] = authorized;
        emit AuthorizedDisputeReporterUpdated(reporter, authorized);
    }

    /// @notice Set DO compensation basis points (of minStake) sent via slashTo on dispute.
    function setDoCompensationBps(uint256 bps) external onlyOwner {
        if (bps > 500) revert InvalidParameters();
        doCompensationBps = bps;
    }

    /// @notice Adjust violation offense thresholds.
    function setViolationThresholds(
        uint32 minor, uint32 major, uint32 malicious
    ) external onlyOwner {
        if (!(0 < minor && minor < major && major < malicious)) revert InvalidParameters();
        offenseThreshold_minor     = minor;
        offenseThreshold_major     = major;
        offenseThreshold_malicious = malicious;
    }

    // Each level may range from half its published default (rounded up) to full.
    // Adjacent ranges never overlap except at their endpoints, so neither
    // component can decrease. Where both can tie, check the other setter too.
    function _checkLevel(uint256 value, uint256 ceiling) private pure {
        if (value < (ceiling + 1) / 2 || value > ceiling) revert InvalidParameters();
    }

    /// @notice Adjust W6 direct penalties in basis points.
    function setSlashParams(
        uint256 bpsWarning, uint256 bpsMinor, uint256 bpsMajor, uint256 bpsMalicious
    ) external onlyOwner {
        _checkLevel(bpsWarning, 50);
        _checkLevel(bpsMinor, 100);
        _checkLevel(bpsMajor, 500);
        _checkLevel(bpsMalicious, 2500);
        if (bpsWarning == bpsMinor && repPenalty_warning == repPenalty_minor) revert InvalidParameters();
        slashBps_warning   = bpsWarning;
        slashBps_minor     = bpsMinor;
        slashBps_major     = bpsMajor;
        slashBps_malicious = bpsMalicious;
    }

    /// @notice Adjust reputation penalty points per violation level.
    function setRepPenalties(
        uint32 warning, uint32 minor, uint32 major, uint32 malicious
    ) external onlyOwner {
        _checkLevel(warning, 50);
        _checkLevel(minor, 100);
        _checkLevel(major, 200);
        _checkLevel(malicious, 500);
        if (warning == minor && slashBps_warning == slashBps_minor) revert InvalidParameters();
        repPenalty_warning   = warning;
        repPenalty_minor     = minor;
        repPenalty_major     = major;
        repPenalty_malicious = malicious;
    }

    /// @notice Set the W10 proof-lapse staleness threshold (in rounds).
    ///         A VK becomes disputable when currentRound() > lastProofRound + threshold.
    ///         Minimum 1 to avoid immediate disputes in the same round.
    function setStalenessThreshold(uint64 threshold) external onlyOwner {
        if (threshold < 1) revert InvalidParameters();
        stalenessThreshold = threshold;
    }

    /// @notice Retained for deployment compatibility. W6 episodes have one fixed duration.
    function setSuspensionSeconds(uint64 majorSeconds) external onlyOwner {
        if (majorSeconds != 72 hours) revert InvalidParameters();
        suspensionSeconds_major = majorSeconds;
    }

    /// @notice Adjust deletion-failure penalty parameters.
    function setDeletionSlashParams(
        uint256 bpsWarning,
        uint256 bpsMinor,
        uint32  repWarning,
        uint32  repMinor,
        uint32  offenseThresholdMinor
    ) external onlyOwner {
        _checkLevel(bpsWarning, 25);
        _checkLevel(bpsMinor, 50);
        _checkLevel(repWarning, 25);
        _checkLevel(repMinor, 50);
        if (offenseThresholdMinor < 2 || (bpsWarning == bpsMinor && repWarning == repMinor)) revert InvalidParameters();
        delSlashBps_warning      = bpsWarning;
        delSlashBps_minor        = bpsMinor;
        delRepPenalty_warning    = repWarning;
        delRepPenalty_minor      = repMinor;
        delOffenseThreshold_minor = offenseThresholdMinor;
    }

    // ─── Core dispute function ────────────────────────────────────────────────

    /// @notice Submit a dispute using a VK-signed storage receipt.
    /// @param receiptVersion       Must be 1.
    /// @param receiptNonce         Random nonce from the receipt (bytes32).
    /// @param vk                   VK Ethereum address from the receipt.
    /// @param pieceRoot            Piece Merkle root (bytes32).
    /// @param pieceSize            Piece size in bytes.
    /// @param sectorId             Raw sector ID string as UTF-8 bytes.
    /// @param sectorRoot           ZK sector root at time of storage (bytes32).
    /// @param deadlineIndex        Deadline slot index (0..deadlineCount-1).
    /// @param partitionIndex       Partition slot within the deadline.
    /// @param partitionRoot        Partition Merkle root at time of storage (bytes32).
    /// @param serviceEnd           Unix timestamp of service end.
    /// @param timestamp_           Unix timestamp when the receipt was issued.
    /// @param chainId_             Chain ID from the receipt.
    /// @param storageProofContract_ StorageProofSC address from the receipt.
    /// @param sig                  VK's Ethereum personal_sign signature (65 bytes).
    /// @param paymentCommitment    Ignored since Phase 1D (kept for compatibility): a dispute
    ///                             moves no escrow. See settleDisputedEscrow.
    /// @dev Without DO's commitment nonce, only a receipt for a sector nothing was ever
    ///      registered under can be disputed; use submitDisputeWithDeletionCheck otherwise.
    function submitDispute(
        uint16  receiptVersion,
        bytes32 receiptNonce,
        address vk,
        bytes32 pieceRoot,
        uint64  pieceSize,
        bytes   calldata sectorId,
        bytes32 sectorRoot,
        uint8   deadlineIndex,
        uint8   partitionIndex,
        bytes32 partitionRoot,
        uint64  serviceEnd,
        uint64  timestamp_,
        uint64  chainId_,
        address storageProofContract_,
        bytes   calldata sig,
        bytes32 paymentCommitment
    ) external {
        _verifyReceiptAndDispatch(
            receiptVersion, receiptNonce, vk, pieceRoot, pieceSize,
            keccak256(sectorId), sectorRoot, deadlineIndex, partitionIndex, partitionRoot,
            serviceEnd, timestamp_, chainId_, storageProofContract_, sig,
            paymentCommitment, bytes32(0)
        );
    }

    /// @notice Variant of submitDispute that also checks whether the disputed file was
    ///         confirmed-deleted by DO request.  If deletion is confirmed on-chain the
    ///         dispute is immediately resolved as Invalid, protecting VK from being
    ///         penalised for legitimately removing a piece at DO's request.
    ///
    /// @param commitmentNonce  The nonce DO used when computing commitmentHash off-chain:
    ///                         commitmentHash = keccak256(pieceRoot ++ commitmentNonce).
    ///                         DO holds this nonce in their local receipt copy. It must name
    ///                         a file the receipt's VK registered, unless nothing was ever
    ///                         registered under the receipt's sector. Pass bytes32(0) to
    ///                         behave identically to submitDispute().
    function submitDisputeWithDeletionCheck(
        uint16  receiptVersion,
        bytes32 receiptNonce,
        address vk,
        bytes32 pieceRoot,
        uint64  pieceSize,
        bytes   calldata sectorId,
        bytes32 sectorRoot,
        uint8   deadlineIndex,
        uint8   partitionIndex,
        bytes32 partitionRoot,
        uint64  serviceEnd,
        uint64  timestamp_,
        uint64  chainId_,
        address storageProofContract_,
        bytes   calldata sig,
        bytes32 paymentCommitment,
        bytes32 commitmentNonce
    ) external {
        _verifyReceiptAndDispatch(
            receiptVersion, receiptNonce, vk, pieceRoot, pieceSize,
            keccak256(sectorId), sectorRoot, deadlineIndex, partitionIndex, partitionRoot,
            serviceEnd, timestamp_, chainId_, storageProofContract_, sig,
            paymentCommitment, commitmentNonce
        );
    }

    /// @dev Validates the VK receipt signature then hands off to _submitDisputeCore.
    ///      Signature verification (digest + recover) is isolated here so that
    ///      _submitDisputeCore only receives the minimum fields it needs, keeping both
    ///      functions within the EVM stack limit.
    function _verifyReceiptAndDispatch(
        uint16  receiptVersion,
        bytes32 receiptNonce,
        address vk,
        bytes32 pieceRoot,
        uint64  pieceSize,
        bytes32 sectorIdHash,
        bytes32 sectorRoot,
        uint8   deadlineIndex,
        uint8   partitionIndex,
        bytes32 partitionRoot,
        uint64  serviceEnd,
        uint64  timestamp_,
        uint64  chainId_,
        address storageProofContract_,
        bytes   calldata sig,
        bytes32 paymentCommitment,
        bytes32 commitmentNonce
    ) internal {
        if (receiptVersion != 1 || vk == address(0) ||
            storageProofContract_ != address(storageProof) ||
            chainId_ != uint64(block.chainid)) revert InvalidReceipt();

        bytes32 digest = _computeReceiptDigest(
            receiptVersion, receiptNonce, vk, pieceRoot, pieceSize,
            sectorIdHash, sectorRoot,
            deadlineIndex, partitionIndex, partitionRoot,
            serviceEnd, timestamp_, chainId_, storageProofContract_
        );
        if (_recoverSigner(digest, sig) != vk) revert InvalidSignature();

        _submitDisputeCore(
            receiptNonce, vk, pieceRoot, sectorRoot,
            deadlineIndex, partitionIndex, partitionRoot, serviceEnd,
            paymentCommitment, commitmentNonce
        );
    }

    /// @dev Creates the dispute record, runs the deletion exclusion check, then resolves.
    ///      Receives only the fields needed after signature verification, keeping the
    ///      stack well within EVM limits.
    function _submitDisputeCore(
        bytes32 receiptNonce,
        address vk,
        bytes32 pieceRoot,
        bytes32 sectorRoot,
        uint8   deadlineIndex,
        uint8   partitionIndex,
        bytes32 partitionRoot,
        uint64  serviceEnd,
        bytes32 paymentCommitment,
        bytes32 commitmentNonce
    ) internal {
        bytes32 disputeId = keccak256(abi.encodePacked(
            vk, receiptNonce, pieceRoot
        ));
        if (disputes[disputeId].vk != address(0)) revert DuplicateDispute();
        paymentCommitment; // kept in the signatures for compatibility; see settleDisputedEscrow
        bytes32 ch = _disputedFile(vk, pieceRoot, sectorRoot, serviceEnd, commitmentNonce);

        disputes[disputeId] = DisputeRecord({
            vk:               vk,
            sectorRoot:       sectorRoot,
            deadlineIndex:    deadlineIndex,
            partitionIndex:   partitionIndex,
            partitionRoot:    partitionRoot,
            serviceEnd:       serviceEnd,
            submittedAt:      uint64(block.timestamp),
            status:           DisputeStatus.Pending,
            reason:           "",
            paymentCommitment: bytes32(0),
            doAddress:        msg.sender
        });
        disputeIds.push(disputeId);
        if (ch != bytes32(0)) disputeCommitmentHash[disputeId] = ch;

        emit DisputeSubmitted(disputeId, vk, deadlineIndex, partitionIndex, partitionRoot);

        // A deletion DO authorized (pending or confirmed) means the VK removed the piece as
        // asked: the storage-failure dispute is invalid.
        if (ch != bytes32(0) &&
            (fileRegistration.isDeletionConfirmed(ch) || fileRegistration.isDeletionAuthorized(ch))) {
            _resolve(disputeId, DisputeStatus.Invalid, "file deletion confirmed by DO request");
            return;
        }

        (DisputeStatus status, string memory reason) =
            _partitionDisputeOutcome(vk, sectorRoot, deadlineIndex, partitionIndex);
        _resolve(disputeId, status, reason);
    }

    /// @dev What a storage dispute may judge. The receipt's VK must be a registered
    ///      VaultKeeper: a throwaway key has no partition, so its "failure" proved nothing.
    ///      The receipt must name a file that VK registered, through DO's commitment nonce,
    ///      so a deletion of it cannot be hidden by leaving the nonce out or getting it
    ///      wrong; or a sector nothing was ever registered under, so there is nothing to
    ///      hide (the VK took the piece and never registered it). The dispute must come
    ///      while the VK still owes the storage: until the receipt's service end, or the
    ///      later one its registration was extended to. Returns the file's commitmentHash,
    ///      or zero for a piece that was never registered.
    function _disputedFile(
        address vk,
        bytes32 pieceRoot,
        bytes32 sectorRoot,
        uint64  serviceEnd,
        bytes32 commitmentNonce
    ) internal view returns (bytes32 ch) {
        if (address(vkRegistry) == address(0) || address(fileRegistration) == address(0)) {
            revert ContractNotConfigured();
        }
        if (!vkRegistry.isRegisteredVaultKeeper(vk)) revert UnknownVaultKeeper();
        uint64 obligationEnd = serviceEnd;
        if (commitmentNonce != bytes32(0)) {
            ch = keccak256(abi.encodePacked(pieceRoot, commitmentNonce));
            (, , address recordVK, , , uint64 recordEnd, , , ) = fileRegistration.fileRecords(ch);
            if (recordVK == address(0)) {
                ch = bytes32(0);
            } else {
                if (recordVK != vk) revert InvalidReceipt();
                if (recordEnd > obligationEnd) obligationEnd = recordEnd;
            }
        }
        if (ch == bytes32(0) && fileRegistration.sectorCommitmentCount(sectorRoot) != 0) {
            revert RegistrationNotProven();
        }
        if (block.timestamp > obligationEnd) revert ServiceEnded();
    }

    /// @notice Refund the escrow that paid for the file of a valid storage dispute, and pay
    ///         its depositor DO's compensation from the VK's stake. The escrow must be that
    ///         file's: its link commitment, keccak256(paymentCommitment ++
    ///         registrationCommitment ++ linkNonce), must open to the registration commitment
    ///         the disputed VK registered the file under. Anyone may call it; the money goes
    ///         to the escrow's depositor. Once per dispute, and only while the escrow is
    ///         unclaimed.
    function settleDisputedEscrow(
        bytes32 disputeId,
        bytes32 paymentCommitment,
        bytes32 registrationCommitment,
        bytes32 linkNonce
    ) external {
        DisputeRecord storage d = disputes[disputeId];
        bytes32 ch = disputeCommitmentHash[disputeId];
        if (d.status != DisputeStatus.Valid || ch == bytes32(0) || disputedEscrowSettled[disputeId]) {
            revert NotSettleable();
        }
        (uint256 totalAmount, , , , bytes32 linkCommitment, uint256 claimedAmount, , address depositor) =
            vkEscrow.escrowStatus(paymentCommitment);
        if (totalAmount == 0 || claimedAmount != 0) revert NotSettleable();
        if (fileRegistration.registrationCommitmentToCommitmentHash(registrationCommitment) != ch ||
            keccak256(abi.encodePacked(paymentCommitment, registrationCommitment, linkNonce)) != linkCommitment) {
            revert InvalidEscrowLink();
        }

        disputedEscrowSettled[disputeId] = true;
        d.paymentCommitment = paymentCommitment;
        d.doAddress = depositor;
        vkEscrow.refundDisputed(paymentCommitment);

        uint256 comp = 0;
        if (address(stakingManager) != address(0) && doCompensationBps > 0) {
            uint256 stake = stakingManager.stakeOf(d.vk);
            if (stake > 0) {
                uint256 minS = stakingManager.minStake();
                comp = ((minS > 0 ? minS : stake) * doCompensationBps) / 10000;
                if (comp > stake) comp = stake;
                if (comp > 0) stakingManager.slashTo(d.vk, comp, depositor);
            }
        }
        emit DisputedEscrowSettled(disputeId, paymentCommitment, depositor, comp);
    }

    /// @dev Evaluate W7+W9-aware partition status before the single resolution call.
    ///      Returning the outcome keeps status/reason storage and W6 enforcement shared
    ///      rather than duplicated by the optimizer at each terminal decision.
    ///
    /// Resolution order:
    ///   a) Confirmed migration present      → Invalid  (W7: VK followed migration protocol)
    ///   b) Partition never registered       → Valid
    ///   c) Partition inactive               → Valid
    ///   d) Partition never proved AND grace period elapsed → Valid  (W9 guard)
    ///   d) Partition never proved AND grace period active  → REVERT (W9 guard)
    ///   e) Sector absent from partition     → Valid    (W7: silent eviction detected)
    ///   f) Sector present and proved        → Invalid
    function _partitionDisputeOutcome(
        address vk,
        bytes32 sectorRoot,
        uint8   deadlineIndex,
        uint8   partitionIndex
    ) internal view returns (DisputeStatus status, string memory reason) {
        // W7 fast path: check confirmed migration before any cross-contract work.
        bytes32 migKey = keccak256(abi.encodePacked(
            vk, sectorRoot, deadlineIndex, partitionIndex
        ));
        if (address(fileRegistration) != address(0) &&
            fileRegistration.migrationDeclared(migKey))
        {
            return (DisputeStatus.Invalid, "sector legitimately migrated to new partition");
        }

        bytes32 pKey = storageProof.partitionKeyOf(vk, deadlineIndex, partitionIndex);
        (address pVK, bool active, uint64 lastProofRound, uint64 registeredAt) =
            storageProof.getPartitionProofStatus(pKey);
        (bytes32 contentHash,, , bool currentContentProven) =
            storageProof.getPartitionVersionStatus(pKey);

        if (pVK == address(0)) {
            return (DisputeStatus.Valid, "partition never registered");
        } else if (!active) {
            return (DisputeStatus.Valid, "partition registered but inactive");
        } else if (contentHash == bytes32(0) || !currentContentProven) {
            // A proof for an older partition version must not protect the current
            // sector set. StorageProofSC resets registeredAt on content changes,
            // so the same first-proof grace window applies to the new version.
            if (block.timestamp < uint256(registeredAt) + uint256(storageProof.proofPeriodSeconds()))
                revert GracePeriodActive();
            return (DisputeStatus.Valid, "current partition version not proved");
        } else if (lastProofRound == 0) {
            // W9: a "never proved" dispute is only valid after the VK has had at least
            // one full proof period from registration.  Reverting (not resolving Invalid)
            // preserves the receipt so the DO can retry once the grace period expires.
            if (block.timestamp < uint256(registeredAt) + uint256(storageProof.proofPeriodSeconds()))
                revert GracePeriodActive();
            return (DisputeStatus.Valid, "partition registered but never proved");
        } else {
            // W10: partition was proved at least once — but is the proof still current?
            // If more than stalenessThreshold rounds have elapsed since the last proof,
            // the VK has effectively stopped storing: dispute is valid immediately,
            // before incurring the cost of the W7 sector-roots storage read.
            uint64 curRound = storageProof.currentRound();
            if (curRound > lastProofRound + stalenessThreshold) {
                return (DisputeStatus.Valid, "proof has lapsed");
            }

            // W7: proof is current — verify the sector is still in the partition.
            bytes32[] memory roots = storageProof.getPartitionSectorRoots(pKey);
            bool sectorPresent = false;
            for (uint256 i = 0; i < roots.length; i++) {
                if (roots[i] == sectorRoot) { sectorPresent = true; break; }
            }
            if (sectorPresent) {
                return (DisputeStatus.Invalid, "partition was proved and sector is present");
            } else {
                return (DisputeStatus.Valid, "sector dropped from partition without migration");
            }
        }
    }

    /// @notice Dispute that a VK declared file deletion but failed to remove the piece
    ///         from its partition within the agreed grace period.
    ///
    /// @dev Anti-spam: the caller must supply the original VK-signed storage receipt so
    ///      the contract can verify VK actually accepted this file.  The receipt's pieceRoot
    ///      together with commitmentNonce must reproduce commitmentHash, binding the receipt
    ///      to the on-chain deletion record without requiring DO identity on-chain.
    ///
    ///      Penalty: lighter than storage-failure (deletion is administrative, not fraud).
    ///      Suspension is NOT triggered; only stake slash + reputation penalty.
    ///
    /// @param commitmentHash    The blinded commitment VK registered via registerFileStorage().
    ///                          DO holds this in their local receipt copy.
    /// @param commitmentNonce   DO's nonce: keccak256(pieceRoot ++ commitmentNonce) == commitmentHash.
    /// @param receiptVersion    Must be 1 (same version as storage receipt).
    /// @param receiptNonce      Random nonce from the VK-signed receipt.
    /// @param vk                VK address from the receipt.
    /// @param pieceRoot         Piece Merkle root from the receipt.
    /// @param pieceSize         Piece size from the receipt.
    /// @param sectorId          Sector ID bytes from the receipt.
    /// @param sectorRoot        Sector root from the receipt.
    /// @param deadlineIndex     Deadline index from the receipt.
    /// @param partitionIndex    Partition index from the receipt.
    /// @param partitionRoot     Partition root from the receipt.
    /// @param serviceEnd        Service end timestamp from the receipt.
    /// @param timestamp_        Receipt issue timestamp.
    /// @param chainId_          Chain ID from the receipt.
    /// @param storageProofContract_ StorageProofSC address from the receipt.
    /// @param sig               VK's original storage receipt signature (65 bytes).
    function submitDeletionFailureDispute(
        bytes32 commitmentHash,
        bytes32 commitmentNonce,
        uint16  receiptVersion,
        bytes32 receiptNonce,
        address vk,
        bytes32 pieceRoot,
        uint64  pieceSize,
        bytes   calldata sectorId,
        bytes32 sectorRoot,
        uint8   deadlineIndex,
        uint8   partitionIndex,
        bytes32 partitionRoot,
        uint64  serviceEnd,
        uint64  timestamp_,
        uint64  chainId_,
        address storageProofContract_,
        bytes   calldata sig
    ) external {
        if (address(fileRegistration) == address(0)) revert ContractNotConfigured();

        // 1. Bind receipt to deletion record: keccak256(pieceRoot ++ commitmentNonce) must
        //    equal commitmentHash.  This proves the caller knows the nonce used at
        //    registration time, without trusting the caller's word for commitmentHash.
        if (keccak256(abi.encodePacked(pieceRoot, commitmentNonce)) != commitmentHash)
            revert InvalidReceipt();

        // 2. Verify VK's original storage receipt signature (proves VK stored this file).
        if (receiptVersion != 1 || storageProofContract_ != address(storageProof) ||
            chainId_ != uint64(block.chainid)) revert InvalidReceipt();
        {
            bytes32 digest = _computeReceiptDigest(
                receiptVersion, receiptNonce, vk, pieceRoot, pieceSize,
                keccak256(sectorId), sectorRoot,
                deadlineIndex, partitionIndex, partitionRoot,
                serviceEnd, timestamp_, chainId_, storageProofContract_
            );
            if (_recoverSigner(digest, sig) != vk) revert InvalidSignature();
        }

        // 3. Deletion must have been declared by VK and not yet confirmed.
        if (!fileRegistration.isDeletionDeclared(commitmentHash) ||
            fileRegistration.isDeletionConfirmed(commitmentHash)) revert InvalidDeletionState();

        // 4. Grace period must have elapsed.
        (uint64 declaredAt, uint64 graceSeconds, ) = fileRegistration.getDeletionRecord(commitmentHash);
        if (block.timestamp <= uint256(declaredAt) + uint256(graceSeconds)) revert GracePeriodActive();

        // 5. Verify the piece is STILL present in the partition (VK did not delete it).
        (address recVK, uint8 recDL, uint8 recPI, bytes32 zkPC) =
            fileRegistration.getFileRecordForDeletion(commitmentHash);
        if (recVK != vk) revert InvalidReceipt();
        bytes32 pKey = storageProof.partitionKeyOf(vk, recDL, recPI);
        bytes32[] memory pcs = storageProof.getPartitionPieceCommitments(pKey);
        bool stillPresent = false;
        for (uint256 i = 0; i < pcs.length; i++) {
            if (pcs[i] == zkPC) { stillPresent = true; break; }
        }
        if (!stillPresent) revert InvalidDeletionState();

        // 6. Deduplication: one deletion dispute per (vk, commitmentHash).
        bytes32 delDisputeId = keccak256(abi.encodePacked(
            "delDispute", vk, commitmentHash
        ));
        if (deletionDisputeFiled[delDisputeId]) revert DuplicateDispute();
        deletionDisputeFiled[delDisputeId] = true;

        emit DeletionDisputeSubmitted(delDisputeId, vk, commitmentHash);
        emit DeletionDisputeValid(delDisputeId, vk, commitmentHash,
                                  "deletion declared but piece not removed within grace period");

        _enforceDeletionPenalty(delDisputeId, vk);
    }

    /// @dev Lighter penalty path for deletion-failure disputes.
    ///      Uses a separate offense counter so deletion failures don't inflate the VK's
    ///      storage-failure dispute count (and vice versa).
    ///      Suspension is intentionally NOT applied: deletion failure is treated as
    ///      an administrative lapse, not malicious storage fraud.
    function _enforceDeletionPenalty(bytes32 id, address vk) internal {
        uint32 count = ++validDeletionDisputeCount[vk];
        uint256 bps = count >= delOffenseThreshold_minor ? delSlashBps_minor : delSlashBps_warning;
        uint32 points = count >= delOffenseThreshold_minor ? delRepPenalty_minor : delRepPenalty_warning;
        (uint256 slashed, uint32 appliedPoints) = _lightEnforcement(id, vk, bps, points, address(0));
        emit DeletionEnforcementApplied(id, vk, slashed, appliedPoints, count);
    }

    /// @notice DO disputes a VK that issued a signed, unexpired quote and then
    ///         signed an authoritative capacity rejection after escrow deposit.
    /// @param vk                  Target VK address from the quote / peer selection.
    /// @param paymentCommitment   Escrow payment commitment deposited by msg.sender.
    /// @param registrationCommitment Registration commitment from the VK quote; the VK must
    ///                               have reserved it, and it must not exist on-chain when
    ///                               the store was rejected.
    /// @param linkNonce           Link nonce the VK gave with the quote: the escrow's link
    ///                            commitment must open to registrationCommitment with it.
    function submitAdmissionFailureDispute(
        address vk,
        bytes32 paymentCommitment,
        bytes32 registrationCommitment,
        bytes32 linkNonce,
        uint256 quotedPriceWei,
        uint64 quoteValidUntil,
        bytes calldata quoteSignature,
        bytes calldata failureSignature
    ) external {
        _submitAdmissionFailureDispute(
            msg.sender, vk, paymentCommitment, registrationCommitment, linkNonce,
            quotedPriceWei, quoteValidUntil, quoteSignature, failureSignature
        );
    }

    /// @notice Guardian-style reporter path submits the same signed evidence on behalf
    ///         of the escrow depositor.
    function reportAdmissionFailureDispute(
        address doAddress,
        address vk,
        bytes32 paymentCommitment,
        bytes32 registrationCommitment,
        bytes32 linkNonce,
        uint256 quotedPriceWei,
        uint64 quoteValidUntil,
        bytes calldata quoteSignature,
        bytes calldata failureSignature
    ) external {
        if (!authorizedDisputeReporters[msg.sender]) revert Unauthorized();
        if (doAddress == address(0)) revert ZeroAddress();
        _submitAdmissionFailureDispute(
            doAddress, vk, paymentCommitment, registrationCommitment, linkNonce,
            quotedPriceWei, quoteValidUntil, quoteSignature, failureSignature
        );
    }

    function _submitAdmissionFailureDispute(
        address doAddress,
        address vk,
        bytes32 paymentCommitment,
        bytes32 registrationCommitment,
        bytes32 linkNonce,
        uint256 quotedPriceWei,
        uint64 quoteValidUntil,
        bytes calldata quoteSignature,
        bytes calldata failureSignature
    ) internal {
        if (
            vk == address(0) || paymentCommitment == bytes32(0) ||
            registrationCommitment == bytes32(0) || quotedPriceWei == 0 ||
            quoteValidUntil == 0
        ) revert InvalidParameters();

        bytes32 admDisputeId = keccak256(abi.encodePacked("admDispute", vk, paymentCommitment));
        emit AdmissionDisputeSubmitted(admDisputeId, vk, paymentCommitment, doAddress);

        if (admissionDisputeFiled[admDisputeId]) {
            emit AdmissionDisputeInvalid(admDisputeId, vk, "admission dispute already filed");
            return;
        }

        if (address(vkRegistry) == address(0) || address(vkEscrow) == address(0)) {
            emit AdmissionDisputeInvalid(admDisputeId, vk, "admission evidence contracts not configured");
            return;
        }

        (
            uint256 totalAmount,
            uint64 serviceStart,
            uint64 serviceEnd,
            bytes32 sizeCommitment,
            bytes32 linkCommitment,
            uint256 claimedAmount,
            ,
            address depositor
        ) = vkEscrow.escrowStatus(paymentCommitment);

        if (totalAmount == 0) {
            emit AdmissionDisputeInvalid(admDisputeId, vk, "escrow not found");
            return;
        }
        if (depositor != doAddress) {
            emit AdmissionDisputeInvalid(admDisputeId, vk, "depositor mismatch");
            return;
        }
        if (claimedAmount > 0) {
            emit AdmissionDisputeInvalid(admDisputeId, vk, "escrow already claimed or refunded");
            return;
        }
        if (totalAmount < quotedPriceWei || serviceStart > quoteValidUntil) {
            emit AdmissionDisputeInvalid(admDisputeId, vk, "escrow does not match valid quote");
            return;
        }
        // A quote and a refusal show only that a key quoted and refused this payment
        // commitment (Phase 1D D18). The escrow pays the VaultKeeper that reserved the
        // registration commitment its link commitment opens to, with the nonce the
        // VaultKeeper gave with the quote.
        (address reservedBy, , , ) = ICapacityProof_Dispute(fileRegistration.capacityProof())
            .getQuoteReservation(registrationCommitment);
        if (
            reservedBy != vk ||
            keccak256(abi.encodePacked(paymentCommitment, registrationCommitment, linkNonce)) != linkCommitment
        ) revert InvalidEscrowLink();
        // VaultKeepers sign V2 quotes; a V2 deposit records the quote's transfer deadline
        // as the escrow's registration deadline (Phase 1D D20).
        bytes32 quoteDigest = keccak256(abi.encodePacked(
            "FileTrustAdmissionQuoteV2",
            uint64(block.chainid),
            vk,
            address(vkEscrow),
            paymentCommitment,
            registrationCommitment,
            sizeCommitment,
            linkCommitment,
            quotedPriceWei,
            serviceEnd,
            quoteValidUntil,
            vkEscrow.registrationDeadlineOf(paymentCommitment)
        ));
        if (_recoverSigner(quoteDigest, quoteSignature) != vk) revert InvalidSignature();
        bytes32 failureDigest = keccak256(abi.encodePacked(
            "FileTrustAdmissionFailureV1",
            uint64(block.chainid),
            vk,
            address(vkEscrow),
            paymentCommitment,
            registrationCommitment
        ));
        if (_recoverSigner(failureDigest, failureSignature) != vk) revert InvalidSignature();
        if (!vkRegistry.isRegisteredVaultKeeper(vk)) {
            emit AdmissionDisputeInvalid(admDisputeId, vk, "unknown VK");
            return;
        }
        if (fileRegistration.registrationCommitmentExists(registrationCommitment)) {
            emit AdmissionDisputeInvalid(admDisputeId, vk, "registration commitment exists");
            return;
        }

        admissionDisputeFiled[admDisputeId] = true;
        emit AdmissionDisputeValid(
            admDisputeId,
            vk,
            paymentCommitment,
            "VK rejected store while admission was declared open"
        );

        // The evidence checks above require this escrow. Like ordinary disputed
        // settlement, a failed refund must roll back the filed flag and outcome
        // so the original signed evidence remains available for a later retry.
        vkEscrow.refundDisputed(paymentCommitment);

        _enforceAdmissionPenalty(admDisputeId, vk, doAddress);
    }

    /// @dev Lighter penalty path for admission-failure disputes.
    function _enforceAdmissionPenalty(bytes32 id, address vk, address depositor) internal {
        uint32 count = ++validAdmissionDisputeCount[vk];
        uint256 bps = count >= admOffenseThreshold_minor ? admSlashBps_minor : admSlashBps_warning;
        uint32 points = count >= admOffenseThreshold_minor ? admRepPenalty_minor : admRepPenalty_warning;
        (uint256 slashed, uint32 appliedPoints) = _lightEnforcement(id, vk, bps, points, depositor);
        emit AdmissionEnforcementApplied(id, vk, slashed, appliedPoints, count);
    }

    /// @notice Total number of submitted disputes.
    function disputeCount() external view returns (uint256) {
        return disputeIds.length;
    }

    /// @notice Violation level that will be applied on the NEXT valid dispute for vk.
    function nextViolationLevel(address vk) public view returns (uint8) {
        uint32 next = validDisputeCount[vk] + 1;
        if (next >= offenseThreshold_malicious) return VIOLATION_MALICIOUS;
        if (next >= offenseThreshold_major)     return VIOLATION_MAJOR;
        if (next >= offenseThreshold_minor)     return VIOLATION_MINOR;
        return VIOLATION_WARNING;
    }

    // ─── Internal helpers ─────────────────────────────────────────────────────

    function _computeReceiptDigest(
        uint16  receiptVersion,
        bytes32 receiptNonce,
        address vk,
        bytes32 pieceRoot,
        uint64  pieceSize,
        bytes32 sectorIdHash,
        bytes32 sectorRoot,
        uint8   deadlineIndex,
        uint8   partitionIndex,
        bytes32 partitionRoot,
        uint64  serviceEnd,
        uint64  timestamp_,
        uint64  chainId_,
        address storageProofContract_
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(
            uint16(receiptVersion),
            receiptNonce,
            vk,
            pieceRoot,
            uint64(pieceSize),
            sectorIdHash,
            sectorRoot,
            uint8(deadlineIndex),
            uint8(partitionIndex),
            partitionRoot,
            uint64(serviceEnd),
            uint64(timestamp_),
            uint64(chainId_),
            storageProofContract_
        ));
    }

    function _recoverSigner(bytes32 digest, bytes calldata sig) internal pure returns (address) {
        if (sig.length != 65) revert InvalidSignature();
        bytes32 r;
        bytes32 s;
        uint8   v;
        assembly {
            r := calldataload(sig.offset)
            s := calldataload(add(sig.offset, 32))
            v := byte(0, calldataload(add(sig.offset, 64)))
        }
        if (v < 27) v += 27;
        if (v != 27 && v != 28) revert InvalidSignature();
        bytes32 ethHash = keccak256(abi.encodePacked(
            "\x19Ethereum Signed Message:\n32", digest
        ));
        address signer = ecrecover(ethHash, v, r, s);
        if (signer == address(0)) revert InvalidSignature();
        return signer;
    }

    function _resolve(bytes32 disputeId, DisputeStatus status, string memory reason) internal {
        disputes[disputeId].status = status;
        disputes[disputeId].reason = reason;
        address vk        = disputes[disputeId].vk;
        bytes32 sectorRoot = disputes[disputeId].sectorRoot;
        if (status == DisputeStatus.Valid) {
            emit DisputeValid(disputeId, vk, reason);
            // W8: lightweight sector-risk notice — count only, no unbounded array in the event.
            // DO clients use FileRegistrationSC.getCommitmentsForSector / assessSectorRisk
            // to enumerate affected commitments at their own pace.
            if (address(fileRegistration) != address(0)) {
                uint256 count = fileRegistration.sectorCommitmentCount(sectorRoot);
                if (count > 0) {
                    emit SectorRiskNotice(vk, sectorRoot, reason, count);
                }
            }
            _enforceW6(disputeId, vk);
        } else {
            emit DisputeInvalid(disputeId, vk, reason);
        }
    }

    /// @dev Returns (violationLevel, slashBps, repPenalty) for a given offense count.
    function _violationParams(uint32 count)
        internal view
        returns (uint8 level, uint256 slashBps, uint32 repPenalty)
    {
        if (count >= offenseThreshold_malicious) {
            return (VIOLATION_MALICIOUS, slashBps_malicious, repPenalty_malicious);
        }
        if (count >= offenseThreshold_major) {
            return (VIOLATION_MAJOR, slashBps_major, repPenalty_major);
        }
        if (count >= offenseThreshold_minor) {
            return (VIOLATION_MINOR, slashBps_minor, repPenalty_minor);
        }
        return (VIOLATION_WARNING, slashBps_warning, repPenalty_warning);
    }

    /// @dev Final judgment is independent of failed enforcement. Financial
    /// failures are never replayed against a later deposit (approved D2).
    function _enforceW6(bytes32 id, address vk) internal {
        uint32 count = ++validDisputeCount[vk];
        lastValidDisputeAt[vk] = uint64(block.timestamp);
        (uint8 level, uint256 bps, uint32 points) = _violationParams(count);
        uint256 registryBudget = level >= VIOLATION_MAJOR ? RESTRICTION_GAS : 0;
        uint64 until;
        if (level >= VIOLATION_MAJOR) {
            until = suspendedUntil[vk];
            DisputeRecord storage d = disputes[id];
            // Neither late submission nor repeat delivery starts a new clock.
            // Eligibility consults this decision before any payment callback.
            if (until == 0 || (until <= block.timestamp && vkRegistry.hasNewW6Evidence(
                vk, disputeCommitmentHash[id], d.sectorRoot, d.deadlineIndex, d.partitionIndex
            ))) {
                until = uint64(block.timestamp + 72 hours);
                suspendedUntil[vk] = until;
            }
        }
        // Reserve M-08 callback budgets after all adjudication reads.
        Enforcement storage r = _startEnforcement(id, vk, bps, points, level, address(0), registryBudget);
        r.until = until;
        _enforceMoney(r, id, bps, address(0));
        _enforceReputation(r, id, level);
        if (r.until != 0) {
            _setState(r, 3, EnforcementState.Pending);
            _attemptRestriction(id, 3);
            if (_done(r, 3)) emit VKSuspendedByDispute(vk, r.until, count);
        }
        _finishEnforcement(id, r);
        emit W6EnforcementApplied(id, vk, level, _done(r, 0) ? r.directAmount : 0,
            _done(r, 2) ? points : 0, count, _done(r, 3) ? r.until : 0, false);
    }

    function _lightEnforcement(bytes32 id, address vk, uint256 bps, uint32 points, address recipient)
        private returns (uint256, uint32)
    {
        Enforcement storage r = _startEnforcement(id, vk, bps, points, VIOLATION_WARNING, recipient, 0);
        _enforceMoney(r, id, bps, recipient);
        _enforceReputation(r, id, VIOLATION_WARNING);
        _finishEnforcement(id, r);
        return (_done(r, 0) ? r.directAmount : 0, _done(r, 2) ? points : 0);
    }

    function _startEnforcement(bytes32 id, address vk, uint256 bps, uint32 points,
                               uint8 level, address recipient, uint256 registryBudget)
        private returns (Enforcement storage r) {
        r = _enforcement[id];
        if (_enforcing || r.vk != address(0)) revert DuplicateDispute();
        // A nonfatal callback must not let estimateGas select a cheap, silently
        // underfunded execution. Reserve all applicable call budgets and bounded
        // storage/event bookkeeping; unused supplied gas is not consumed.
        uint256 required = 300000 + registryBudget;
        if (address(stakingManager) != address(0)) required += MONEY_GAS;
        if (address(reputationManager) != address(0)) required += REPUTATION_GAS;
        if (gasleft() < required) revert InsufficientEnforcementGas();
        _enforcing = true;
        r.vk = vk;
        r.registry = vkRegistry;
        r.staking = stakingManager;
        r.reputation = reputationManager;
        r.points = points;
        // Provenance only: no caller-provided witness can authorize a later debit.
        // No file-policy, PRE/requester identifier or early W6 depositor is recorded.
        r.context = keccak256(abi.encode(id, address(r.staking), address(r.reputation),
            address(r.registry), recipient, bps, doCompensationBps, points, level,
            suspensionSeconds_major, block.timestamp));
    }

    function _enforceMoney(Enforcement storage r, bytes32 id, uint256 bps, address recipient)
        private
    {
        if (address(r.staking) == address(0)) return;
        uint256 compBps = doCompensationBps;
        try this.executeFinancial{gas: MONEY_GAS}(id, bps, compBps, recipient)
            returns (uint32 states, uint256 direct, uint256 compensation, uint256, bytes32 basis) {
            r.states = (r.states & ~uint32(255)) | (states & 255);
            r.directAmount = direct;
            r.compensationAmount = compensation;
            r.context = keccak256(abi.encode(r.context, basis));
        } catch {
            _setState(r, 0, bps == 0 ? EnforcementState.Skipped : EnforcementState.Unassessed);
            if (recipient != address(0) && compBps > 0) _setState(r, 1, EnforcementState.Unassessed);
        }
    }

    function _enforceReputation(Enforcement storage r, bytes32 id, uint8 level) private {
        if (address(r.reputation) == address(0)) return;
        try this.executeReputation{gas: REPUTATION_GAS}(id, level)
            returns (bool credited) {
            _setState(r, 2, credited ? EnforcementState.Credited : EnforcementState.Applied);
        } catch { _setState(r, 2, EnforcementState.Unassessed); }
    }

    function _state(Enforcement storage r, uint8 action) private view returns (EnforcementState) {
        return EnforcementState(uint8(r.states >> (uint256(action) << 2)) & 15);
    }

    function _setState(Enforcement storage r, uint8 action, EnforcementState value) private {
        uint32 shift = uint32(action) << 2;
        r.states = (r.states & ~(uint32(15) << shift)) | (uint32(value) << shift);
    }

    function _done(Enforcement storage r, uint8 action) private view returns (bool) {
        EnforcementState s = _state(r, action);
        return s == EnforcementState.Applied || s == EnforcementState.Credited;
    }

    function _finishEnforcement(bytes32 id, Enforcement storage r) private {
        emit EnforcementOutcome(id, r.states);
        _enforcing = false;
    }

    modifier enforcementSelf() {
        if (msg.sender != address(this) || !_enforcing) revert Unauthorized();
        _;
    }

    // The self-only frame also catches ABI decoding failures and rolls back
    // subcall effects; Solidity try/catch alone does not catch caller-side decoding.
    function executeFinancial(bytes32 id, uint256 bps, uint256 compBps, address recipient)
        external enforcementSelf returns (uint32, uint256, uint256, uint256, bytes32)
    {
        Enforcement storage r = _enforcement[id];
        (uint32 states, uint256 direct, uint256 compensation, uint256 minimum, bytes32 basis) =
            r.staking.assessVKDispute(r.vk, bps, compBps, recipient);
        // Only assessed/funded, explicit skip, or unknown assessment are valid
        // financial results. An incompatible status schema must roll back too.
        uint256 allowed = (1 << uint8(EnforcementState.Applied)) |
            (1 << uint8(EnforcementState.Credited)) | (1 << uint8(EnforcementState.Skipped)) |
            (1 << uint8(EnforcementState.Unassessed));
        if (states > 255 || ((allowed >> (states & 15)) & 1) == 0 ||
            (((allowed | 1) >> (states >> 4)) & 1) == 0) revert InvalidParameters();
        return (states, direct, compensation, minimum, basis);
    }

    function executeReputation(bytes32 id, uint8 level) external enforcementSelf returns (bool) {
        Enforcement storage r = _enforcement[id];
        return r.reputation.recordVKDisputePenaltyFor(r.vk, r.points, level, id);
    }

    function _attemptRestriction(bytes32 id, uint8 action) private {
        try this.executeRestriction{gas: RESTRICTION_GAS}(id, action) {} catch {}
    }

    function executeRestriction(bytes32 id, uint8 action) external enforcementSelf returns (uint256 remaining) {
        Enforcement storage r = _enforcement[id];

        if (action == 3 && r.until <= block.timestamp) {
            _setState(r, action, EnforcementState.Expired);
            return 0;
        }
        try r.registry.getVaultKeeper{gas: 100000}(r.vk) returns (IVaultKeeperRegistry_W6.Profile memory p) {
            if (p.vkAddress != r.vk) return 0;
            if ((action == 3 && p.suspendedUntil >= r.until) || (action == 4 && !p.active)) {
                _setState(r, action, EnforcementState.Applied);
            } else if (action == 3) {
                try r.registry.suspendVaultKeeper{gas: 100000}(r.vk, r.until) {
                    _setState(r, action, EnforcementState.Applied);
                } catch {}
            } else {
                try r.registry.deactivateVaultKeeper{gas: 100000}(r.vk) {
                    _setState(r, action, EnforcementState.Applied);
                } catch {}
            }
        } catch {}
    }

    /// @notice Original registry decisions only. No historical financial debit,
    /// reputation repricing, new counter or caller-supplied target/beneficiary.
    function retryEnforcement(bytes32 id) external returns (uint32) {
        Enforcement storage r = _enforcement[id];
        if (_enforcing || r.vk == address(0)) revert InvalidParameters();
        bool suspensionPending = _state(r, 3) == EnforcementState.Pending;
        bool deactivationPending = _state(r, 4) == EnforcementState.Pending;
        uint256 budget = (suspensionPending ? RESTRICTION_GAS : 0)
            + (deactivationPending ? RESTRICTION_GAS : 0);
        if (budget != 0 && gasleft() < budget + 80000) revert InsufficientEnforcementGas();
        _enforcing = true;
        if (suspensionPending) _attemptRestriction(id, 3);
        if (deactivationPending) _attemptRestriction(id, 4);
        _finishEnforcement(id, r);
        return r.states;
    }

    /// @notice States are historical initial outcomes: Credited means fully
    /// funded, not necessarily still undelivered. Current credit is at staking.
    function enforcementStatus(bytes32 id) external view returns (
        bool exists, uint32 states, bytes32 context, uint256 directAmount,
        uint256 compensationAmount, uint32 points, uint64 until
    ) {
        Enforcement storage r = _enforcement[id];
        return (r.vk != address(0), r.states, r.context, r.directAmount, r.compensationAmount, r.points, r.until);
    }

    // Retained solely to decode historical generations; new setters emit DependencyUpdated.
    event StakingManagerSet(address indexed sm);
    event ReputationManagerSet(address indexed rm);
    event VKRegistrySet(address indexed vkr);
    event FileRegistrationSet(address indexed fileRegistration);
    event DependencyUpdated(bytes4 indexed setter, address indexed previousDependency, address indexed newDependency);
    function _dependencyUpdated(address previousDependency, address newDependency) private {
        emit DependencyUpdated(msg.sig, previousDependency, newDependency);
    }

    // Appended: preserve every pre-existing storage slot and field.
    uint256 private _pendingOwner;
    function pendingOwner() public view returns (address) { return address(uint160(_pendingOwner)); }
    event OwnershipTransferStarted(address indexed previousOwner, address indexed newOwner);
}
