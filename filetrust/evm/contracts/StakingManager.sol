// SPDX-License-Identifier: FSL-1.1-ALv2
//
//███████╗██╗██╗     ███████╗████████╗██████╗ ██╗   ██╗███████╗████████╗
//██╔════╝██║██║     ██╔════╝╚══██╔══╝██╔══██╗██║   ██║██╔════╝╚══██╔══╝
//█████╗  ██║██║     █████╗     ██║   ██████╔╝██║   ██║███████╗   ██║
//██╔══╝  ██║██║     ██╔══╝     ██║   ██╔══██╗██║   ██║╚════██║   ██║
//██║     ██║███████╗███████╗   ██║   ██║  ██║╚██████╔╝███████║   ██║
//╚═╝     ╚═╝╚══════╝╚══════╝   ╚═╝   ╚═╝  ╚═╝ ╚═════╝ ╚══════╝   ╚═╝
//
// Contract: StakingManager
// Purpose:  Stake put up by Guardians and Vault Keepers, what locks it, and what it
//           costs them to break a promise.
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

import "./governance/FileTrustOwnable.sol";
import "./PayoutLib.sol";

interface IGuardianRegistry {
    function isActiveGuardian(address guardian) external view returns (bool);
    function minStake() external view returns (uint256);
    function admissionMinStakeOf(address guardian) external view returns (uint256);
}

interface IGuardianShareProof_Staking {
    function hasActiveGuardianObligations(address guardian) external view returns (bool);
}

interface IVaultKeeperRegistry_SM {
    function isRegisteredVaultKeeper(address vk) external view returns (bool);
    function latestServiceEnd(address vk) external view returns (uint64);
}

interface IDkgAttemptEscrow_SM {
    function staking() external view returns (address);
}

/// @dev Who may take stake is fixed when the protocol is deployed. The slashers are
///      bound once, as protocol contracts, and afterwards can only be revoked; the DKG
///      attempt escrow is bound once and must name this contract as its own. Slashed
///      stake goes to the treasury, a contract named at construction, never the owner.
contract StakingManager is FileTrustOwnable {
    mapping(address => uint256) public stakeOf;
    mapping(address => uint256) public lockedStakeOf;
    mapping(address => bool) public authorizedSlashers;

    uint256 public minStake;
    address public treasury;
    address public guardianRegistry;
    address public guardianShareProof;
    address public vaultKeeperRegistry;
    address public dkgAttemptEscrow;
    /// @notice True once the slashers are bound; from then on they can only be revoked.
    bool public slashersBound;
    /// @notice True once a DKG attempt escrow was bound. None is bound again, also after
    ///         that one is revoked.
    bool public dkgAttemptEscrowBound;

    // VK-dispute payouts only. These funds have already left stakeOf and
    // cannot be withdrawn as stake or charged by another penalty.
    mapping(address => uint256) public vkDisputeCredit;
    uint256 public vkDisputeCreditLiability;
    bool private _vkDisputePaying;

    // PRE/DKG reputation penalties only: actual deducted Guardian stake, held
    // for the original treasury when delivery fails. No VK or requester funds.
    mapping(address => uint256) public guardianPenaltyCredit;
    uint256 public guardianPenaltyCreditLiability;
    bool private _guardianPenaltyPaying;

    event GuardianPenaltyCreditFunded(address indexed recipient, uint256 amount);
    event GuardianPenaltyCreditPaid(address indexed recipient, uint256 amount);

    modifier guardianPenaltyPayment() {
        require(!_guardianPenaltyPaying, "StakingManager: guardian payout in progress");
        _guardianPenaltyPaying = true;
        _;
        _guardianPenaltyPaying = false;
    }

    event VKDisputeCreditFunded(address indexed recipient, uint256 amount);
    event VKDisputeCreditPaid(address indexed recipient, uint256 amount);

    modifier vkDisputePayment() {
        require(!_vkDisputePaying, "StakingManager: payout in progress");
        _vkDisputePaying = true;
        _;
        _vkDisputePaying = false;
    }

    /// @notice Share of a Guardian penalty paid to an independent reporter, in basis points;
    ///         the treasury gets the rest.
    uint256 public constant REPORTER_SHARE_BPS = 1_000;
    /// @notice Most one Guardian penalty takes, in basis points of the minimum stake the
    ///         Guardian was admitted with.
    uint256 public constant GUARDIAN_PENALTY_CAP_BPS = 100;

    event StakeDeposited(address indexed guardian, uint256 amount, uint256 totalStake);
    event StakeWithdrawn(address indexed guardian, uint256 amount, uint256 remainingStake);
    event StakeLocked(address indexed guardian, uint256 amount, uint256 lockedStake);
    event StakeUnlocked(address indexed guardian, uint256 amount, uint256 lockedStake);
    event StakeSlashed(address indexed guardian, uint256 amount, uint256 remainingStake, address indexed treasury);
    event MinimumStakeUpdated(uint256 minStake);
    event TreasuryUpdated(address indexed treasury);
    event AuthorizedSlasherUpdated(address indexed slasher, bool allowed);
    event GuardianRegistryUpdated(address indexed guardianRegistry);
    event GuardianShareProofUpdated(address indexed guardianShareProof);
    event VaultKeeperRegistryUpdated(address indexed vaultKeeperRegistry);
    event DkgAttemptEscrowUpdated(address indexed escrow);
    event DkgBondReserved(bytes32 indexed attemptId, address indexed guardian, uint256 amount);

    constructor(uint256 _minStake, address _treasury) Ownable(msg.sender) {
        _requireTreasury(_treasury);
        minStake = _minStake;
        treasury = _treasury;
    }

    receive() external payable {
        revert("StakingManager: use depositStake");
    }

    modifier onlyAuthorizedSlasher() {
        require(authorizedSlashers[msg.sender], "StakingManager: not authorized slasher");
        _;
    }

    function setMinStake(uint256 _minStake) external onlyOwner {
        minStake = _minStake;
        emit MinimumStakeUpdated(_minStake);
    }

    function minimumGuardianStake() external view returns (uint256) {
        return minStake;
    }

    function setTreasury(address _treasury) external onlyOwner {
        _requireTreasury(_treasury);
        _dependencyUpdated(address(treasury), address(_treasury));
        treasury = _treasury;
    }

    /// @dev Slashed stake belongs to the protocol, so the treasury is a contract -- a
    ///      multisig, a timelock or a treasury contract -- and never a single key such as
    ///      the deployer's.
    function _requireTreasury(address _treasury) private view {
        require(_treasury.code.length != 0 && _treasury != address(this), "StakingManager: treasury must be a contract");
    }

    // The sources of truth below are bound once (Phase 2, D7): re-pointing one would change
    // admission minimums, penalty caps or withdrawal obligations under live stake. A new
    // protocol version comes with its own StakingManager.
    function setGuardianRegistry(address registry) external onlyOwner {
        require(registry != address(0) && guardianRegistry == address(0), "StakingManager: guardian registry bound once");
        _dependencyUpdated(address(guardianRegistry), address(registry));
        guardianRegistry = registry;
    }

    function setGuardianShareProof(address shareProof) external onlyOwner {
        require(shareProof != address(0) && guardianShareProof == address(0), "StakingManager: share proof bound once");
        _dependencyUpdated(address(guardianShareProof), address(shareProof));
        guardianShareProof = shareProof;
    }

    function setVaultKeeperRegistry(address _vkr) external onlyOwner {
        require(_vkr != address(0) && vaultKeeperRegistry == address(0), "StakingManager: VK registry bound once");
        _dependencyUpdated(address(vaultKeeperRegistry), address(_vkr));
        vaultKeeperRegistry = _vkr;
    }

    /// @notice Authorize the protocol contracts that may lock and slash stake. Called once,
    ///         at deployment, with every slasher; afterwards the list can only shrink, so
    ///         no owner can later add a contract, or a key, that takes stake.
    function bindSlashers(address[] calldata slashers) external onlyOwner {
        require(!slashersBound && slashers.length != 0, "StakingManager: slashers already bound");
        slashersBound = true;
        for (uint256 i = 0; i < slashers.length; ++i) {
            address slasher = slashers[i];
            require(slasher.code.length != 0 && !authorizedSlashers[slasher], "StakingManager: invalid slasher");
            authorizedSlashers[slasher] = true;
            emit AuthorizedSlasherUpdated(slasher, true);
        }
    }

    /// @notice Take a compromised slasher's rights away for good.
    function revokeSlasher(address slasher) external onlyOwner {
        require(authorizedSlashers[slasher], "StakingManager: not a slasher");
        authorizedSlashers[slasher] = false;
        emit AuthorizedSlasherUpdated(slasher, false);
    }

    /// @notice Bind the DKG attempt escrow, once. It must be a contract that names this
    ///         StakingManager as its own, so the collateral it reserves can only come back
    ///         here (DkgAttemptEscrow.staking is immutable).
    function setDkgAttemptEscrow(address escrow) external onlyOwner {
        require(!dkgAttemptEscrowBound, "StakingManager: escrow already bound");
        require(
            escrow.code.length != 0 && IDkgAttemptEscrow_SM(escrow).staking() == address(this),
            "StakingManager: invalid escrow"
        );
        dkgAttemptEscrowBound = true;
        _dependencyUpdated(address(dkgAttemptEscrow), address(escrow));
        dkgAttemptEscrow = escrow;
    }

    /// @notice Stop a compromised escrow from reserving more collateral. What it already
    ///         holds still comes back through depositStakeFor. No escrow is bound again,
    ///         so new DKG attempts need a new deployment after this.
    function revokeDkgAttemptEscrow() external onlyOwner {
        require(dkgAttemptEscrow != address(0), "StakingManager: no escrow");
        _dependencyUpdated(address(dkgAttemptEscrow), address(address(0)));
        dkgAttemptEscrow = address(0);
    }

    /// @notice Segregate consented DKG collateral from other protocol penalties.
    /// @dev Only the configured attempt escrow may reserve it, after the
    /// coordinator validates acceptance. Existing locks and minimum stake stay
    /// backed. Returning unused collateral uses depositStakeFor, not a slash.
    function reserveDkgBond(bytes32 attemptId, address guardian, uint256 amount) external {
        require(msg.sender == dkgAttemptEscrow, "StakingManager: not DKG escrow");
        require(amount > 0 && attemptId != bytes32(0), "StakingManager: invalid DKG bond");
        uint256 available = availableStake(guardian);
        require(available >= minStake && amount <= available - minStake, "StakingManager: insufficient DKG backing");
        stakeOf[guardian] -= amount;
        PayoutLib.send(msg.sender, amount);
        emit DkgBondReserved(attemptId, guardian, amount);
    }

    function depositStake() external payable {
        _depositStakeFor(msg.sender, msg.value);
    }

    function depositStakeFor(address guardian) external payable {
        require(guardian != address(0), "StakingManager: zero guardian");
        _depositStakeFor(guardian, msg.value);
    }

    function _depositStakeFor(address guardian, uint256 amount) internal {
        require(msg.value > 0, "StakingManager: zero deposit");
        require(amount == msg.value, "StakingManager: bad deposit");
        stakeOf[guardian] += amount;
        emit StakeDeposited(guardian, amount, stakeOf[guardian]);
    }

    function withdrawStake(uint256 amount) external {
        _withdrawStake(msg.sender, amount);
    }

    /// @notice GuardianRegistry.withdrawStake, for the Guardian that called it: the stake
    ///         is paid to that Guardian, under exactly the rules of withdrawStake.
    function withdrawStakeFor(address guardian, uint256 amount) external {
        require(msg.sender == guardianRegistry, "StakingManager: not guardian registry");
        _withdrawStake(guardian, amount);
    }

    function _withdrawStake(address staker, uint256 amount) private {
        require(amount > 0, "StakingManager: zero amount");
        require(availableStake(staker) >= amount, "StakingManager: insufficient available stake");

        uint256 newStake = stakeOf[staker] - amount;
        // The minimum is what an active Guardian keeps, not a lock on everyone who ever
        // registered. A Guardian that is not active -- it deactivated, or a raised
        // minimum left it below the new figure -- takes its stake out once no obligation
        // holds it, so changing the minimum never traps stake that is already in.
        if (guardianRegistry != address(0) && IGuardianRegistry(guardianRegistry).isActiveGuardian(staker)) {
            require(newStake >= minStake, "StakingManager: active guardian needs min stake");
        }

        if (guardianShareProof != address(0)) {
            require(
                !IGuardianShareProof_Staking(guardianShareProof).hasActiveGuardianObligations(staker),
                "StakingManager: active service obligations"
            );
        }

        if (vaultKeeperRegistry != address(0)) {
            IVaultKeeperRegistry_SM vkReg = IVaultKeeperRegistry_SM(vaultKeeperRegistry);
            if (vkReg.isRegisteredVaultKeeper(staker)) {
                require(
                    block.timestamp >= vkReg.latestServiceEnd(staker),
                    "StakingManager: VK has active storage obligations"
                );
            }
        }

        stakeOf[staker] = newStake;
        PayoutLib.send(staker, amount);
        emit StakeWithdrawn(staker, amount, newStake);
    }

    function lockStake(address guardian, uint256 amount) external onlyAuthorizedSlasher {
        require(amount > 0, "StakingManager: zero amount");
        require(availableStake(guardian) >= amount, "StakingManager: insufficient available stake");

        lockedStakeOf[guardian] += amount;
        emit StakeLocked(guardian, amount, lockedStakeOf[guardian]);
    }

    function unlockStake(address guardian, uint256 amount) external onlyAuthorizedSlasher {
        require(amount > 0, "StakingManager: zero amount");
        require(lockedStakeOf[guardian] >= amount, "StakingManager: not enough locked stake");

        lockedStakeOf[guardian] -= amount;
        emit StakeUnlocked(guardian, amount, lockedStakeOf[guardian]);
    }

    function slash(address guardian, uint256 amount) external onlyAuthorizedSlasher {
        require(amount > 0, "StakingManager: zero amount");
        require(stakeOf[guardian] > 0, "StakingManager: no stake to slash");

        uint256 slashAmount = amount;
        if (slashAmount > stakeOf[guardian]) {
            slashAmount = stakeOf[guardian];
        }

        stakeOf[guardian] -= slashAmount;
        if (lockedStakeOf[guardian] > stakeOf[guardian]) {
            lockedStakeOf[guardian] = stakeOf[guardian];
        }

        address recipient = treasury;
        PayoutLib.send(recipient, slashAmount);

        emit StakeSlashed(guardian, slashAmount, stakeOf[guardian], recipient);
    }

    function slashTo(address guardian, uint256 amount, address recipient) external onlyAuthorizedSlasher {
        require(amount > 0, "StakingManager: zero amount");
        require(recipient != address(0), "StakingManager: zero recipient");
        require(stakeOf[guardian] > 0, "StakingManager: no stake to slash");

        uint256 slashAmount = amount;
        if (slashAmount > stakeOf[guardian]) {
            slashAmount = stakeOf[guardian];
        }

        stakeOf[guardian] -= slashAmount;
        if (lockedStakeOf[guardian] > stakeOf[guardian]) {
            lockedStakeOf[guardian] = stakeOf[guardian];
        }

        PayoutLib.send(recipient, slashAmount);

        emit StakeSlashed(guardian, slashAmount, stakeOf[guardian], recipient);
    }

    /// @dev One assessment read, with the original treasury, for the dispute caller.
    function vkDisputeBasis(address vk) external view returns (uint256, uint256, address) {
        return (stakeOf[vk], minStake, treasury);
    }

    /// @notice Authorized VK-dispute charge. The caller authenticates the original
    /// recipient as it does for slashTo; withdrawal cannot substitute another one.
    /// Existing non-VK slash/slashTo semantics are deliberately unchanged.
    function slashForVKDispute(address vk, uint256 amount, address recipient)
        external onlyAuthorizedSlasher vkDisputePayment returns (uint256 taken, bool credited)
    {
        require(amount > 0 && recipient != address(0), "StakingManager: invalid dispute payout");
        require(stakeOf[vk] > 0, "StakingManager: no stake to slash");
        return _fundVKDispute(vk, amount, recipient);
    }

    /// @notice Assess and fund the two original-event financial actions once.
    /// No external recipient can revert either deduction: refusal becomes credit.
    /// Returns four-bit direct/compensation states matching the dispute protocol.
    function assessVKDispute(address vk, uint256 bps, uint256 compBps, address depositor)
        external onlyAuthorizedSlasher vkDisputePayment returns (
            uint32 states, uint256 direct, uint256 compensation, uint256 minimum, bytes32 basis
        )
    {
        minimum = minStake;
        address originalTreasury = treasury;
        uint256 originalStake = stakeOf[vk];
        basis = keccak256(abi.encode(originalStake, minimum, originalTreasury));
        uint8 directState;
        (direct, directState) = _assessVKPayment(vk, minimum > 0 ? minimum : originalStake, bps, originalTreasury);
        states = directState;
        if (depositor != address(0) && compBps > 0) {
            uint8 compState;
            (compensation, compState) = _assessVKPayment(vk, minimum, compBps, depositor);
            states |= uint32(compState) << 4;
        }
    }

    function _assessVKPayment(address vk, uint256 base, uint256 bps, address recipient)
        private returns (uint256 amount, uint8 state)
    {
        // Overflow is an unknown assessment, not a successful zero penalty.
        if (bps != 0 && base > type(uint256).max / bps) return (0, 6);
        amount = base * bps / 10000;
        if (amount > stakeOf[vk]) amount = stakeOf[vk];
        if (amount == 0) return (0, 3); // Existing zero/capped-stake forgiveness.
        bool credited;
        (amount, credited) = _fundVKDispute(vk, amount, recipient);
        state = credited ? 2 : 1;
    }

    function _fundVKDispute(address vk, uint256 amount, address recipient)
        private returns (uint256 taken, bool credited)
    {
        taken = amount < stakeOf[vk] ? amount : stakeOf[vk];
        stakeOf[vk] -= taken;
        if (lockedStakeOf[vk] > stakeOf[vk]) lockedStakeOf[vk] = stakeOf[vk];
        credited = !PayoutLib.trySend(recipient, taken);
        if (credited) {
            vkDisputeCredit[recipient] += taken;
            vkDisputeCreditLiability += taken;
            emit VKDisputeCreditFunded(recipient, taken);
        }
        emit StakeSlashed(vk, taken, stakeOf[vk], recipient);
    }

    /// @notice Anyone may trigger delivery, only to the already credited recipient.
    /// Failed delivery rolls back the credit deletion; no stake is touched.
    function withdrawVKDisputeCredit(address recipient) external vkDisputePayment {
        uint256 amount = vkDisputeCredit[recipient];
        require(amount > 0, "StakingManager: no dispute credit");
        vkDisputeCredit[recipient] = 0;
        vkDisputeCreditLiability -= amount;
        PayoutLib.send(recipient, amount);
        emit VKDisputeCreditPaid(recipient, amount);
    }

    /// @notice Take a Guardian penalty of `amount` in one step, at most guardianPenaltyCap and
    ///         at most the stake: REPORTER_SHARE_BPS of what is taken goes to `reporter`, the
    ///         rest to the treasury. With no reporter (zero, or the Guardian itself) the
    ///         treasury gets it all. The caller names the reporter, never where the rest goes.
    ///         A zero cap takes nothing. Returns what was taken.
    function slashGuardianPenalty(address guardian, uint256 amount, address reporter)
        external
        onlyAuthorizedSlasher
        returns (uint256 slashed)
    {
        uint256 cap = guardianPenaltyCap(guardian);
        slashed = amount < cap ? amount : cap;
        if (slashed == 0) return 0;
        uint256 stake = stakeOf[guardian];
        require(stake > 0, "StakingManager: no stake to slash");
        if (slashed > stake) slashed = stake;

        stake -= slashed;
        stakeOf[guardian] = stake;
        if (lockedStakeOf[guardian] > stake) {
            lockedStakeOf[guardian] = stake;
        }

        uint256 share = reporter == address(0) || reporter == guardian ? 0 : slashed * REPORTER_SHARE_BPS / 10_000;
        address recipient = treasury;
        PayoutLib.send(recipient, slashed - share);
        emit StakeSlashed(guardian, slashed - share, stake, recipient);
        if (share != 0) {
            PayoutLib.send(reporter, share);
            emit StakeSlashed(guardian, share, stake, reporter);
        }
    }

    /// @notice Synchronous assessed PRE/DKG reputation charge. The complaint
    /// fine uses its original admission cap; serious points use the existing
    /// ordinary-stake cap. Both pay only the treasury at assessment time.
    function slashGuardianPenaltyWithCredit(address guardian, uint256 amount, bool admissionCapped)
        external onlyAuthorizedSlasher guardianPenaltyPayment returns (uint256 slashed, bool credited)
    {
        slashed = amount;
        if (admissionCapped) {
            uint256 cap = guardianPenaltyCap(guardian);
            if (slashed > cap) slashed = cap;
            if (slashed == 0) return (0, false);
        }
        require(slashed > 0 && stakeOf[guardian] > 0, "StakingManager: no assessed guardian charge");
        if (slashed > stakeOf[guardian]) slashed = stakeOf[guardian];
        stakeOf[guardian] -= slashed;
        if (lockedStakeOf[guardian] > stakeOf[guardian]) lockedStakeOf[guardian] = stakeOf[guardian];
        address recipient = treasury;
        credited = !PayoutLib.trySend(recipient, slashed);
        if (credited) {
            guardianPenaltyCredit[recipient] += slashed;
            guardianPenaltyCreditLiability += slashed;
            emit GuardianPenaltyCreditFunded(recipient, slashed);
        }
        emit StakeSlashed(guardian, slashed, stakeOf[guardian], recipient);
    }

    /// @notice Permissionless delivery of backed cash to its fixed recipient.
    function withdrawGuardianPenaltyCredit(address recipient) external guardianPenaltyPayment {
        uint256 amount = guardianPenaltyCredit[recipient];
        require(amount > 0, "StakingManager: no guardian credit");
        guardianPenaltyCredit[recipient] = 0;
        guardianPenaltyCreditLiability -= amount;
        PayoutLib.send(recipient, amount);
        emit GuardianPenaltyCreditPaid(recipient, amount);
    }

    /// @notice Most one penalty takes from `guardian`: GUARDIAN_PENALTY_CAP_BPS of the minimum
    ///         stake GuardianRegistry admitted it with. A later minimum, a top-up or a
    ///         re-registration does not change it. Without a registry or a record it is zero.
    function guardianPenaltyCap(address guardian) public view returns (uint256) {
        if (guardianRegistry == address(0)) return 0;
        return IGuardianRegistry(guardianRegistry).admissionMinStakeOf(guardian) * GUARDIAN_PENALTY_CAP_BPS / 10_000;
    }

    /// @notice Most a Guardian penalty may be set to: GUARDIAN_PENALTY_CAP_BPS of the minimum
    ///         stake new Guardians are admitted with. Guardians admitted under a different
    ///         minimum are still charged at most their own cap.
    function maxGuardianPenaltyWei() external view returns (uint256) {
        if (guardianRegistry == address(0)) return 0;
        return IGuardianRegistry(guardianRegistry).minStake() * GUARDIAN_PENALTY_CAP_BPS / 10_000;
    }

    function availableStake(address guardian) public view returns (uint256) {
        uint256 stake = stakeOf[guardian];
        uint256 locked = lockedStakeOf[guardian];
        return stake <= locked ? 0 : stake - locked;
    }

    function hasMinimumStake(address guardian) public view returns (bool) {
        return stakeOf[guardian] >= minStake;
    }
    /// @notice Canonical dependency update; legacy event declarations remain for historical decoding.
    event DependencyUpdated(bytes4 indexed setter, address indexed previousDependency, address indexed newDependency);
    function _dependencyUpdated(address previousDependency, address newDependency) private {
        emit DependencyUpdated(msg.sig, previousDependency, newDependency);
    }
}
