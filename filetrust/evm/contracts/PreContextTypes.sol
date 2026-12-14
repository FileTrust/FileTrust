// SPDX-License-Identifier: FSL-1.1-ALv2
//
//███████╗██╗██╗     ███████╗████████╗██████╗ ██╗   ██╗███████╗████████╗
//██╔════╝██║██║     ██╔════╝╚══██╔══╝██╔══██╗██║   ██║██╔════╝╚══██╔══╝
//█████╗  ██║██║     █████╗     ██║   ██████╔╝██║   ██║███████╗   ██║
//██╔══╝  ██║██║     ██╔══╝     ██║   ██╔══██╗██║   ██║╚════██║   ██║
//██║     ██║███████╗███████╗   ██║   ██║  ██║╚██████╔╝███████║   ██║
//╚═╝     ╚═╝╚══════╝╚══════╝   ╚═╝   ╚═╝  ╚═╝ ╚═════╝ ╚══════╝   ╚═╝
//
// Contract: PreContextTypes
// Purpose: Shared immutable funded PRE execution context types and interfaces.
//           the readers the owner has admitted.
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

/// @dev Shared ABI types only; this library deploys no accounting subsystem.
library PreContextTypes {
    struct Share {
        address guardian;
        uint256 x;
        uint256 y;
        uint256 ceilingSu;
    }
    struct Pricing {
        uint256 requiredEscrow;
        uint256 rate;
        uint256 gasPrice;
        uint256 overhead;
        uint256 readySu;
        uint256 requesterGas;
    }
    struct Execution {
        bool exists;
        bool released;
        address protocol;
        address coordinator;
        address dispute;
        address verifier;
        address rewards;
        address reputation;
        address staking;
        address shareProof;
        address registry;
        address workReward;
        uint32 epoch;
        uint32 version;
        uint8 threshold;
        uint256 keyX;
        uint256 keyY;
        uint256 maxInactivity;
        Pricing pricing;
        Share[] shares;
    }
}

interface IPreProtocolContext {
    function dataVault() external view returns (address);
    function coordinator() external view returns (address);
    function disputeManager() external view returns (address);
    function v2PrePartialVerifier() external view returns (address);
    function rewardManager() external view returns (address);
    function reputationManager() external view returns (address);
    function stakingManager() external view returns (address);
    function guardianShareProof() external view returns (address);
    function guardianWorkReward() external view returns (address);
    function maxInactivitySeconds() external view returns (uint256);
}

interface IPreVaultContext {
    function accessRequests(uint256 id) external view returns (
        address,bool,uint32,uint32,bytes32,uint256,string memory,uint64,uint256,uint256
    );
    function getAccessRequest(uint256 id) external view returns (
        bool,bytes32,address,uint256,string memory,uint64,uint32,uint256,uint256,uint256[] memory
    );
    function rewardManager() external view returns (address);
    function getAccessRequestShareVersion(uint256 id) external view returns (uint32);
}

interface IPreRewardsContext {
    function suToWeiRate() external view returns (uint256);
    function fixedGasPriceWei() external view returns (uint256);
    function overheadGasV2PreBatchPartial() external view returns (uint256);
    function preReadyNotUsedSu() external view returns (uint256);
    function estimatedGasPreRequest() external view returns (uint256);
    function estimateV2PreEscrow(bytes32 fileId,uint256 batchId) external view returns (uint256);
    function guardianActionIncentiveSu(address guardian,bytes32 action) external view returns (uint256,bool);
    function isAccessEscrowComplete(uint256 id) external view returns (bool);
}

interface IPreContextACL {
    function preparationDigest(address protocol,bytes32 fileId) external view returns (bytes32);
    function capturePreContext(uint256 id) external;
    function getPreContext(address vault,uint256 id) external view returns (PreContextTypes.Execution memory);
    function releasePreContext(address vault,uint256 id) external;
    function clearPreContextIntent(address vault,uint256 id) external;
    function hasPendingPreObligation(address guardian) external view returns (bool);
    function prePricing(address vault,uint256 id) external view returns (uint256,uint256,uint256,uint256);
    function calculatePreReward(address vault,uint256 id,address guardian,bytes32 action,uint256 measuredGas)
        external view returns (uint256,uint256,uint256,uint256,uint256,uint256,bool,uint256);
}
