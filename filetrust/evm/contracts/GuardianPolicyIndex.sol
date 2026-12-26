// SPDX-License-Identifier: FSL-1.1-ALv2
//
//███████╗██╗██╗     ███████╗████████╗██████╗ ██╗   ██╗███████╗████████╗
//██╔════╝██║██║     ██╔════╝╚══██╔══╝██╔══██╗██║   ██║██╔════╝╚══██╔══╝
//█████╗  ██║██║     █████╗     ██║   ██████╔╝██║   ██║███████╗   ██║
//██╔══╝  ██║██║     ██╔══╝     ██║   ██╔══██╗██║   ██║╚════██║   ██║
//██║     ██║███████╗███████╗   ██║   ██║  ██║╚██████╔╝███████║   ██║
//╚═╝     ╚═╝╚══════╝╚══════╝   ╚═╝   ╚═╝  ╚═╝ ╚═════╝ ╚══════╝   ╚═╝
//
// Contract: GuardianPolicyIndex
// Purpose:  Bound Guardian history queries without deleting original evidence.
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

interface IGuardianHistoryParent {
    function acl() external view returns (address);
    function coordinatorV2() external view returns (address);
    function getGuardianPolicyCount(address) external view returns (uint256);
    function getGuardianPolicyAt(address,uint256) external view returns (bytes32);
    function getShareProofRecord(bytes32,uint32,address,uint256) external view returns (bool,bool,uint256);
    function getPolicyServicePeriod(bytes32) external view returns (bool,uint256,uint256,uint256);
    function _policyEligibilityInfo(bytes32,address,uint256) external view returns (bool,uint32,uint8,bool,bool);
}
interface IGuardianHistoryACL {
    function guardianPolicyIndex() external view returns (address);
    function guardianRegistry() external view returns (address);
    function getFilePolicy(bytes32) external view returns (bool,bool,address,uint8,address[] memory);
}
interface IGuardianHistoryCoordinator {
    function getV2Key(bytes32) external view returns (bool,bool,address,uint8,uint8,uint32,uint32,uint256,uint256);
}

interface IGuardianHistoryRegistry {
    function getGuardianAvailability(address) external view returns (uint256,bool,bool);
}

/// @notice An order-preserving interval index, not a new obligation ledger.
/// Leaves refer to the unchanged public registration history. Closed intervals
/// prune complete subtrees; no service, proof, penalty or financial record is deleted.
contract GuardianPolicyIndex {
    IGuardianHistoryParent public shareProof;
    uint256 public registrationCount;
    struct Node { uint64 start; uint64 end; uint64 maxEnd; uint8 height; uint64 left; uint64 right; }
    struct Tree { uint64 root; bytes32[] ids; Node[] nodes; }
    struct MatchBuffer { uint256[] entries; uint256 used; }
    address private _bindingACL;
    mapping(address => Tree) private _trees;
    mapping(address => mapping(bytes32 => uint256)) private _positions;
    mapping(bytes32 => address[]) private _members;
    mapping(address => mapping(uint256 => bytes32[])) private _attempts;
    // Four uint64 registration ordinals share one word across four proof epochs.
    mapping(address => mapping(uint256 => uint256)) private _firstAttemptWords;
    // Authenticated registration ordinals; existing history and Tree layout stay intact.
    mapping(address => mapping(uint256 => bytes32)) private _cachedPolicyIds;

    constructor() { shareProof = IGuardianHistoryParent(msg.sender); }
    modifier onlyParent() { require(msg.sender == address(shareProof)); _; }
    function acl() public view returns (address) { return shareProof.acl(); }
    function _bound() private view returns (bool) {
        try IGuardianHistoryACL(acl()).guardianPolicyIndex() returns (address index) {
            return index == address(this);
        } catch { return false; }
    }

    function track(address guardian, bytes32 policy) external onlyParent {
        ++registrationCount;
        if (!_bound()) return;
        _bindingACL = acl();
        Tree storage t = _trees[guardian];
        if (t.nodes.length == 0) t.nodes.push();
        require(t.nodes.length < type(uint64).max);
        uint64 id = uint64(t.nodes.length);
        // An authorized ACL switch can admit registrations while unbound. Do
        // not assign a wrong ordinal or reject later legitimate registrations.
        // Queries retain exact legacy fallback until a fresh complete generation.
        if (id != shareProof.getGuardianPolicyCount(guardian)) return;
        _positions[guardian][policy] = id;
        _cachedPolicyIds[guardian][id] = policy;
        // Preserve the original parent history and reserved Tree.ids layout.
        // The ordinal cache avoids a duplicate array-length write.
        (,uint256 start,uint256 end,) = shareProof.getPolicyServicePeriod(policy);
        t.nodes.push(Node(uint64(start),uint64(end),uint64(end),1,0,0));
        t.root = _insert(t,t.root,id);
        if (_members[policy].length == 0) _sync(policy);
    }

    /// @dev Atomic with the authoritative committee/status/service-term update.
    function syncPolicy(bytes32 policy) external {
        require(msg.sender == address(shareProof) || msg.sender == acl() || msg.sender == _bindingACL);
        if (_bound()) { _bindingACL = acl(); _sync(policy); }
    }
    function _sync(bytes32 policy) private {
        (bool exists,bool active,,,address[] memory members) = IGuardianHistoryACL(acl()).getFilePolicy(policy);
        (bool period,,uint256 end,) = shareProof.getPolicyServicePeriod(policy);
        bool live = exists && active && period;
        address[] storage old = _members[policy];
        if (keccak256(abi.encode(old)) != keccak256(abi.encode(members))) {
            for (uint256 i; i < old.length; ++i) {
                bool retained;
                if (live) for (uint256 j; j < members.length; ++j) {
                    if (old[i] == members[j]) { retained = true; break; }
                }
                if (!retained) _update(old[i],policy,0);
            }
            delete _members[policy];
            for (uint256 i; i < members.length; ++i) _members[policy].push(members[i]);
        }
        for (uint256 i; i < members.length; ++i) _update(members[i],policy,live ? uint64(end) : 0);
    }
    function _update(address guardian,bytes32 policy,uint64 end) private {
        uint256 pos = _positions[guardian][policy];
        if (pos == 0) return;
        Tree storage t = _trees[guardian];
        if (t.nodes[pos].end == end) return;
        // A temporary ancestor path avoids persistent parent writes and recursion.
        uint64[] memory ancestors = new uint64[](t.nodes[t.root].height);
        uint256 used;
        uint64 at = t.root;
        uint64 start = t.nodes[pos].start;
        while (at != pos) {
            require(at != 0);
            ancestors[used++] = at;
            Node storage n = t.nodes[at];
            at = start < n.start || (start == n.start && pos < at) ? n.left : n.right;
        }
        t.nodes[pos].end = end;
        uint64 previous = t.nodes[pos].maxEnd;
        _refreshEnd(t,uint64(pos));
        if (previous == t.nodes[pos].maxEnd) return;
        while (used != 0) {
            at = ancestors[--used];
            previous = t.nodes[at].maxEnd;
            _refreshEnd(t,at);
            if (previous == t.nodes[at].maxEnd) break;
        }
    }
    function _before(Tree storage t,uint64 a,uint64 b) private view returns (bool) {
        return t.nodes[a].start < t.nodes[b].start || (t.nodes[a].start == t.nodes[b].start && a < b);
    }
    function _refresh(Tree storage t,uint64 id) private {
        Node storage n = t.nodes[id];
        uint8 a = t.nodes[n.left].height; uint8 b = t.nodes[n.right].height;
        n.height = (a > b ? a : b) + 1;
        _refreshEnd(t,id);
    }
    function _refreshEnd(Tree storage t,uint64 id) private {
        Node storage n = t.nodes[id];
        uint64 end = n.end;
        if (t.nodes[n.left].maxEnd > end) end = t.nodes[n.left].maxEnd;
        if (t.nodes[n.right].maxEnd > end) end = t.nodes[n.right].maxEnd;
        if (n.maxEnd != end) n.maxEnd = end;
    }
    function _left(Tree storage t,uint64 id) private returns (uint64 pivot) {
        pivot = t.nodes[id].right;
        t.nodes[id].right = t.nodes[pivot].left;
        t.nodes[pivot].left = id;
        _refresh(t,id); _refresh(t,pivot);
    }
    function _right(Tree storage t,uint64 id) private returns (uint64 pivot) {
        pivot = t.nodes[id].left;
        t.nodes[id].left = t.nodes[pivot].right;
        t.nodes[pivot].right = id;
        _refresh(t,id); _refresh(t,pivot);
    }
    function _insert(Tree storage t,uint64 root,uint64 id) private returns (uint64) {
        if (root == 0) return id;
        Node storage n = t.nodes[root];
        if (_before(t,id,root)) n.left = _insert(t,n.left,id);
        else n.right = _insert(t,n.right,id);
        _refresh(t,root);
        if (uint256(t.nodes[n.left].height) > uint256(t.nodes[n.right].height)+1) {
            if (t.nodes[t.nodes[n.left].left].height < t.nodes[t.nodes[n.left].right].height) n.left = _left(t,n.left);
            return _right(t,root);
        }
        if (uint256(t.nodes[n.right].height) > uint256(t.nodes[n.left].height)+1) {
            if (t.nodes[t.nodes[n.right].right].height < t.nodes[t.nodes[n.right].left].height) n.right = _right(t,n.right);
            return _left(t,root);
        }
        return root;
    }

    // One traversal and amortized growth proportional only to actual matches.
    // Never allocate a buffer sized by the Guardian's lifetime history.
    function _collect(Tree storage t,uint64 id,uint256 from,uint256 to,MatchBuffer memory matches) private view {
        if (id == 0) return;
        Node storage n = t.nodes[id];
        if (n.maxEnd == 0 || n.maxEnd < from) return;
        _collect(t,n.left,from,to,matches);
        if (n.start <= to) {
            if (n.end != 0 && n.end >= from) {
                if (matches.used == matches.entries.length) {
                    uint256[] memory old = matches.entries;
                    matches.entries = new uint256[](old.length == 0 ? 4 : old.length*2);
                    for (uint256 i; i < old.length; ++i) matches.entries[i] = old[i];
                }
                matches.entries[matches.used++] = id;
            }
            _collect(t,n.right,from,to,matches);
        }
    }
    // Heap sort guarantees O(k log k) work and restores the original registration
    // order even when policies were registered out of service-time order.
    function _sort(uint256[] memory values) private pure {
        for (uint256 i = values.length/2; i > 0; --i) _sift(values,i-1,values.length);
        for (uint256 end = values.length; end > 1; --end) {
            (values[0],values[end-1]) = (values[end-1],values[0]);
            _sift(values,0,end-1);
        }
    }
    function _sift(uint256[] memory values,uint256 root,uint256 length) private pure {
        for (;;) {
            uint256 child = root*2+1;
            if (child >= length) return;
            if (child+1 < length && values[child+1] > values[child]) ++child;
            if (values[root] >= values[child]) return;
            (values[root],values[child]) = (values[child],values[root]); root = child;
        }
    }
    function _candidates(address guardian,uint256 from,uint256 to) private view returns (bytes32[] memory ids) {
        if (!_complete(guardian)) {
            // Legacy/unconfigured compatibility is exact, never a partial-page answer.
            uint256 length = shareProof.getGuardianPolicyCount(guardian);
            ids = new bytes32[](length);
            for (uint256 i; i < length; ++i) ids[i] = shareProof.getGuardianPolicyAt(guardian,i);
            return ids;
        }
        Tree storage t = _trees[guardian];
        MatchBuffer memory matches = MatchBuffer(new uint256[](0),0);
        _collect(t,t.root,from,to,matches);
        uint256[] memory positions = matches.entries;
        // Logical length never exceeds allocated capacity. No further append follows.
        uint256 used = matches.used;
        assembly ("memory-safe") { mstore(positions,used) }
        _sort(positions);
        ids = new bytes32[](positions.length);
        for (uint256 i; i < positions.length; ++i) ids[i] = _cachedPolicyIds[guardian][positions[i]];
    }
    function validateAvailability(address[] calldata guardians, uint256 durationDays) external view {
        address registry = IGuardianHistoryACL(acl()).guardianRegistry();
        if (registry == address(0)) {
            return;
        }
        for (uint256 i = 0; i < guardians.length; i++) {
            try IGuardianHistoryRegistry(registry).getGuardianAvailability(guardians[i])
                returns (uint256 maxServiceDays, bool, bool exists)
            {
                require(!exists || maxServiceDays == 0 || durationDays <= maxServiceDays, "ShareProof: guardian duration unavailable");
            } catch {
                // Older registry deployments do not expose availability yet.
            }
        }
    }
    function eligiblePolicies(address guardian,uint256 epoch) external view returns (bytes32[] memory ids) {
        bytes32[] memory candidates = _candidates(guardian,block.timestamp,block.timestamp);
        ids = new bytes32[](candidates.length); uint256 count;
        for (uint256 i; i < candidates.length; ++i) {
            (bool eligible,,,,) = shareProof._policyEligibilityInfo(candidates[i],guardian,epoch);
            if (eligible) ids[count++] = candidates[i];
        }
        assembly ("memory-safe") { mstore(ids,count) }
    }
    function requireSubmittedPolicySelected(address guardian,uint256 epoch,bytes32 hash,bytes32 policy,bool window)
        external view returns (uint32 keyEpoch,uint8 shareIndex)
    {
        bytes32[] memory ids = _candidates(guardian,block.timestamp,block.timestamp);
        uint256 count; uint256 position = type(uint256).max;
        for (uint256 i; i < ids.length; ++i) {
            (bool eligible,uint32 key,uint8 index,bool submitted,) = shareProof._policyEligibilityInfo(ids[i],guardian,epoch);
            require(!submitted,"ShareProof: epoch proof already submitted");
            if (eligible) {
                if (ids[i] == policy) { position = count; keyEpoch = key; shareIndex = index; }
                ++count;
            }
        }
        require(count > 0,"ShareProof: no eligible policy");
        require(position != type(uint256).max,"ShareProof: policy not selected");
        if (!window) require(position == uint256(keccak256(abi.encodePacked(hash,guardian,epoch,count)))%count,"ShareProof: policy not selected");
    }
    function hadObligation(address guardian,uint256 from,uint256 to,bool strict) external view returns (bool) {
        if (_complete(guardian)) {
            Tree storage t = _trees[guardian];
            return t.root != 0 && _had(t,t.root,from,to,strict);
        }
        bytes32[] memory ids = _candidates(guardian,from,to);
        for (uint256 i; i < ids.length; ++i) {
            (bool exists,uint256 start,uint256 end,) = shareProof.getPolicyServicePeriod(ids[i]);
            if (!exists || (strict ? start >= to || end <= from : start > to || end < from)) continue;
            (bool present,bool active,,,address[] memory members) = IGuardianHistoryACL(acl()).getFilePolicy(ids[i]);
            if (!present || !active) continue;
            for (uint256 j; j < members.length; ++j) if (members[j] == guardian) return true;
        }
        return false;
    }
    function _complete(address guardian) private view returns (bool) {
        if (!_bound()) return false;
        uint256 length = _trees[guardian].nodes.length;
        return (length == 0 ? 0 : length-1) == shareProof.getGuardianPolicyCount(guardian);
    }
    function _had(Tree storage t,uint64 id,uint256 from,uint256 to,bool strict) private view returns (bool) {
        if (id == 0 || t.nodes[id].maxEnd == 0) return false;
        Node storage n = t.nodes[id];
        if (strict ? n.maxEnd <= from : n.maxEnd < from) return false;
        if (strict ? n.start >= to : n.start > to) return _had(t,n.left,from,to,strict);
        if (n.end != 0 && (strict ? n.end > from : n.end >= from)) return true;
        return _had(t,n.left,from,to,strict) || _had(t,n.right,from,to,strict);
    }
    /// @dev The parent calls only when it creates an immutable first-attempt
    /// record. Refreshing a version cannot append again for the same key epoch.
    /// A later key epoch may append the policy again; every row is real work in
    /// this proof epoch, never a lifetime-history entry.
    function recordAttempt(address guardian,bytes32 policy,uint256 epoch,uint32) external onlyParent {
        uint256 pos = _positions[guardian][policy];
        uint256 shift = (epoch & 3) * 64;
        uint256 word = _firstAttemptWords[guardian][epoch >> 2];
        uint256 first = (word >> shift) & type(uint64).max;
        if (pos != 0) {
            if (first == 0) { _firstAttemptWords[guardian][epoch >> 2] = word | (pos << shift); return; }
            // A refreshed key has a different proof record, but the same policy
            // pointer resolves its current key epoch without a duplicate entry.
            if (pos == first) return;
        }
        _attempts[guardian][epoch].push(policy);
    }
    function hasSubmitted(address guardian,uint256 epoch) external view returns (bool) {
        bytes32[] storage attempts = _attempts[guardian][epoch];
        address coordinator = shareProof.coordinatorV2();
        uint256 first = (_firstAttemptWords[guardian][epoch >> 2] >> ((epoch & 3) * 64)) & type(uint64).max;
        if (first != 0 && _submitted(_cachedPolicyIds[guardian][first],guardian,epoch,coordinator)) return true;
        for (uint256 i; i < attempts.length; ++i) {
            if (_submitted(attempts[i],guardian,epoch,coordinator)) return true;
        }
        return false;
    }
    function _submitted(bytes32 policy,address guardian,uint256 epoch,address coordinator) private view returns (bool) {
        (bool exists,bool finalized,,,,uint32 keyEpoch,,,) = IGuardianHistoryCoordinator(coordinator).getV2Key(policy);
        if (!exists || !finalized) return false;
        (bool submitted,,) = shareProof.getShareProofRecord(policy,keyEpoch,guardian,epoch);
        return submitted;
    }

}
