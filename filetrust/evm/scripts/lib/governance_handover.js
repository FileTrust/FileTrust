// Handing the deployed protocol contracts to the FileTrust timelock.
//
// Both OpenZeppelin-owned and custom-owned contracts change owner in two steps: a transfer
// only names the timelock as the pending owner, and the timelock completes it by running
// acceptOwnership as one of its own operations -- proposed, delayed, then executed by
// anyone. Until then the deployer still owns those contracts. Reject legacy one-step
// targets before sending a transaction; historical deployments use their own manifests.

export const HANDOVER_SALT_LABEL='filetrust-governance-handover-v1';

export function isTwoStep(contract) {
  try {return contract.interface.getFunction('acceptOwnership')!==null;} catch {return false;}
}

const same=(a,b)=>a.toLowerCase()===b.toLowerCase();

/// Nominate the timelock for each target; every returned target still needs acceptance.
export async function startHandover(contracts,timelockAddress) {
  const pending=[];
  const prepared=[];
  for(const [label,contract] of contracts){
    if(!contract)throw new Error(`${label} governance target is unavailable`);
    if(!isTwoStep(contract))throw new Error(`${label} does not support two-step ownership; use its historical deployment workflow`);
    const previousOwner=await contract.owner();
    // An ABI alone is not proof of deployed behavior. Legacy one-step bytecode
    // lacks this getter; detect it before any target in the group is nominated.
    await contract.pendingOwner();
    prepared.push([label,contract,previousOwner]);
  }
  for(const [label,contract,previousOwner] of prepared){
    await (await contract.transferOwnership(timelockAddress)).wait();
    if(!same(await contract.owner(),previousOwner))throw new Error(`${label} changed owner before acceptance`);
    if(!same(await contract.pendingOwner(),timelockAddress))throw new Error(`${label} did not name the timelock as pending owner`);
    pending.push([label,contract]);
  }
  return pending;
}

/// The one timelock batch that accepts ownership of every pending contract.
export async function acceptanceBatch(ethers,pending) {
  const targets=await Promise.all(pending.map(([,contract])=>contract.getAddress()));
  return {
    labels:pending.map(([label])=>label),
    targets,
    values:targets.map(()=>'0'),
    payloads:pending.map(([,contract])=>contract.interface.encodeFunctionData('acceptOwnership')),
    predecessor:ethers.ZeroHash,
    salt:ethers.id(HANDOVER_SALT_LABEL),
  };
}

export function operationId(timelock,batch) {
  return timelock.hashOperationBatch(batch.targets,batch.values,batch.payloads,batch.predecessor,batch.salt);
}

export async function scheduleAcceptance(timelock,batch,delay) {
  await (await timelock.scheduleBatch(batch.targets,batch.values,batch.payloads,batch.predecessor,batch.salt,delay)).wait();
}

export async function executeAcceptance(timelock,batch) {
  await (await timelock.executeBatch(batch.targets,batch.values,batch.payloads,batch.predecessor,batch.salt)).wait();
}

/// Throws unless the timelock owns every contract and none still has a pending owner.
export async function verifyOwnedBy(contracts,timelockAddress) {
  for(const [label,contract] of contracts){
    if(!same(await contract.owner(),timelockAddress))throw new Error(`${label} is not owned by the timelock`);
    if(isTwoStep(contract) && !same(await contract.pendingOwner(),'0x0000000000000000000000000000000000000000'))
      throw new Error(`${label} still has a pending owner`);
  }
}
