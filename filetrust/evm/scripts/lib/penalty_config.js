// Penalty amounts a deployment sets, checked before the first deployment transaction.
//
// MISSED_EPOCH_PENALTY_WEI (GuardianShareProof) and VERIFIED_DKG_COMPLAINT_SLASH_WEI
// (ReputationManager) are taken from a Guardian's stake. Each is a whole number of aftu
// (1 FTU = 10^18 aftu), and neither may be above 1% of MIN_GUARDIAN_STAKE. The VaultKeeper
// wrong-proof slash rates WRONG_PROOF_SLASH_BPS and WRONG_PROOF_SUSPEND_SLASH_BPS
// (StorageProofSC) and W6 reputation levels use half-to-full ranges. The W6
// direct and deletion schedules are constructor defaults, verified after wiring.

export const PENALTY_CEILING_BPS=100n;
export const DEFAULT_MISSED_EPOCH_PENALTY_WEI=1000000000000000n; // 0.001 FTU
export const DEFAULT_VERIFIED_DKG_COMPLAINT_SLASH_WEI=1000000000000000n; // 0.001 FTU
export const DEFAULT_WRONG_PROOF_SLASH_BPS=50n; // 0.5%
export const DEFAULT_WRONG_PROOF_SUSPEND_SLASH_BPS=200n; // 2%

/// The most either Guardian penalty may be: 1% of the minimum stake Guardians are admitted with.
export function penaltyCeilingWei(minGuardianStake) {
  return BigInt(minGuardianStake)*PENALTY_CEILING_BPS/10000n;
}

export function resolvePenalties(env,{minGuardianStake}) {
  const ceilingWei=penaltyCeilingWei(minGuardianStake);
  const problems=[];
  const whole=(name,fallback,unit)=>{
    if(env[name]===undefined)return fallback;
    const value=env[name].trim();
    if(!/^[0-9]+$/.test(value)){
      problems.push(`${name} must be a whole number of ${unit}, not "${value}"`);
      return null;
    }
    return BigInt(value);
  };
  const missedEpochPenaltyWei=whole('MISSED_EPOCH_PENALTY_WEI',DEFAULT_MISSED_EPOCH_PENALTY_WEI,'aftu');
  const verifiedDkgComplaintSlashWei=whole('VERIFIED_DKG_COMPLAINT_SLASH_WEI',DEFAULT_VERIFIED_DKG_COMPLAINT_SLASH_WEI,'aftu');
  for(const [name,value] of [['MISSED_EPOCH_PENALTY_WEI',missedEpochPenaltyWei],
    ['VERIFIED_DKG_COMPLAINT_SLASH_WEI',verifiedDkgComplaintSlashWei]]) {
    if(value!==null && value>ceilingWei)
      problems.push(`${name} is ${value} aftu, above the ceiling of ${ceilingWei} aftu (1% of MIN_GUARDIAN_STAKE)`);
  }
  const bounded=(name,fallback,min,max,unit)=>{
    const value=whole(name,fallback,unit);
    if(value!==null && (value<min || value>max))
      problems.push(`${name} is ${value}, expected ${min}–${max} ${unit}`);
    return value;
  };
  const level=(name,ceiling,unit)=>Number(bounded(name,ceiling,(ceiling+1n)/2n,ceiling,unit));
  const wrongProofSlashBps=level('WRONG_PROOF_SLASH_BPS',DEFAULT_WRONG_PROOF_SLASH_BPS,'basis points');
  const wrongProofSuspendSlashBps=level('WRONG_PROOF_SUSPEND_SLASH_BPS',DEFAULT_WRONG_PROOF_SUSPEND_SLASH_BPS,'basis points');
  const w6Points={
    penaltyWarning:level('REP_PENALTY_WARNING',50n,'points'),
    penaltyMinor:level('REP_PENALTY_MINOR',100n,'points'),
    penaltyMajor:level('REP_PENALTY_MAJOR',200n,'points'),
    penaltyMalicious:level('REP_PENALTY_MALICIOUS',500n,'points'),
  };
  // Match setWrongProofThresholds and the setter argument widths. Do not
  // accept a partially parsed decimal or round a uint64 via Number.
  const threshold=(name,value)=>Number(bounded(name,value,1n,0xffffffffn,'attempts'));
  const wrongProofRepThreshold=threshold('WRONG_PROOF_REP_THRESHOLD',3n);
  const wrongProofSlashThreshold=threshold('WRONG_PROOF_SLASH_THRESHOLD',6n);
  const wrongProofSuspendThreshold=threshold('WRONG_PROOF_SUSPEND_THRESHOLD',10n);
  const wrongProofSuspendSeconds=bounded('WRONG_PROOF_SUSPEND_SECONDS',86400n,0n,0xffffffffffffffffn,'seconds');
  if(wrongProofSlashThreshold<wrongProofRepThreshold || wrongProofSuspendThreshold<wrongProofSlashThreshold)
    problems.push('Wrong-proof thresholds must be nondecreasing');
  if(wrongProofSuspendSlashBps<wrongProofSlashBps)
    problems.push(`WRONG_PROOF_SUSPEND_SLASH_BPS (${wrongProofSuspendSlashBps}) must not be below WRONG_PROOF_SLASH_BPS (${wrongProofSlashBps})`);
  if(problems.length)
    throw new Error(`Unsafe penalty configuration:\n  - ${problems.join('\n  - ')}`);
  return {
    missedEpochPenaltyWei,verifiedDkgComplaintSlashWei,ceilingWei,
    wrongProofSlashBps,wrongProofSuspendSlashBps,w6Points,
    wrongProofRepThreshold,wrongProofSlashThreshold,wrongProofSuspendThreshold,wrongProofSuspendSeconds,
  };
}

// Verify the effective configuration, including levels that deployment never sets.
export async function verifyPenaltyLevels(contract,expected) {
  for(const [getter,value] of Object.entries(expected)) {
    const actual=await contract[getter]();
    if(actual!==BigInt(value))
      throw new Error(`Penalty readback mismatch for ${getter}: expected ${value}, got ${actual}`);
  }
}
