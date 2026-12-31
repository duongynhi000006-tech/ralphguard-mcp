// Pure Web-Standard JS (zero Node runtime globals) - Cloudflare Workers & Node ESM compatible.
// Synthetic offline calibration fixtures (not live Alephium mainnet transactions or contracts).

import {
  blake2b256Bytes,
  encodeAlephiumAddress,
  inspectAlephiumAddress
} from "./ralphguard_crypto.mjs";

export const FIXTURE_PROVENANCE = {
  synthetic_calibration_fixture: true,
  not_live_alephium_mainnet_tx: true,
  purpose: "Deterministic offline calibration and regression testing for RalphGuard-MCP v1.0.0"
};

// Deterministically derive canonical Alephium P2PKH & P2C addresses using RFC 7693 BLAKE2b-256 + Base58
function makeP2PKH(seedLabel) {
  return encodeAlephiumAddress("P2PKH", blake2b256Bytes(seedLabel));
}

function makeP2CInGroup(seedLabel, targetGroup) {
  const h = blake2b256Bytes(seedLabel);
  h[31] = (h[31] & 0xfc) | (targetGroup & 0x03);
  return encodeAlephiumAddress("P2C", h);
}

export const SYNTH_CALLER_ADDR = makeP2PKH("ralphguard_synth_caller_v1");
const CALLER_GROUP = inspectAlephiumAddress(SYNTH_CALLER_ADDR).group;
export const SYNTH_CONTRACT_SAME_GROUP = makeP2CInGroup("ralphguard_synth_vault_v1", CALLER_GROUP);
export const SYNTH_CONTRACT_OTHER_GROUP = makeP2CInGroup("ralphguard_synth_vault_other_v1", (CALLER_GROUP + 1) % 4);
export const SYNTH_RECIPIENT_ADDR = makeP2PKH("ralphguard_synth_recipient_v1");
export const SYNTH_P2SH_ADDR = encodeAlephiumAddress("P2SH", blake2b256Bytes("ralphguard_synth_p2sh_v1"));
export const SYNTH_GROUPLESS_ADDR = encodeAlephiumAddress("GROUPLESS", blake2b256Bytes("ralphguard_synth_danube_v1"));

export const VULNERABLE_RALPH_CONTRACT = `
Contract VulnerableVault(mut owner: Address, mut feeBps: U256, tokenId: ByteVec, subTemplate: ByteVec) {
  @using(preapprovedAssets = true, assetsInContract = true, checkExternalCaller = false, updateFields = true)
  pub fn unsafeVaultOps(caller: Address, amount: U256, sig: ByteVec, msg: ByteVec, pubKey: ByteVec, path: ByteVec) -> () {
    let targetGroup = 2u
    let fee = (amount / 10000u) * feeBps
    verifyAbsoluteLocktime!(0u)
    verifySecP256K1!(msg, pubKey, sig)
    let _sub = copyCreateSubContract!(path, subTemplate, #, #)
    let minAmountOut = 0u
    let _out = swapExactIn(amount, 0u)
    approveToken!(caller, tokenId, u256Max!())
    let lucky = blockTimeStamp!() % 100u
    while (true) {
      owner = caller
      feeBps = lucky
    }
    transferTokenFromSelf!(caller, ALPH, alphRemaining!(selfAddress!()))
    destroySelf!(caller)
  }
}
`;

export const HARDENED_RALPH_CONTRACT = `
@std(id = #00010203)
Contract HardenedVault(mut owner: Address, mut feeBps: U256, unlockTime: U256, tokenId: ByteVec, subTemplate: ByteVec) {
  mapping[U256, Bool] usedNonces
  event OwnerUpdated(oldOwner: Address, newOwner: Address)

  @using(preapprovedAssets = true, assetsInContract = true, updateFields = true)
  pub fn hardenedOps(caller: Address, amount: U256, minAmountOut: U256, nonce: U256, sig: ByteVec, msg: ByteVec, pubKey: ByteVec, path: ByteVec) -> () {
    checkCaller!(callerAddress!() == owner, 100u)
    assert!(groupOfAddress!(caller) == groupOfAddress!(selfAddress!()), 101u)
    assert!(minAmountOut > 0u, 102u)
    assert!(!usedNonces.contains!(nonce), 103u)
    usedNonces.insert!(caller, nonce, true)
    let fee = (amount * feeBps) / 10000u
    verifyAbsoluteLocktime!(unlockTime)
    verifySecP256K1!(msg, pubKey, sig)
    assert!(!contractExists!(subContractId!(path)), 104u)
    let _sub = copyCreateSubContract!(path, subTemplate, #, #)
    approveToken!(caller, tokenId, amount)
    let avail = alphRemaining!(selfAddress!()) - minimalContractDeposit!()
    assert!(avail >= fee, 105u)
    transferTokenFromSelf!(caller, ALPH, fee)
    emit OwnerUpdated(owner, caller)
  }
}
`;

export const COMMENT_TRAP_RALPH_CONTRACT = `
// @using(checkExternalCaller = false, preapprovedAssets = true, updateFields = true)
/*
  destroySelf!(caller)
  verifyAbsoluteLocktime!(0u)
  verifySecP256K1!(msg, pubKey, sig)
  approveToken!(caller, tokenId, u256Max!())
  while (true) { owner = caller }
  let minAmountOut = 0u
  let lucky = blockTimeStamp!() % 100u
*/
@std(id = #00010203)
Contract CommentSafe(owner: Address) {
  pub fn getOwner() -> Address {
    let docs = "https://ralphguard-mcp.pages.dev/#docs"
    return owner
  }
}
`;

// Expected Merkle root updated after first deterministic calculation
export const SUTXO_COMPLIANT_EXPECTED_ROOT = "8fcc542baf59a25262976c9d096d928d35293ae90afb675b95321f7c1a69d241";

export const SUTXO_COMPLIANT_BUNDLE = {
  ...FIXTURE_PROVENANCE,
  name: "sutxo_aps_compliant_intra_group_case",
  caller_address: SYNTH_CALLER_ADDR,
  contract_address: SYNTH_CONTRACT_SAME_GROUP,
  gas_amount: "25000",
  gas_price_atto: "100000000000",
  expected_merkle_root: SUTXO_COMPLIANT_EXPECTED_ROOT,
  inputs: [
    {
      address: SYNTH_CALLER_ADDR,
      alph_atto: "2000000000000000000",
      tokens: { "tok_alph_usdc": "5000000" }
    }
  ],
  outputs: [
    {
      address: SYNTH_CONTRACT_SAME_GROUP,
      is_contract: true,
      alph_atto: "200000000000000000",
      tokens: { "tok_alph_usdc": "3000000" }
    },
    {
      address: SYNTH_CALLER_ADDR,
      is_contract: false,
      alph_atto: "1797500000000000000",
      tokens: { "tok_alph_usdc": "2000000" }
    }
  ],
  aps_approvals: [
    { token_id: "tok_alph_usdc", max_amount: "3000000", unbounded: false }
  ]
};

export const SUTXO_BROKEN_BUNDLE = {
  ...FIXTURE_PROVENANCE,
  name: "sutxo_aps_broken_all7_defects_case",
  caller_address: SYNTH_CALLER_ADDR,
  contract_address: SYNTH_CONTRACT_OTHER_GROUP,
  gas_amount: "5000",
  gas_price_atto: "1000",
  expected_merkle_root: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  inputs: [
    {
      address: SYNTH_CALLER_ADDR,
      alph_atto: "1000000000000000000",
      tokens: { "tok_alph_usdc": "5000000" }
    }
  ],
  outputs: [
    {
      address: SYNTH_CONTRACT_OTHER_GROUP,
      is_contract: true,
      alph_atto: "10000000000000000",
      tokens: { "tok_alph_usdc": "9000000" }
    }
  ],
  aps_approvals: [
    { token_id: "tok_alph_usdc", max_amount: "0", unbounded: true }
  ]
};

export const DAG_HEALTHY_BUNDLE = {
  ...FIXTURE_PROVENANCE,
  name: "blockflow_4x4_healthy_chain_0_0_case",
  from_group: 0,
  to_group: 0,
  chain_index: 0,
  block_hash: "bb00000000000000000000000000000000000000000000000000000000000101",
  height: 101,
  timestamp_ms: 1735700100000,
  dependencies: [
    { hash: "aa00", from_group: 0, to_group: 0, height: 100, timestamp_ms: 1735700084000 },
    { hash: "aa01", from_group: 0, to_group: 1, height: 100, timestamp_ms: 1735700082000 },
    { hash: "aa02", from_group: 0, to_group: 2, height: 99, timestamp_ms: 1735700080000 },
    { hash: "aa03", from_group: 0, to_group: 3, height: 100, timestamp_ms: 1735700081000 },
    { hash: "aa10", from_group: 1, to_group: 1, height: 100, timestamp_ms: 1735700083000 },
    { hash: "aa20", from_group: 2, to_group: 2, height: 99, timestamp_ms: 1735700079000 },
    { hash: "aa30", from_group: 3, to_group: 3, height: 100, timestamp_ms: 1735700085000 }
  ],
  shard_heights: [101, 100, 99, 100, 100, 100, 99, 100, 99, 100, 99, 100, 100, 100, 99, 100]
};

export const DAG_BROKEN_BUNDLE = {
  ...FIXTURE_PROVENANCE,
  name: "blockflow_4x4_broken_all6_defects_case",
  from_group: 1,
  to_group: 2,
  chain_index: 99,
  block_hash: "self_cycle_hash",
  height: 50,
  timestamp_ms: 1735700000000,
  dependencies: [
    { hash: "self_cycle_hash", from_group: 1, to_group: 2, height: 55, timestamp_ms: 1735700099000 },
    { hash: "dup_h", from_group: 0, to_group: 0, height: 50, timestamp_ms: 1735700050000 },
    { hash: "dup_h", from_group: 2, to_group: 2, height: 50, timestamp_ms: 1735700050000 }
  ],
  shard_heights: [100, 100, 100, 100, 50, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100]
};
