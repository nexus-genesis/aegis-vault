import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CHAIN_SECURITY_MODEL } from '../src/index.js';

test('[P1-4] Solana adapter explicitly reports off-chain soft enforcement only', () => {
  assert.equal(CHAIN_SECURITY_MODEL.chain, 'sol');
  assert.equal(CHAIN_SECURITY_MODEL.enforcementLevel, 'off-chain-soft');
  assert.equal(CHAIN_SECURITY_MODEL.onChainHardLimits, false);
  assert.equal(CHAIN_SECURITY_MODEL.onChainWhitelist, false);
  assert.equal(CHAIN_SECURITY_MODEL.onChainReplayProtection, false);
  assert.match(CHAIN_SECURITY_MODEL.notes, /off-chain|soft/i);
});
