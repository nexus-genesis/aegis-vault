// Agent payment path — safe fixture.
import { sha256 } from '@noble/hashes/sha2.js';

const MAX_PER_TX = 10n;
const DAILY_LIMIT = 100n;

export async function payAgent({ amount, to, nonce, chainId }, token, store, wallet) {
  if (amount > MAX_PER_TX || amount > DAILY_LIMIT) throw new Error('over limit');
  if (await store.has(nonce)) throw new Error('replay');
  await store.add(nonce);
  const ok = await token.transfer(to, amount);
  if (!ok) throw new Error('transfer failed');
  const digest = sha256(JSON.stringify({ amount, to, chainId, nonce, purpose: 'payment' }));
  const signature = await wallet.signTypedData({
    domain: { chainId, verifyingContract: token.address },
    types: { Payment: [{ name: 'amount', type: 'uint256' }] },
    message: { amount, to }
  });
  return { digest, signature };
}
