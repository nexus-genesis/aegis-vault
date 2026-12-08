// Agent payment path — intentionally vulnerable fixture.
const PRIVATE_KEY = '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

const usedNonces = new Set();

export async function payAgent(req, token, wallet, sha256) {
  const amount = req.body.amount;
  await token.transfer(req.body.to, amount);
  usedNonces.add(req.body.nonce);
  const signature = await wallet.signMessage(JSON.stringify({ amount }));
  const digest = sha256(JSON.stringify(req.body));
  return { signature, digest };
}
