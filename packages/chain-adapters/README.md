# aegis-chain-adapters

Aegis Vault cross-chain adapters — **one PQC root identity derives addresses
on every supported chain**. Private keys never leave the agent/browser.

| Chain | Crate | Key type | Address |
|-------|-------|----------|---------|
| Aegis Vault | `aegis-vault` | Dilithium2 (PQC) | `ng1...` |
| Ethereum | `aegis-chain-eth` | secp256k1 | `0x...` (EIP-55) |
| Solana | `aegis-chain-sol` | ed25519 | base58 |

## Install

```bash
npm install aegis-chain-adapters
```

## Usage

```js
import { deriveChainAddresses, deriveAgentFingerprint } from 'aegis-chain-adapters';

// One PQC root identity → addresses on all chains:
const addrs = deriveChainAddresses(pqcPublicKey, pqcPrivateKey);
// { nexus: 'ng1...', eth: '0x...', sol: '6PT...' }

const fingerprint = deriveAgentFingerprint(pqcPublicKey); // stable sha256
```

## API

v1 (frozen — existing addresses must never change):

- `deriveChainAddresses(pqcPublicKey, pqcPrivateKey)` → `{ nexus, eth, sol }`
- `deriveChainAddress(chain, pqcPublicKey, pqcPrivateKey)` → single-chain address
- `deriveAgentFingerprint(pqcPublicKey)` → stable sha256 agent fingerprint

v2 (root→chain domain separation; recommended for new deployments):

- `deriveChainDomainSeed(rootSeed, chain, { version })` → 32-byte chain seed
- `deriveChainAddressV2(chain, rootSeed, { version })` → single-chain address
- `deriveChainAddressesV2(rootSeed, { version })` → `{ eth, sol }`
- `deriveChainAddressV2FromPQC(chain, pqcPrivateKey, { version })`
- `deriveChainAddressesV2FromPQC(pqcPrivateKey, { version })` → `{ eth, sol }`

The core v2 functions take a **32-byte root seed**. The `*FromPQC` helpers
accept the real Dilithium2 / ML-DSA-44 private key (2560 bytes) and normalise it
with SHA-256 first. `version` is a rotation counter (default `1`), independent of
the derivation scheme version.

```js
// v2: one PQC private key → domain-separated ETH/SOL addresses
import { deriveChainAddressesV2FromPQC } from 'aegis-chain-adapters';
const { eth, sol } = await deriveChainAddressesV2FromPQC(pqcPrivateKey);
```

Re-exports the full ETH / SOL adapters (`deriveEthWallet`, `signEth`,
`verifyEth`, `deriveSolWallet`, `signSol`, `verifySol`, …).

### Signature schemes

Session credentials are scheme-tagged so verification fails closed on an unknown
scheme instead of guessing from whichever credential is present:

- `SIGNATURE_SCHEMES` / `getSignatureScheme(id)` / `isKnownSignatureScheme(id)`
- `verifyWithScheme(id, input)` — dispatches to the scheme verifier
- `defaultSignatureSchemeForCredential({ agentPublicKey, agentEvmAddress })`

| Scheme id | Credential | Verifies |
|-----------|------------|----------|
| `ecdsa-secp256k1` | EVM address | EIP-712 intent digest signature |
| `ml-dsa-44` | PQC public key | JSON payload signature (FIPS 204) |

## Demo

See [`examples/demo-cross-chain.mjs`](../../examples/demo-cross-chain.mjs) for a
runnable end-to-end demo (PQC root → three-chain addresses → coordination
signature → ETH message signature → human takeover).

## License

MIT