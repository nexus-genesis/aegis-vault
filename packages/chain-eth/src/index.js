/**
 * aegis-chain-eth —entry point
 *
 * Ethereum adapter for Aegis Vault agents: deterministic secp256k1 derivation
 * from a PQC root identity, EIP-191 signing/verification, and a spend-mode → * guardian-policy mapping so human takeover carries to EVM.
 */
import {
  CHAIN,
  ETH_CHAIN_INFO,
  deriveEthPrivateKey,
  deriveEthWallet,
  deriveEthWalletFromPQC,
  addressFromPublicKey,
  addressFromPrivateKey,
  toChecksumAddress,
  hashPersonalMessage,
  signMessage,
  verifyMessage,
  mapSpendToGuardianPolicy
} from './eth.js';
import {
  createSmartAccount,
  SmartAccount,
  CHAIN_SECURITY_MODEL,
  SELF_ESCALATION_ACTIONS,
  ALLOWANCE_SURFACE_ACTIONS,
  DEFAULT_DAY_WINDOW_MS,
  SIGNATURE_SCHEME_ECDSA,
  SIGNATURE_SCHEME_ML_DSA_44,
  defaultSignatureScheme
} from './smart-account.js';
import {
  hashIntentDigest,
  hashIntentStruct,
  domainSeparator,
  EIP712_DOMAIN_NAME,
  EIP712_DOMAIN_VERSION,
  signIntentDigest,
  verifyIntentDigest,
  addressForPrivateKey,
  signSmartAccountIntent,
  verifySmartAccountIntent
} from './canonical.js';
import { createSmartAccountClient } from './client.js';
import {
  ChainConnection,
  createChainConnection,
  createChainProvider,
  deploySmartAccount,
  intentToStruct,
  payloadDigest,
  decodeRevert,
} from './chain-connection.js';

export {
  CHAIN,
  ETH_CHAIN_INFO,
  deriveEthPrivateKey,
  deriveEthWallet,
  deriveEthWalletFromPQC,
  addressFromPublicKey,
  addressFromPrivateKey,
  toChecksumAddress,
  hashPersonalMessage,
  signMessage,
  verifyMessage,
  mapSpendToGuardianPolicy,
  createSmartAccount,
  SmartAccount,
  CHAIN_SECURITY_MODEL,
  SELF_ESCALATION_ACTIONS,
  ALLOWANCE_SURFACE_ACTIONS,
  DEFAULT_DAY_WINDOW_MS,
  SIGNATURE_SCHEME_ECDSA,
  SIGNATURE_SCHEME_ML_DSA_44,
  defaultSignatureScheme,
  hashIntentDigest,
  hashIntentStruct,
  domainSeparator,
  EIP712_DOMAIN_NAME,
  EIP712_DOMAIN_VERSION,
  signIntentDigest,
  verifyIntentDigest,
  addressForPrivateKey,
  signSmartAccountIntent,
  verifySmartAccountIntent,
  createSmartAccountClient,
  ChainConnection,
  createChainConnection,
  createChainProvider,
  deploySmartAccount,
  intentToStruct,
  payloadDigest,
  decodeRevert
};

export default {
  CHAIN,
  deriveEthWallet,
  deriveEthWalletFromPQC,
  signMessage,
  verifyMessage,
  hashIntentDigest,
  hashIntentStruct,
  domainSeparator,
  EIP712_DOMAIN_NAME,
  EIP712_DOMAIN_VERSION,
  signIntentDigest,
  verifyIntentDigest,
  signSmartAccountIntent,
  verifySmartAccountIntent,
  createSmartAccountClient,
  mapSpendToGuardianPolicy,
  createSmartAccount,
  SmartAccount,
  CHAIN_SECURITY_MODEL,
  ChainConnection,
  createChainConnection,
  createChainProvider,
  deploySmartAccount,
  intentToStruct,
  payloadDigest,
  decodeRevert
};
