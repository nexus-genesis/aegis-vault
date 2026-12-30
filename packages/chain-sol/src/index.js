/**
 * aegis-chain-sol —entry point
 */
import {
  CHAIN,
  CHAIN_SECURITY_MODEL,
  SOL_CHAIN_INFO,
  deriveSolPrivateKey,
  deriveSolWallet,
  deriveSolWalletFromPQC,
  addressFromPublicKey,
  publicKeyFromAddress,
  signMessage,
  verifyMessage
} from './sol.js';

export {
  CHAIN,
  CHAIN_SECURITY_MODEL,
  SOL_CHAIN_INFO,
  deriveSolPrivateKey,
  deriveSolWallet,
  deriveSolWalletFromPQC,
  addressFromPublicKey,
  publicKeyFromAddress,
  signMessage,
  verifyMessage
};

export default {
  CHAIN,
  CHAIN_SECURITY_MODEL,
  deriveSolWallet,
  deriveSolWalletFromPQC,
  signMessage,
  verifyMessage
};