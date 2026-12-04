/**
 * aegis-chain-adapters —entry point
 */
import {
  SUPPORTED_CHAINS,
  deriveChainAddresses,
  deriveChainAddress,
  deriveAgentFingerprint,
  deriveChainDomainSeed,
  deriveChainAddressV2,
  deriveChainAddressesV2,
  deriveChainAddressV2FromPQC,
  deriveChainAddressesV2FromPQC
} from './registry.js';
import {
  deriveEthWallet,
  deriveEthWalletFromPQC,
  signMessage as signEth,
  verifyMessage as verifyEth
} from 'aegis-chain-eth';
import {
  deriveSolWallet,
  deriveSolWalletFromPQC,
  signMessage as signSol,
  verifyMessage as verifySol
} from 'aegis-chain-sol';
import {
  SIGNATURE_SCHEMES,
  isKnownSignatureScheme,
  getSignatureScheme,
  verifyWithScheme,
  defaultSignatureSchemeForCredential
} from './signature-schemes.js';

export {
  SUPPORTED_CHAINS,
  deriveChainAddresses,
  deriveChainAddress,
  deriveAgentFingerprint,
  deriveChainDomainSeed,
  deriveChainAddressV2,
  deriveChainAddressesV2,
  deriveChainAddressV2FromPQC,
  deriveChainAddressesV2FromPQC,
  deriveEthWallet,
  deriveEthWalletFromPQC,
  signEth,
  verifyEth,
  deriveSolWallet,
  deriveSolWalletFromPQC,
  signSol,
  verifySol,
  SIGNATURE_SCHEMES,
  isKnownSignatureScheme,
  getSignatureScheme,
  verifyWithScheme,
  defaultSignatureSchemeForCredential
};

export default {
  SUPPORTED_CHAINS,
  deriveChainAddresses,
  deriveChainAddress,
  deriveAgentFingerprint,
  deriveChainDomainSeed,
  deriveChainAddressV2,
  deriveChainAddressesV2,
  deriveChainAddressV2FromPQC,
  deriveChainAddressesV2FromPQC,
  SIGNATURE_SCHEMES,
  isKnownSignatureScheme,
  getSignatureScheme,
  verifyWithScheme,
  defaultSignatureSchemeForCredential
};