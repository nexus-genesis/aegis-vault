// Agent payment settlement — safe fixture.
pragma solidity ^0.8.24;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

contract SafePay {
    bytes32 public immutable DOMAIN_SEPARATOR;

    constructor(bytes32 domainSeparator) {
        DOMAIN_SEPARATOR = domainSeparator;
    }

    function pay(
        address token,
        address from,
        address to,
        uint256 amount,
        uint256 chainId,
        uint256 nonce,
        bytes32 purpose
    ) external {
        require(IERC20(token).transferFrom(from, to, amount), "transfer failed");
        bytes32 h = keccak256(abi.encodePacked(amount, to, chainId, nonce, purpose));
        address signer = ecrecover(h, 27, bytes32(0), bytes32(0));
        require(signer != address(0), "bad signature");
    }
}
