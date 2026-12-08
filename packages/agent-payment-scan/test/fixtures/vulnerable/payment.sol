// Agent payment settlement — intentionally vulnerable fixture.
pragma solidity ^0.8.24;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract VulnerablePay {
    function pay(address token, address to, uint256 amount) external {
        IERC20(token).transfer(to, amount);
        bytes32 h = keccak256(abi.encodePacked(amount));
        address signer = ecrecover(h, 27, bytes32(0), bytes32(0));
        require(signer != address(0), "bad signature");
    }
}
