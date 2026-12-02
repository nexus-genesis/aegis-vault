// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title NonStandardERC20 — real-world `transfer` shapes that are not `bool`
 * @notice Settlement must not assume every token returns `true`. USDT-style
 *         tokens return nothing; a few return `false` instead of reverting.
 *         `_safeTransfer` must accept the first and refuse the second.
 */
contract NoReturnERC20 {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    // No return value at all — the USDT/BNB shape.
    function transfer(address to, uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "NoReturnERC20: insufficient balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
    }
}

contract FalseReturnERC20 {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    // Signals failure through the return value, without reverting.
    function transfer(address to, uint256 amount) external returns (bool) {
        return false;
    }
}
