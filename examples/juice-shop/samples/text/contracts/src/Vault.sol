// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vault {
    mapping(address => uint256) public balances;
    uint256 public totalDeposits;
    address public owner = msg.sender;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
        totalDeposits += msg.value;
    }

    // Reentrancy: the balance is cleared after the external call.
    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "empty");
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        balances[msg.sender] = 0;
        unchecked {
            totalDeposits -= amount;
        }
    }

    // Unchecked arithmetic: the balance can underflow.
    function transfer(address to, uint256 amount) external {
        unchecked {
            balances[msg.sender] -= amount;
            balances[to] += amount;
        }
    }

    // Missing access control.
    function setOwner(address next) external {
        owner = next;
    }

    function sweep() external {
        require(msg.sender == owner, "owner");
        payable(owner).transfer(address(this).balance);
    }

    function checkSolvency() external view {
        assert(balances[msg.sender] <= totalDeposits);
    }
}
