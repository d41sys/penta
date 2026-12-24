// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {SafeVault} from "../src/safe.sol";

contract SafeVaultActor {
    SafeVault private immutable vault;

    constructor(SafeVault target) {
        vault = target;
    }

    function move(uint256 amount) external {
        vault.transfer(address(0xBEEF), amount);
    }
}

contract SafeVaultInvariantTest {
    SafeVault private vault;
    SafeVaultActor private actor;

    function setUp() public {
        vault = new SafeVault();
        actor = new SafeVaultActor(vault);
    }

    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(actor);
    }

    function invariant_balanceWithinDeposits() public view {
        require(vault.balances(address(actor)) <= vault.totalDeposits(), "balance above deposits");
    }
}
