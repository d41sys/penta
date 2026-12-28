// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Vault} from "../src/Vault.sol";

contract VaultActor {
    Vault private immutable vault;

    constructor(Vault target) {
        vault = target;
    }

    function move(uint256 amount) external {
        vault.transfer(address(0xBEEF), amount);
    }
}

contract VaultInvariantTest {
    Vault private vault;
    VaultActor private actor;

    function setUp() public {
        vault = new Vault();
        actor = new VaultActor(vault);
    }

    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(actor);
    }

    function invariant_balanceWithinDeposits() public view {
        require(vault.balances(address(actor)) <= vault.totalDeposits(), "balance above deposits");
    }
}
