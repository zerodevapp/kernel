// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {Lib4337} from "src/lib/Lib4337.sol";

contract EntryPointPredicate is EntryPoint {
    function acceptsWindow(uint256 authorization) external view returns (bool) {
        (address authorizer, bool invalidWindow,) = _getValidationData(authorization);
        return authorizer != address(1) && !invalidWindow;
    }
}

contract ValidityDataCompositionHalmos {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    EntryPointPredicate private entry;

    function setUp() external {
        entry = new EntryPointPredicate();
    }

    function merge(uint256 first, uint256 second) external pure returns (uint256) {
        return Lib4337.intersectValidationData(first, second);
    }

    function check_MergePreservesEveryAuthorizationWindow(
        uint256 first,
        uint256 second,
        uint48 timestamp,
        uint48 blockNumber
    ) external {
        vm.assume(timestamp > 0);
        vm.warp(timestamp);
        vm.roll(blockNumber);
        (bool success, bytes memory output) = address(this).staticcall(abi.encodeCall(this.merge, (first, second)));
        if (!success) return;
        uint256 result = abi.decode(output, (uint256));
        if (entry.acceptsWindow(result)) {
            assert(entry.acceptsWindow(first) && entry.acceptsWindow(second));
            uint160 authorizer = uint160(result);
            assert(uint160(first) == 0 || uint160(first) == authorizer);
            assert(uint160(second) == 0 || uint160(second) == authorizer);
        }
    }
}
