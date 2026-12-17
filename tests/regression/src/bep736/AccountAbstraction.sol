// SPDX-License-Identifier: AGPL-3.0
pragma solidity >=0.8.0 <0.9.0;

// The parts of the ERC-4337 interfaces (v0.7/v0.8 of eth-infinitism/account-abstraction)
// that PQAccount.sol uses, written from the ERC so that the regression tests do not
// depend on that package.

struct PackedUserOperation {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    bytes32 accountGasLimits;
    uint256 preVerificationGas;
    bytes32 gasFees;
    bytes paymasterAndData;
    bytes signature;
}

interface IAccount {
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        returns (uint256 validationData);
}

// PQAccount only keeps the address of the entry point
interface IEntryPoint {}
