// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// The ERC-4337 account of the BNB Chain post-quantum wallet demo, which verifies the
// signature of a user operation with a precompile of BEP-736:
// https://github.com/bnb-chain/erc4337-pqc-wallet-demo/blob/4c7c30f0cec67f3a12063468e7dfdc02d9f6edb1/contract/PQAccount.sol
// Unchanged but for the pragma (0.8.28 there) and the imports, from AccountAbstraction.sol
// in place of the @account-abstraction/contracts package.

import {IAccount, IEntryPoint, PackedUserOperation} from "./AccountAbstraction.sol";

enum PQAlgorithm {
    MLDSA65,
    SLHDSASHA2128s
}

contract PQAccount is IAccount {
    uint256 private constant SIG_VALIDATION_FAILED = 1;

    address private constant ML_DSA_65_PRECOMPILE = address(0x71);
    uint256 private constant ML_DSA_65_PUBLIC_KEY_LENGTH = 1952;
    uint256 private constant ML_DSA_65_SIGNATURE_LENGTH = 3309;

    address private constant SLH_DSA_SHA2_128S_PRECOMPILE = address(0x72);
    uint256 private constant SLH_DSA_SHA2_128S_PUBLIC_KEY_LENGTH = 32;
    uint256 private constant SLH_DSA_SHA2_128S_SIGNATURE_LENGTH = 7856;

    IEntryPoint public immutable entryPoint;
    PQAlgorithm public immutable algorithm;
    bytes32 public immutable ownerKeyHash;

    error OnlyEntryPoint();
    error PrefundFailed();
    error TransferFailed();

    constructor(IEntryPoint entryPoint_, PQAlgorithm algorithm_, bytes32 ownerKeyHash_) {
        entryPoint = entryPoint_;
        algorithm = algorithm_;
        ownerKeyHash = ownerKeyHash_;
    }

    modifier onlyEntryPoint() {
        if (msg.sender != address(entryPoint)) revert OnlyEntryPoint();
        _;
    }

    receive() external payable {}

    function validateUserOp(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 missingAccountFunds
    ) external override onlyEntryPoint returns (uint256 validationData) {
        validationData = _verify(userOp.signature, userOpHash) ? 0 : SIG_VALIDATION_FAILED;
        if (missingAccountFunds != 0) {
            (bool paid,) = payable(msg.sender).call{value: missingAccountFunds}("");
            if (!paid) revert PrefundFailed();
        }
    }

    function execute(address payable recipient, uint256 amount) external onlyEntryPoint {
        (bool sent,) = recipient.call{value: amount}("");
        if (!sent) revert TransferFailed();
    }

    function _verify(bytes calldata signatureData, bytes32 userOpHash) private view returns (bool) {
        bool mlDsa = algorithm == PQAlgorithm.MLDSA65;
        uint256 publicKeyLength = mlDsa ? ML_DSA_65_PUBLIC_KEY_LENGTH : SLH_DSA_SHA2_128S_PUBLIC_KEY_LENGTH;
        uint256 signatureLength = mlDsa ? ML_DSA_65_SIGNATURE_LENGTH : SLH_DSA_SHA2_128S_SIGNATURE_LENGTH;
        if (signatureData.length != publicKeyLength + signatureLength) return false;

        bytes calldata publicKey = signatureData[:publicKeyLength];
        if (keccak256(publicKey) != ownerKeyHash) return false;

        address verifier = mlDsa ? ML_DSA_65_PRECOMPILE : SLH_DSA_SHA2_128S_PRECOMPILE;
        (bool success, bytes memory result) =
            verifier.staticcall(abi.encodePacked(publicKey, userOpHash, signatureData[publicKeyLength:]));
        return success && result.length == 32 && abi.decode(result, (uint256)) == 1;
    }
}
