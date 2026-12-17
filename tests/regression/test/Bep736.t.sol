// SPDX-License-Identifier: AGPL-3.0
pragma solidity >=0.8.28 <0.9.0;

import {Test} from "forge-std/Test.sol";
import {SymTest} from "halmos-cheatcodes/SymTest.sol";

import {IAccount, IEntryPoint, PackedUserOperation} from "../src/bep736/AccountAbstraction.sol";
import {PQAccount, PQAlgorithm} from "../src/bep736/PQAccount.sol";

// BEP-736: the post-quantum signature verification precompiles of BSC, from Hooke.
// The input is publicKey || message || signature; the output is the word 1 for a valid
// signature and 0 otherwise, also for an input of another length. The call does not fail.
address constant MLDSA65VERIFY = address(0x71);
address constant SLHDSASHA2128SVERIFY = address(0x72);
uint256 constant MLDSA65_KEY = 1952;
uint256 constant MLDSA65_SIGNATURE = 3309;
uint256 constant SLHDSA_KEY = 32;
uint256 constant SLHDSA_SIGNATURE = 7856;

/// An account that takes the success of the call for a valid signature. On a chain with
/// the precompile, the call succeeds for any signature; on a chain without it, the call
/// goes to an account without code and succeeds too.
contract OkOnlyPQAccount is IAccount {
    address immutable entryPoint;
    bytes32 immutable ownerKeyHash;

    constructor(address entryPoint_, bytes32 ownerKeyHash_) {
        entryPoint = entryPoint_;
        ownerKeyHash = ownerKeyHash_;
    }

    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256)
        external
        view
        returns (uint256)
    {
        require(msg.sender == entryPoint);
        bytes calldata data = userOp.signature;
        if (data.length != MLDSA65_KEY + MLDSA65_SIGNATURE) return 1;
        bytes calldata key = data[:MLDSA65_KEY];
        if (keccak256(key) != ownerKeyHash) return 1;
        (bool ok,) = MLDSA65VERIFY.staticcall(abi.encodePacked(key, userOpHash, data[MLDSA65_KEY:]));
        return ok ? 0 : 1;
    }
}

abstract contract Bep736Base is SymTest, Test {
    function op(bytes memory signature) internal pure returns (PackedUserOperation memory userOp) {
        userOp.signature = signature;
    }

    /// the word returned by the precompile, which must be one
    function verdict(address verifier, bytes memory input) internal view returns (uint256) {
        (bool ok, bytes memory ret) = verifier.staticcall(input);
        assert(ok);
        assert(ret.length == 32);
        return abi.decode(ret, (uint256));
    }

    function mlAccount(bytes memory ownerKey) internal returns (PQAccount) {
        return new PQAccount(IEntryPoint(address(this)), PQAlgorithm.MLDSA65, keccak256(ownerKey));
    }

    function slhAccount(bytes memory ownerKey) internal returns (PQAccount) {
        return new PQAccount(IEntryPoint(address(this)), PQAlgorithm.SLHDSASHA2128s, keccak256(ownerKey));
    }
}

/// @custom:dolmos --chain-precompiles bsc-hooke
contract Bep736HookeTest is Bep736Base {
    function check_mldsa65_returns_a_verdict() public view {
        bytes memory input = svm.createBytes(MLDSA65_KEY + 32 + MLDSA65_SIGNATURE, "input");
        assert(verdict(MLDSA65VERIFY, input) <= 1);
    }

    function check_slhdsa_returns_a_verdict() public view {
        bytes memory input = svm.createBytes(SLHDSA_KEY + 32 + SLHDSA_SIGNATURE, "input");
        assert(verdict(SLHDSASHA2128SVERIFY, input) <= 1);
    }

    function check_wrong_length_is_invalid() public view {
        assert(verdict(MLDSA65VERIFY, "") == 0);
        assert(verdict(MLDSA65VERIFY, svm.createBytes(MLDSA65_KEY + 32 + MLDSA65_SIGNATURE - 1, "short")) == 0);
        assert(verdict(MLDSA65VERIFY, svm.createBytes(MLDSA65_KEY + 32 + MLDSA65_SIGNATURE + 1, "long")) == 0);
        assert(verdict(SLHDSASHA2128SVERIFY, svm.createBytes(SLHDSA_KEY + 32 + SLHDSA_SIGNATURE - 1, "short")) == 0);
        assert(verdict(SLHDSASHA2128SVERIFY, svm.createBytes(SLHDSA_KEY + 32 + SLHDSA_SIGNATURE + 1, "long")) == 0);
    }

    function check_same_input_same_verdict() public view {
        bytes memory input = svm.createBytes(MLDSA65_KEY + 32 + MLDSA65_SIGNATURE, "input");
        assert(verdict(MLDSA65VERIFY, input) == verdict(MLDSA65VERIFY, input));
    }

    function check_precompile_runs_in_place_of_code() public {
        // the code of the test of the client (core/vm/contracts_pq_test.go): returns 42
        vm.etch(MLDSA65VERIFY, hex"602a60005360016000f3");
        assert(verdict(MLDSA65VERIFY, "") == 0);
    }

    /// the account accepts a signature: this path exists, so that the assertion fails
    function check_PQAccount_validates_fail(bytes32 userOpHash) public {
        bytes memory ownerKey = svm.createBytes(MLDSA65_KEY, "ownerKey");
        bytes memory data = svm.createBytes(MLDSA65_KEY + MLDSA65_SIGNATURE, "signatureData");
        assert(mlAccount(ownerKey).validateUserOp(op(data), userOpHash, 0) == 1);
    }

    function check_PQAccount_slhdsa_validates_fail(bytes32 userOpHash) public {
        bytes memory ownerKey = svm.createBytes(SLHDSA_KEY, "ownerKey");
        bytes memory data = svm.createBytes(SLHDSA_KEY + SLHDSA_SIGNATURE, "signatureData");
        assert(slhAccount(ownerKey).validateUserOp(op(data), userOpHash, 0) == 1);
    }

    /// the account accepts a signature only for the owner's key, and when the precompile
    /// says that it is valid
    function check_PQAccount_validates_only_valid_signatures(bytes32 userOpHash) public {
        bytes memory ownerKey = svm.createBytes(MLDSA65_KEY, "ownerKey");
        bytes memory key = svm.createBytes(MLDSA65_KEY, "key");
        bytes memory signature = svm.createBytes(MLDSA65_SIGNATURE, "signature");
        PQAccount account = mlAccount(ownerKey);

        uint256 validationData = account.validateUserOp(op(bytes.concat(key, signature)), userOpHash, 0);
        if (validationData == 0) {
            assert(keccak256(key) == keccak256(ownerKey));
            assert(verdict(MLDSA65VERIFY, bytes.concat(key, userOpHash, signature)) == 1);
        }
    }

    function check_PQAccount_slhdsa_validates_only_valid_signatures(bytes32 userOpHash) public {
        bytes memory ownerKey = svm.createBytes(SLHDSA_KEY, "ownerKey");
        bytes memory key = svm.createBytes(SLHDSA_KEY, "key");
        bytes memory signature = svm.createBytes(SLHDSA_SIGNATURE, "signature");
        PQAccount account = slhAccount(ownerKey);

        uint256 validationData = account.validateUserOp(op(bytes.concat(key, signature)), userOpHash, 0);
        if (validationData == 0) {
            assert(keccak256(key) == keccak256(ownerKey));
            assert(verdict(SLHDSASHA2128SVERIFY, bytes.concat(key, userOpHash, signature)) == 1);
        }
    }

    /// the account that only checks the success of the call accepts a signature that the
    /// precompile finds invalid
    function check_OkOnlyPQAccount_validates_only_valid_signatures_fail(bytes32 userOpHash) public {
        bytes memory ownerKey = svm.createBytes(MLDSA65_KEY, "ownerKey");
        bytes memory signature = svm.createBytes(MLDSA65_SIGNATURE, "signature");
        OkOnlyPQAccount account = new OkOnlyPQAccount(address(this), keccak256(ownerKey));

        uint256 validationData = account.validateUserOp(op(bytes.concat(ownerKey, signature)), userOpHash, 0);
        if (validationData == 0) {
            assert(verdict(MLDSA65VERIFY, bytes.concat(ownerKey, userOpHash, signature)) == 1);
        }
    }
}

/// Without --chain-precompiles, as on Ethereum: 0x71 and 0x72 are accounts without code.
contract Bep736WithoutHookeTest is Bep736Base {
    function check_call_returns_nothing() public view {
        bytes memory input = svm.createBytes(MLDSA65_KEY + 32 + MLDSA65_SIGNATURE, "input");
        (bool ok, bytes memory ret) = MLDSA65VERIFY.staticcall(input);
        assert(ok);
        assert(ret.length == 0);
    }

    function check_code_runs() public {
        vm.etch(MLDSA65VERIFY, hex"602a60005360016000f3");
        (bool ok, bytes memory ret) = MLDSA65VERIFY.staticcall("");
        assert(ok);
        assert(ret.length == 1 && ret[0] == 0x2a);
    }

    /// the account never accepts a signature: any property of an accepted operation
    /// holds, for want of one
    function check_PQAccount_never_validates(bytes32 userOpHash) public {
        bytes memory ownerKey = svm.createBytes(MLDSA65_KEY, "ownerKey");
        bytes memory data = svm.createBytes(MLDSA65_KEY + MLDSA65_SIGNATURE, "signatureData");
        assert(mlAccount(ownerKey).validateUserOp(op(data), userOpHash, 0) == 1);
    }

    /// the account that only checks the success of the call accepts any signature
    function check_OkOnlyPQAccount_rejects_fail(bytes32 userOpHash) public {
        bytes memory ownerKey = svm.createBytes(MLDSA65_KEY, "ownerKey");
        bytes memory signature = svm.createBytes(MLDSA65_SIGNATURE, "signature");
        OkOnlyPQAccount account = new OkOnlyPQAccount(address(this), keccak256(ownerKey));
        assert(account.validateUserOp(op(bytes.concat(ownerKey, signature)), userOpHash, 0) == 1);
    }
}

/// Real signatures, from test/data/bep736 (see generate.py there). The tests start with
/// `concrete_`, so that they only run from tests/test_bep736.py: the verdict needs the
/// optional dilithium-py and slh-dsa packages.
/// @custom:dolmos --chain-precompiles bsc-hooke --concrete-precompiles
contract Bep736ConcreteTest is Bep736Base {
    bytes32 constant MESSAGE = keccak256("dolmos BEP-736");

    function read(string memory name) internal view returns (bytes memory) {
        return vm.readFileBinary(string.concat("test/data/bep736/", name));
    }

    function concrete_mldsa65() public view {
        bytes memory key = read("mldsa65.pk");
        bytes memory signature = read("mldsa65.sig");
        assert(verdict(MLDSA65VERIFY, bytes.concat(key, MESSAGE, signature)) == 1);
        assert(verdict(MLDSA65VERIFY, bytes.concat(key, ~MESSAGE, signature)) == 0);
        assert(verdict(SLHDSASHA2128SVERIFY, bytes.concat(key, MESSAGE, signature)) == 0);
    }

    function concrete_slhdsa() public view {
        bytes memory key = read("slhdsa-sha2-128s.pk");
        bytes memory signature = read("slhdsa-sha2-128s.sig");
        assert(verdict(SLHDSASHA2128SVERIFY, bytes.concat(key, MESSAGE, signature)) == 1);
        assert(verdict(SLHDSASHA2128SVERIFY, bytes.concat(key, ~MESSAGE, signature)) == 0);
    }

    function concrete_PQAccount() public {
        bytes memory key = read("mldsa65.pk");
        bytes memory data = bytes.concat(key, read("mldsa65.sig"));
        PQAccount account = mlAccount(key);
        assert(account.validateUserOp(op(data), MESSAGE, 0) == 0);
        assert(account.validateUserOp(op(data), ~MESSAGE, 0) == 1);
    }

    function concrete_PQAccount_slhdsa() public {
        bytes memory key = read("slhdsa-sha2-128s.pk");
        bytes memory data = bytes.concat(key, read("slhdsa-sha2-128s.sig"));
        PQAccount account = slhAccount(key);
        assert(account.validateUserOp(op(data), MESSAGE, 0) == 0);
        assert(account.validateUserOp(op(data), ~MESSAGE, 0) == 1);
    }
}
