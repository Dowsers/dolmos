// SPDX-License-Identifier: AGPL-3.0
pragma solidity ^0.8.20;

// The Glamsterdam benchmark as Foundry tests: see ../README.md.
//
// Each test gives a symbolic amount of gas to a call, and asserts a property that
// holds under Osaka. The tests named `_control` also hold under Amsterdam.

import {Test} from "forge-std/Test.sol";
import {Artifacts} from "../src/Artifacts.sol";

interface IToken {
    function mint(address to, uint256 amount) external;
    function transfer(address to, uint256 amount) external returns (bool);
}

abstract contract Bench is Test {
    // an account that does not exist, and one that already holds the token
    address internal constant FRESH = address(uint160(0x00F4E5400000000000000000000000000000000001));
    address internal constant HOLDER = address(uint160(0x00401DE40000000000000000000000000000000001));
    address internal constant USER = address(0xA11CE);

    function deploy(bytes memory code, bytes memory args) internal returns (address deployed) {
        bytes memory initcode = abi.encodePacked(code, args);
        assembly {
            deployed := create(0, add(initcode, 0x20), mload(initcode))
        }
        require(deployed != address(0), "deployment failed");
    }

    function deployToken(address holder) internal returns (address token) {
        token = deploy(Artifacts.TOKEN, abi.encode("Token", "TKN"));
        IToken(token).mint(holder, 1e18);
        IToken(token).mint(HOLDER, 1);
    }
}

//
// OpenZeppelin MinimalForwarder 4.9.6
//

interface IForwarder {
    struct ForwardRequest {
        address from;
        address to;
        uint256 value;
        uint256 gas;
        uint256 nonce;
        bytes data;
    }

    function execute(ForwardRequest calldata request, bytes calldata signature)
        external
        payable
        returns (bool, bytes memory);
}

contract ForwarderTest is Bench {
    address internal forwarder;
    address internal token;

    function setUp() public {
        forwarder = deploy(Artifacts.FORWARDER, "");
        token = deployToken(forwarder);
    }

    /// A request signed with 100000 gas: if `execute` returns, the call of the user
    /// succeeded. Otherwise the nonce is spent and the request is lost.
    function execute(address recipient, uint256 gas) internal {
        IForwarder.ForwardRequest memory request = IForwarder.ForwardRequest(
            USER, token, 0, 100_000, 0, abi.encodeCall(IToken.transfer, (recipient, 100))
        );
        bytes memory signature = abi.encodePacked(uint256(1), uint256(1), uint8(27));

        (bool returned, bytes memory result) =
            forwarder.call{gas: gas}(abi.encodeCall(IForwarder.execute, (request, signature)));
        if (returned) {
            (bool success,) = abi.decode(result, (bool, bytes));
            assert(success);
        }
    }

    function check_forwarder(uint256 gas) public {
        execute(FRESH, gas);
    }

    function check_forwarder_control(uint256 gas) public {
        execute(HOLDER, gas);
    }
}

//
// Safe 1.3.0
//

interface ISafe {
    function setup(
        address[] calldata owners,
        uint256 threshold,
        address to,
        bytes calldata data,
        address fallbackHandler,
        address paymentToken,
        uint256 payment,
        address payable paymentReceiver
    ) external;

    function execTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory signatures
    ) external payable returns (bool);
}

contract SafeTest is Bench {
    address internal safe;
    address internal token;

    function setUp() public {
        safe = deploy(Artifacts.SAFE_PROXY, abi.encode(deploy(Artifacts.SAFE, "")));
        // the owner is this contract, which sends the transaction
        address[] memory owners = new address[](1);
        owners[0] = address(this);
        ISafe(safe).setup(owners, 1, address(0), "", address(0), address(0), 0, payable(0));
        token = deployToken(safe);
    }

    /// A transfer signed with safeTxGas = 100000: if `execTransaction` returns, the
    /// transaction succeeded. Otherwise the nonce is spent.
    function execTransaction(address recipient, uint256 gas) internal {
        bytes memory data = abi.encodeCall(IToken.transfer, (recipient, 100));
        // the signature of the sender is its address
        bytes memory signature = abi.encodePacked(uint256(uint160(address(this))), uint256(0), uint8(1));

        (bool returned, bytes memory result) = safe.call{gas: gas}(
            abi.encodeCall(
                ISafe.execTransaction, (token, 0, data, 0, 100_000, 0, 0, address(0), payable(0), signature)
            )
        );
        if (returned) {
            assert(abi.decode(result, (bool)));
        }
    }

    function check_safe(uint256 gas) public {
        execTransaction(FRESH, gas);
    }

    function check_safe_control(uint256 gas) public {
        execTransaction(HOLDER, gas);
    }
}

//
// Optimism L1CrossDomainMessenger 2.4.0, L1StandardBridge
//

interface IProxy {
    function upgradeToAndCall(address implementation, bytes calldata data) external payable returns (bytes memory);
}

interface IMessenger {
    function initialize(address superchainConfig, address portal, address systemConfig) external;
    function baseGas(bytes calldata message, uint32 minGasLimit) external pure returns (uint64);
    function relayMessage(
        uint256 nonce,
        address sender,
        address target,
        uint256 value,
        uint256 minGasLimit,
        bytes calldata message
    ) external payable;
}

interface IBridge {
    function initialize(address messenger, address superchainConfig, address systemConfig) external;
    function finalizeBridgeETH(address from, address to, uint256 amount, bytes calldata extraData) external payable;
}

contract SuperchainConfig {
    function paused() external pure returns (bool) {
        return false;
    }
}

contract SystemConfig {
    function gasPayingToken() external pure returns (address, uint8) {
        return (0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE, 18);
    }
}

/// Fails with all the gas that it is given.
contract Burner {
    fallback() external payable {
        assembly {
            invalid()
        }
    }
}

/// This contract stands for the OptimismPortal, which marks a withdrawal as finalized,
/// then calls `relayMessage` with the gas limit of the withdrawal.
contract OptimismTest is Bench {
    address internal constant L2_MESSENGER = 0x4200000000000000000000000000000000000007;
    address internal constant L2_BRIDGE = 0x4200000000000000000000000000000000000010;
    uint32 internal constant MIN_GAS_LIMIT = 200_000;

    address internal messenger;
    address internal bridge;
    address internal burner;

    function l2Sender() external pure returns (address) {
        return L2_MESSENGER;
    }

    function proxied(bytes memory code, bytes memory initialize) internal returns (address proxy) {
        address implementation = deploy(code, "");
        proxy = deploy(Artifacts.OP_PROXY, abi.encode(address(this)));
        IProxy(proxy).upgradeToAndCall(implementation, initialize);
    }

    function setUp() public {
        address superchainConfig = address(new SuperchainConfig());
        address systemConfig = address(new SystemConfig());
        burner = address(new Burner());
        messenger = proxied(
            Artifacts.OP_MESSENGER,
            abi.encodeCall(IMessenger.initialize, (superchainConfig, address(this), systemConfig))
        );
        bridge = proxied(
            Artifacts.OP_BRIDGE, abi.encodeCall(IBridge.initialize, (messenger, superchainConfig, systemConfig))
        );
    }

    /// When the portal gives at least `baseGas`, `relayMessage` does not fail: it
    /// records the message as relayed or as failed. A failed call of the portal
    /// cannot be replayed.
    function relay(address sender, address target, uint256 value, bytes memory message, uint256 gas) internal {
        vm.assume(gas >= IMessenger(messenger).baseGas(message, MIN_GAS_LIMIT));

        (bool relayed,) = messenger.call{gas: gas, value: value}(
            abi.encodeCall(
                IMessenger.relayMessage, ((1 << 240) | 7, sender, target, value, MIN_GAS_LIMIT, message)
            )
        );
        assert(relayed);
    }

    /// The target fails with all its gas.
    function check_relay(uint256 gas) public {
        relay(USER, burner, 0, "", gas);
    }

    /// The withdrawal of 1 ETH to an address never used on L1, with the default gas
    /// limit of the bridge.
    function check_relay_eth_control(uint256 gas) public {
        bytes memory message = abi.encodeCall(IBridge.finalizeBridgeETH, (USER, FRESH, 1 ether, ""));
        relay(L2_BRIDGE, bridge, 1 ether, message, gas);
    }
}

//
// ERC-4337 EntryPoint 0.6.0, SimpleAccountFactory
//

struct UserOperation {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    uint256 callGasLimit;
    uint256 verificationGasLimit;
    uint256 preVerificationGas;
    uint256 maxFeePerGas;
    uint256 maxPriorityFeePerGas;
    bytes paymasterAndData;
    bytes signature;
}

interface IEntryPoint {
    error FailedOp(uint256 opIndex, string reason);

    function handleOps(UserOperation[] calldata ops, address payable beneficiary) external;
    function depositTo(address account) external payable;
}

interface IAccountFactory {
    function createAccount(address owner, uint256 salt) external returns (address);
    function getAddress(address owner, uint256 salt) external view returns (address);
}

contract AccountCreationTest is Bench {
    address internal entryPoint;
    address internal factory;
    address internal sender;

    receive() external payable {}

    function setUp() public {
        entryPoint = deploy(Artifacts.ENTRY_POINT, "");
        factory = deploy(Artifacts.ACCOUNT_FACTORY, abi.encode(entryPoint));
        sender = IAccountFactory(factory).getAddress(USER, 1);
        IEntryPoint(entryPoint).depositTo{value: 1 ether}(sender);
    }

    /// The first operation of an account deploys it with CREATE2, within the
    /// verificationGasLimit that the user signed: the EntryPoint does not reject the
    /// operation for the creation of its account (the AA1x errors).
    function check_account_creation() public {
        UserOperation[] memory ops = new UserOperation[](1);
        ops[0] = UserOperation({
            sender: sender,
            nonce: 0,
            initCode: abi.encodePacked(factory, abi.encodeCall(IAccountFactory.createAccount, (USER, 1))),
            callData: "",
            callGasLimit: 20_000,
            verificationGasLimit: 400_000,
            preVerificationGas: 50_000,
            maxFeePerGas: 1 gwei,
            maxPriorityFeePerGas: 1 gwei,
            paymasterAndData: "",
            signature: abi.encodePacked(uint256(1), uint256(1), uint8(27))
        });

        try IEntryPoint(entryPoint).handleOps(ops, payable(address(this))) {}
        catch (bytes memory error) {
            // FailedOp(uint256,string): the reason starts at byte 100
            if (error.length > 102 && bytes4(error) == IEntryPoint.FailedOp.selector) {
                assert(!(error[100] == "A" && error[101] == "A" && error[102] == "1"));
            }
        }
    }
}

//
// Uniswap V2 factory 1.0.1
//

contract UniswapTest is Bench {
    address internal factory;

    function setUp() public {
        factory = deploy(Artifacts.UNISWAP_FACTORY, abi.encode(address(this)));
    }

    /// With at least 5000000 gas, twice what it takes under Osaka, `createPair`
    /// succeeds.
    function check_create_pair(uint256 gas) public {
        vm.assume(gas >= 5_000_000);

        (bool created,) = factory.call{gas: gas}(
            abi.encodeWithSignature("createPair(address,address)", address(0x70CE41), address(0x70CE42))
        );
        assert(created);
    }
}
