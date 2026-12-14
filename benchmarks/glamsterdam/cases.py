"""
Glamsterdam benchmark: published contracts that depend on an amount of gas, and the
property that the repricing of EIP-8037 and EIP-8038 breaks for each.

Each case builds its state from the artifacts that the project publishes on npm, runs
one transaction, and checks a property on every path. A case returns a Verdict.
"""

import base64
import hashlib
from dataclasses import dataclass

from eth_utils import keccak
from harness import (
    DEPLOYER,
    EOA,
    GAS,
    GATE,
    GATE_CODE,
    VENDOR,
    WORD_GATE,
    WORD_GATE_CODE,
    World,
    abi_encode,
    calldata,
    calls_to,
    creation_code,
    feasible,
    p256_public_key,
    p256_sign,
    selector,
    succeeded,
    through_gate,
)
from z3 import UGE, ULE, BitVecVal, is_bv_value, simplify

# gas of the transactions: the most that leaves the state gas reservoir of EIP-8037
# empty, as for the transactions that relayers and bundlers send today
NO_RESERVOIR = 2**24

FRESH = 0xF4E5400000000000000000000000000000000001  # an account that does not exist
HOLDER = 0x401DE40000000000000000000000000000000001


@dataclass
class Verdict:
    holds: bool  # no path violates the property
    reached: bool  # some path does what the property is about: it is not vacuous
    paths: int
    witness: str = ""


def word(n: int):
    return BitVecVal(n, 256)


def check(outs, bad, good, *assumptions, describe=None) -> Verdict:
    """
    The property holds if no path is bad. `bad(path)` and `good(path)` return False,
    True, or a condition under which the path is. `describe` makes the witness from
    the bad paths.
    """

    def possible(out, cond) -> bool:
        if cond is False or cond is None:
            return False
        conds = list(assumptions) if cond is True else [*assumptions, cond]
        return feasible(out, *conds)

    reached = any(possible(out, good(out)) for out in outs)
    violations = [out for out in outs if possible(out, bad(out))]
    witness = describe(violations) if violations and describe else ""
    return Verdict(not violations, reached, len(outs), witness)


def least_gas(outs, good, low: int = 0, high: int = 2**24) -> int | None:
    """the least gas for which some path is good, by bisection"""
    paths = [out for out in outs if good(out) is True]
    if not any(feasible(out, ULE(GAS, word(high))) for out in paths):
        return None
    while low < high:
        middle = (low + high) // 2
        if any(feasible(out, ULE(GAS, word(middle))) for out in paths):
            high = middle
        else:
            low = middle + 1
    return low


def returned_word(frame, index: int = 0):
    """a word of the return data of a frame, as an int if it is concrete"""
    data = frame.output.data
    value = data.slice(32 * index, 32 * index + 32).unwrap()
    if isinstance(value, bytes):
        return int.from_bytes(value, "big")
    value = simplify(value)
    return value.as_long() if is_bv_value(value) else value


def gas_range(outs, *conds) -> str:
    """the least and the most gas for which one of the paths is feasible, by bisection"""
    top = NO_RESERVOIR

    def some(low: int, high: int) -> bool:
        bounds = (UGE(GAS, word(low)), ULE(GAS, word(high)))
        return any(feasible(out, *conds, *bounds) for out in outs)

    low, high = 0, top
    while low < high:
        middle = (low + high) // 2
        low, high = (low, middle) if some(0, middle) else (middle + 1, high)
    least = low
    low, high = least, top
    while low < high:
        middle = (low + high + 1) // 2
        low, high = (middle, high) if some(middle, top) else (low, middle - 1)
    most = "2**24" if low == top else str(low)
    return f"gas in [{least}, {most}]"


#
# OpenZeppelin MinimalForwarder 4.9.6 (meta-transactions, EIP-2771)
#

OZ = "@openzeppelin/contracts/build/contracts/"
EXECUTE = "execute((address,address,uint256,uint256,uint256,bytes),bytes)"


def forwarder(evm: str, recipient: int) -> Verdict:
    """
    A user signs a request that gives 100000 gas to a token transfer, three times what
    it costs under Osaka. The forwarder increments the nonce of the user, makes the
    call with that gas, and halts if the relayer did not give enough gas for it.

    Property: whatever the gas of the relayer, if `execute` returns, the call of the
    user succeeded. Otherwise the nonce is spent and the request is lost.
    """
    w = World(evm)
    fwd = w.deploy(creation_code(OZ + "MinimalForwarder.json"))
    token = w.deploy(
        creation_code(OZ + "ERC20PresetMinterPauser.json"),
        abi_encode("(string,string)", "Token", "TKN"),
    )
    mint = "mint(address,uint256)"
    w.do(token, calldata(mint, fwd, 10**18), caller=DEPLOYER)
    w.do(token, calldata(mint, HOLDER, 1), caller=DEPLOYER)

    user = 0xA11CE
    transfer = calldata("transfer(address,uint256)", recipient, 100)
    request = (user, token, 0, 100_000, 0, transfer)
    signature = (1).to_bytes(32, "big") * 2 + bytes([27])
    data = calldata(EXECUTE, request, signature)

    outs = w.tx(GATE, through_gate(fwd, data), gas=NO_RESERVOIR)

    def returns(success: int):
        def test(out):
            if not succeeded(out):
                return False
            execute = next(calls_to(out, fwd))
            if execute.output.error is not None:
                return False
            return returned_word(execute) == success

        return test

    return check(outs, returns(0), returns(1), describe=gas_range)


#
# Safe 1.3.0
#

SAFE = "@gnosis.pm/safe-contracts/build/artifacts/contracts/"
EXEC_TRANSACTION = (
    "execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,"
    "address,bytes)"
)
SETUP = "setup(address[],uint256,address,bytes,address,address,uint256,address)"


def safe(evm: str, recipient: int) -> Verdict:
    """
    The owner of a Safe signs a token transfer with safeTxGas = 100000. With a
    nonzero safeTxGas, execTransaction checks that it can give that gas to the
    transaction, and does not revert if the transaction fails: the nonce is spent.

    Property: whatever the gas of the sender, if `execTransaction` returns, the
    transaction of the owner succeeded.
    """
    w = World(evm)
    singleton = w.deploy(creation_code(SAFE + "GnosisSafe.sol/GnosisSafe.json"))
    proxy = w.deploy(
        creation_code(SAFE + "proxies/GnosisSafeProxy.sol/GnosisSafeProxy.json"),
        abi_encode("(address)", singleton),
    )
    # the owner is GATE, which sends the transaction: its signature is its address
    w.do(proxy, calldata(SETUP, [GATE], 1, 0, b"", 0, 0, 0, 0))

    token = w.deploy(
        creation_code(OZ + "ERC20PresetMinterPauser.json"),
        abi_encode("(string,string)", "Token", "TKN"),
    )
    mint = "mint(address,uint256)"
    w.do(token, calldata(mint, proxy, 10**18), caller=DEPLOYER)
    w.do(token, calldata(mint, HOLDER, 1), caller=DEPLOYER)

    transfer = calldata("transfer(address,uint256)", recipient, 100)
    signature = GATE.to_bytes(32, "big") + bytes(32) + bytes([1])
    data = calldata(
        EXEC_TRANSACTION, token, 0, transfer, 0, 100_000, 0, 0, 0, 0, signature
    )

    outs = w.tx(GATE, through_gate(proxy, data), gas=NO_RESERVOIR)

    def returns(success: int):
        def test(out):
            if not succeeded(out):
                return False
            exec_transaction = next(calls_to(out, proxy))
            if exec_transaction.output.error is not None:
                return False
            return returned_word(exec_transaction) == success

        return test

    return check(outs, returns(0), returns(1), describe=gas_range)


#
# Optimism L1CrossDomainMessenger 2.4.0 (contracts-bedrock 0.17.3)
#

OP = "@eth-optimism/contracts-bedrock/forge-artifacts/"
RELAY = "relayMessage(uint256,address,address,uint256,uint256,bytes)"

L2_MESSENGER = 0x4200000000000000000000000000000000000007
L2_BRIDGE = 0x4200000000000000000000000000000000000010
ETHER = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"

PORTAL = 0x9047A10000000000000000000000000000000001
SUPERCHAIN_CONFIG = 0x5C0000000000000000000000000000000000001
SYSTEM_CONFIG = 0x5C0000000000000000000000000000000000002
BURNER = 0xB0000000000000000000000000000000000000B1

# stands for the OptimismPortal, which calls the messenger when a withdrawal is
# finalized: `l2Sender()` returns the L2 messenger, any other call goes through as
# with GATE
PORTAL_CODE = (
    "36600414602157" + GATE_CODE + "5b" + f"73{L2_MESSENGER:040x}" + "5f5260205ff3"
)
# `paused()` returns false
SUPERCHAIN_CONFIG_CODE = "60205ff3"
# `gasPayingToken()` returns (ETHER, 18)
SYSTEM_CONFIG_CODE = f"73{ETHER}5f52" + "6012602052" + "60405ff3"
# uses all the gas that it is given
BURNER_CODE = "fe"


def optimism(evm: str):
    w = World(evm)
    w.etch(PORTAL, PORTAL_CODE)
    w.etch(SUPERCHAIN_CONFIG, SUPERCHAIN_CONFIG_CODE)
    w.etch(SYSTEM_CONFIG, SYSTEM_CONFIG_CODE)
    w.etch(BURNER, BURNER_CODE)

    def proxied(name: str, initialize: bytes) -> int:
        implementation = w.deploy(creation_code(OP + f"{name}.sol/{name}.json"))
        proxy = w.deploy(
            creation_code(OP + "Proxy.sol/Proxy.json"), abi_encode("(address)", EOA)
        )
        upgrade = "upgradeToAndCall(address,bytes)"
        w.do(proxy, calldata(upgrade, implementation, initialize))
        return proxy

    init = "initialize(address,address,address)"
    messenger = proxied(
        "L1CrossDomainMessenger",
        calldata(init, SUPERCHAIN_CONFIG, PORTAL, SYSTEM_CONFIG),
    )
    bridge = proxied(
        "L1StandardBridge",
        calldata(init, messenger, SUPERCHAIN_CONFIG, SYSTEM_CONFIG),
    )
    return w, messenger, bridge


def relay(evm: str, target: str, gas_limit: int | None = NO_RESERVOIR) -> Verdict:
    """
    The portal marks a withdrawal as finalized, then calls `relayMessage` with the gas
    limit of the withdrawal, which the L2 messenger computed with `baseGas`. That gas
    is meant to let `relayMessage` end by recording the message as relayed or as
    failed, whatever its target does: a failed message can be replayed, but a failed
    call of the portal cannot.

    Property: when the portal gives at least `baseGas` gas, `relayMessage` does not
    fail. Otherwise the withdrawal is finalized and its message is lost.
    """
    w, messenger, bridge = optimism(evm)
    min_gas_limit = 200_000  # RECEIVE_DEFAULT_GAS_LIMIT of the bridges
    nonce = (1 << 240) | 7

    if target == "burner":
        # a target that fails with all its gas
        sender, to, value, message = 0xA11CE, BURNER, 0, b""
    else:
        # the withdrawal of 1 ETH to an address that was never used on L1
        finalize = "finalizeBridgeETH(address,address,uint256,bytes)"
        sender, to, value = L2_BRIDGE, bridge, 10**18
        message = calldata(finalize, 0xA11CE, FRESH, value, b"")

    base_gas = w.view_int(
        messenger, calldata("baseGas(bytes,uint32)", message, min_gas_limit)
    )
    data = calldata(RELAY, nonce, sender, to, value, min_gas_limit, message)
    w.fund(PORTAL, 10**20)
    outs = w.tx(
        PORTAL, through_gate(messenger, data), caller=PORTAL, value=value, gas=gas_limit
    )

    def relayed(success: int):
        return lambda out: succeeded(out) and returned_word(out.context) == success

    enough = UGE(GAS, word(base_gas))

    def describe(violations):
        return f"{gas_range(violations, enough)}, baseGas = {base_gas}"

    return check(outs, relayed(0), relayed(1), enough, describe=describe)


#
# ERC-4337 EntryPoint 0.6.0, with the SimpleAccount of the same package
#

AA = "@account-abstraction/contracts/artifacts/"
HANDLE_OPS = (
    "handleOps((address,uint256,bytes,bytes,uint256,uint256,uint256,uint256,uint256,"
    "bytes,bytes)[],address)"
)


def account_creation(evm: str, verification_gas: int = 400_000) -> Verdict:
    """
    The first operation of an account carries the `initCode` that deploys it with
    CREATE2, within the `verificationGasLimit` that the user signed: 400000 here, when
    the creation and the validation take 300000 to 400000 under Osaka.

    Property: the EntryPoint does not reject the operation for the creation of its
    account (the AA1x errors).
    """
    w = World(evm)
    entry_point = w.deploy(creation_code(AA + "EntryPoint.json"))
    factory = w.deploy(
        creation_code(AA + "SimpleAccountFactory.json"),
        abi_encode("(address)", entry_point),
    )
    owner, salt = 0xA11CE, 1
    get_address = calldata("getAddress(address,uint256)", owner, salt)
    sender = w.call_int(factory, get_address)
    w.do(entry_point, calldata("depositTo(address)", sender), value=10**18)

    create = calldata("createAccount(address,uint256)", owner, salt)
    init_code = factory.to_bytes(20, "big") + create
    signature = (1).to_bytes(32, "big") * 2 + bytes([27])
    gwei = 10**9
    operation = (
        sender, 0, init_code, b"", 20_000, verification_gas, 50_000, gwei, gwei, b"",
        signature,
    )  # fmt: skip
    outs = w.tx(entry_point, calldata(HANDLE_OPS, [operation], EOA), gas=NO_RESERVOIR)

    def reason(out) -> str:
        """the reason of FailedOp(uint256,string)"""
        data = out.context.output.data.unwrap()
        if succeeded(out) or not isinstance(data, bytes) or len(data) < 100:
            return ""
        if data[:4] != selector("FailedOp(uint256,string)"):
            return ""
        return data[100 : 100 + int.from_bytes(data[68:100], "big")].decode()

    def bad(out):
        return reason(out).startswith("AA1")

    return check(outs, bad, succeeded, describe=lambda bad: reason(bad[0]))


#
# Uniswap V2 factory 1.0.1
#

UNISWAP = "@uniswap/v2-core/build/"


def create_pair(evm: str, budget: int = 5_000_000) -> Verdict:
    """
    `createPair` deploys a pair with CREATE2: 11293 bytes of code. No contract fixes
    its gas; the budget stands for the gas limit of a transaction prepared before the
    fork, twice what the creation takes under Osaka.

    Property: with at least that much gas, `createPair` succeeds.
    """
    w = World(evm)
    factory = w.deploy(
        creation_code(UNISWAP + "UniswapV2Factory.json"), abi_encode("(address)", EOA)
    )
    data = calldata("createPair(address,address)", 0x70CE41, 0x70CE42)
    outs = w.tx(GATE, through_gate(factory, data), gas=NO_RESERVOIR)

    def created(success: int):
        return lambda out: succeeded(out) and returned_word(out.context) == success

    least = least_gas(outs, created(1))
    needs = f"least gas = {least}" if least else "no gas below 2**24 is enough"
    verdict = check(outs, created(0), created(1), UGE(GAS, word(budget)))
    verdict.witness = needs
    return verdict


#
# Coinbase Smart Wallet 1.1.0
#

SMART_WALLET = VENDOR / "smart-wallet" / "out"
P256VERIFY = 0x100
MODEXP = 0x05
ERC1271_MAGIC = 0x1626BA7E << 224


def passkey_built() -> bool:
    return (SMART_WALLET / "CoinbaseSmartWallet.sol").is_dir()


def passkey(evm: str, budget: int = 100_000) -> Verdict:
    """
    A wallet whose owner is a passkey, created by the factory with CREATE2. A WebAuthn
    assertion signed with the P-256 key of the passkey is given to `isValidSignature`
    (ERC-1271), which verifies it with the P256VERIFY precompile (EIP-7951), and with a
    P-256 verifier in Solidity if the precompile returns nothing.

    Property: with at least `budget` gas, the signature is accepted. The witness says
    which verifier the accepted paths used.
    """
    w = World(evm, concrete_precompiles=True)
    wallet_code = creation_code(
        str(SMART_WALLET / "CoinbaseSmartWallet.sol/CoinbaseSmartWallet.json")
    )
    factory_code = creation_code(
        str(
            SMART_WALLET
            / "CoinbaseSmartWalletFactory.sol/CoinbaseSmartWalletFactory.json"
        )
    )
    implementation = w.deploy(wallet_code)
    factory = w.deploy(factory_code, abi_encode("(address)", implementation))

    key = 0xA11CE
    owners = [abi_encode("(uint256,uint256)", *p256_public_key(key))]
    create = calldata("createAccount(bytes[],uint256)", owners, 0)
    wallet = w.call_int(factory, create)

    # the assertion of the authenticator for the challenge of the wallet
    digest = keccak(b"an order to sign")
    challenge = w.view(wallet, calldata("replaySafeHash(bytes32)", digest))
    encoded = base64.urlsafe_b64encode(challenge).rstrip(b"=").decode()
    client_data = (
        '{"type":"webauthn.get","challenge":"'
        + encoded
        + '","origin":"https://example.org"}'
    )
    authenticator_data = hashlib.sha256(b"example.org").digest() + b"\x01" + bytes(4)
    signed = hashlib.sha256(
        authenticator_data + hashlib.sha256(client_data.encode()).digest()
    ).digest()
    r, s = p256_sign(key, signed, nonce=0xB0B)
    assertion = (
        authenticator_data, client_data, client_data.index('"challenge"'),
        client_data.index('"type"'), r, s,
    )  # fmt: skip
    auth = abi_encode("((bytes,string,uint256,uint256,uint256,uint256))", assertion)
    signature = abi_encode("((uint256,bytes))", (0, auth))

    data = calldata("isValidSignature(bytes32,bytes)", digest, signature)
    w.etch(WORD_GATE, WORD_GATE_CODE)
    outs = w.tx(WORD_GATE, through_gate(wallet, data), gas=NO_RESERVOIR)

    def answered(accepted: bool):
        def test(out):
            if not succeeded(out):
                return False
            return (returned_word(out.context) == ERC1271_MAGIC) == accepted

        return test

    accepted = [out for out in outs if answered(True)(out)]
    least = least_gas(outs, answered(True))
    precompile = all(any(calls_to(out, P256VERIFY)) for out in accepted)
    fallback = any(any(calls_to(out, MODEXP)) for out in accepted)
    verdict = check(outs, answered(False), answered(True), UGE(GAS, word(budget)))
    verdict.witness = (
        f"least gas = {least}, "
        + ("P256VERIFY" if precompile and not fallback else "Solidity verifier")
        if least
        else "never accepted"
    )
    return verdict
