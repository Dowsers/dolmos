"""
A small chain on top of the dolmos engine, to run compiled contracts (the artifacts
that projects publish on npm) under --gas-model metered, without a compiler.

Each `tx` is a transaction: a message from an account to a contract, with its own gas.
A symbolic amount of gas is given through GATE, a contract that forwards its call data
to a target with the gas found in its first word.
"""

import json
from pathlib import Path as FsPath

from eth_abi import encode
from eth_utils import keccak
from z3 import BitVec, BitVecVal, BoolVal, Not, Solver, sat, unsat

from dolmos import concrete_precompiles as precompiles
from dolmos.__main__ import mk_block, mk_solver
from dolmos.bitvec import DolmosBitVec as BV
from dolmos.bytevec import ByteVec
from dolmos.calldata import FunctionInfo
from dolmos.config import ConfigSource, default_config
from dolmos.mapper import BuildOut
from dolmos.sevm import EMPTY_BALANCE, SEVM, CallContext, Contract, Message, Path
from dolmos.utils import EVM

NODE_MODULES = FsPath(__file__).parent / "node_modules"
VENDOR = FsPath(__file__).parent / "vendor"
P256 = precompiles.P256

EOA = 0xE0A0000000000000000000000000000000000001
DEPLOYER = 0xDE9107E400000000000000000000000000000001
GATE = 0x6A7E000000000000000000000000000000000001

# CALLDATACOPY(0, 0, size); CREATE(value, 0, size); returns the address
DEPLOYER_CODE = "365f5f37" + "365f34f0" + "5f5260205ff3"
# calls the address in the second word of the call data, with the gas in the first
# word and the rest of the call data; returns the success of the call
GATE_CODE = (
    "60403603" + "8060405f37"  # size = CALLDATASIZE - 64; CALLDATACOPY(0, 64, size)
    "5f5f825f34" + "602035" + "5f35" + "f1"  # CALL(gas, to, CALLVALUE, 0, size, 0, 0)
    "5f5260205ff3"
)

# the same, and returns the first word that the call returns, or 0 if it fails
WORD_GATE = 0x6A7E000000000000000000000000000000000002
WORD_GATE_CODE = (
    "60403603" + "8060405f37"
    "60205f825f34"
    + "602035"
    + "5f35"
    + "f1"  # CALL(gas, to, CALLVALUE, 0, size, 0, 32)
    "5f5102" + "5f5260205ff3"  # MLOAD(0) * success
)

FUNCTION = FunctionInfo("Bench", "check", "check()", "00000000")

# a contract creation looks the new code up in the build output of the project
_build_out = BuildOut()
for _attr in ("_build_out_map_reverse", "_build_out_map_code", "_vyper_code"):
    setattr(_build_out, _attr, None)
_build_out._build_out_map = {}


def artifact(path: str) -> dict:
    """an artifact of a package of npm, or one built in vendor/ (an absolute path)"""
    return json.loads((NODE_MODULES / path).read_text())


def creation_code(path: str) -> bytes:
    code = artifact(path)["bytecode"]
    if isinstance(code, dict):
        code = code["object"]
    return bytes.fromhex(code.removeprefix("0x"))


def runtime_code(path: str) -> str:
    code = artifact(path)["deployedBytecode"]
    if isinstance(code, dict):
        code = code["object"]
    return code.removeprefix("0x")


def p256_public_key(key: int) -> tuple[int, int]:
    return precompiles._ec_mul(P256, P256[4:6], key)


def p256_sign(key: int, digest: bytes, nonce: int) -> tuple[int, int]:
    """an ECDSA signature on P-256 with a low s; the nonce is given: this is a test"""
    order = P256[3]
    r = precompiles._ec_mul(P256, P256[4:6], nonce)[0] % order
    s = pow(nonce, -1, order) * (int.from_bytes(digest, "big") + r * key) % order
    return r, min(s, order - s)


def selector(signature: str) -> bytes:
    return keccak(text=signature)[:4]


def _fix(abi_type, value):
    """addresses are given as ints"""
    from eth_abi.grammar import TupleType

    if abi_type.arrlist:
        item = abi_type.item_type
        return [_fix(item, v) for v in value]
    if isinstance(abi_type, TupleType):
        return tuple(
            _fix(t, v) for t, v in zip(abi_type.components, value, strict=False)
        )
    if abi_type.base == "address" and isinstance(value, int):
        return "0x" + value.to_bytes(20, "big").hex()
    return value


def abi_encode(types: str, *args) -> bytes:
    """`types` is `(type,...)`"""
    from eth_abi.grammar import parse

    components = parse(types).components
    values = [_fix(t, v) for t, v in zip(components, args, strict=False)]
    return encode([t.to_type_str() for t in components], values)


def calldata(signature: str, *args) -> bytes:
    """call data of a function given as `name(type,...)`"""
    return selector(signature) + abi_encode(signature[signature.index("(") :], *args)


def addr(n: int):
    return BitVecVal(n, 160)


class World:
    """The state of a chain, and the engine that runs transactions from it."""

    def __init__(self, evm_version: str, **options):
        self.evm_version = evm_version
        self.args = default_config().with_overrides(
            ConfigSource.command_line,
            evm_version=evm_version,
            gas_model="metered",
            **options,
        )
        self.sevm = SEVM(self.args, FUNCTION)
        self.default_gas = self.sevm.gas.tx_gas_limit

        code = {
            addr(DEPLOYER): Contract.from_hexcode(DEPLOYER_CODE),
            addr(GATE): Contract.from_hexcode(GATE_CODE),
        }
        storage = {a: self.sevm.mk_storagedata() for a in code}
        transient = {a: self.sevm.mk_storagedata() for a in code}
        message = Message(
            target=addr(GATE), caller=addr(EOA), origin=addr(EOA), value=0,
            data=ByteVec(), call_scheme=EVM.CALL,
        )  # fmt: skip
        self.state = self.sevm.mk_exec(
            code=code,
            storage=storage,
            transient_storage=transient,
            balance=EMPTY_BALANCE,
            block=mk_block(),
            context=CallContext(message),
            pgm=code[addr(GATE)],
            path=Path(mk_solver(self.args)),
        )
        self.fund(EOA, 10**30)

    # state

    def fund(self, account: int, value: int) -> None:
        self.state.balance_update(addr(account), BitVecVal(value, 256))

    def etch(self, account: int, hexcode: str) -> None:
        ex = self.state
        ex.code[addr(account)] = Contract.from_hexcode(hexcode)
        ex.storage.setdefault(addr(account), self.sevm.mk_storagedata())
        ex.transient_storage.setdefault(addr(account), self.sevm.mk_storagedata())

    def store(self, account: int, slot: int, value: int) -> None:
        self.sevm.sstore(
            self.state, addr(account), BitVecVal(slot, 256), BitVecVal(value, 256)
        )

    # transactions

    def tx(self, to, data, caller=EOA, value=0, gas=None, state=None, origin=None):
        """
        The paths of a transaction from the current state (or `state`), which is not
        changed. `gas` is the gas of the transaction: by default, plenty.
        """
        pre = state if state is not None else self.state
        if value:
            # the value of the transaction goes to its target before it runs
            pre = self.sevm.create_branch(pre, BoolVal(True), 0)
            self.sevm.transfer_value(pre, addr(caller), addr(to), BV(value))
        if isinstance(data, bytes | bytearray):
            data = ByteVec(bytes(data))
        message = Message(
            target=addr(to),
            caller=addr(caller),
            origin=addr(origin if origin is not None else caller),
            value=value,
            data=data,
            call_scheme=EVM.CALL,
        )
        self.sevm.gas.tx_gas_limit = gas if gas is not None else self.default_gas
        path = Path(mk_solver(self.args))
        path.extend_path(pre.path)
        try:
            return list(self.sevm.run_message(pre, message, path))
        finally:
            self.sevm.gas.tx_gas_limit = self.default_gas

    def do(self, to, data, **kwargs):
        """A transaction that has one path and succeeds: the state moves on."""
        outs = self.tx(to, data, **kwargs)
        if len(outs) != 1 or outs[0].context.output.error is not None:
            errors = [str(out.context.output.error) for out in outs]
            raise RuntimeError(f"expected one successful path, got {errors}")
        self.state = outs[0]
        return outs[0]

    def deploy(self, code: bytes, args: bytes = b"") -> int:
        out = self.do(DEPLOYER, code + args)
        address = int.from_bytes(bytes(out.context.output.data.unwrap()), "big")
        if address == 0:
            raise RuntimeError("deployment failed")
        return address

    def call_int(self, to, data, **kwargs) -> int:
        """
        The first word that a transaction returns; the state moves on, so that an
        address that the transaction computes by hashing is the same afterwards.
        """
        out = self.do(to, data, **kwargs)
        return int.from_bytes(bytes(out.context.output.data.unwrap())[:32], "big")

    def view(self, to, data, state=None, caller=EOA) -> bytes:
        """the return data of a call that has one path, from the state"""
        outs = self.tx(to, data, state=state, caller=caller)
        outs = [out for out in outs if out.context.output.error is None]
        if len(outs) != 1:
            raise RuntimeError(f"view: {len(outs)} successful paths")
        data = outs[0].context.output.data.unwrap()
        if not isinstance(data, bytes):
            raise RuntimeError(f"view: symbolic return data {data}")
        return data

    def view_int(self, to, data, state=None) -> int:
        return int.from_bytes(self.view(to, data, state)[:32], "big")


#
# paths
#

GAS = BitVec("gas", 256)


def through_gate(to: int, data: bytes) -> ByteVec:
    """call data for GATE: `to` is called with `data` and a symbolic amount of gas"""
    out = ByteVec(GAS)
    out.append(ByteVec(to.to_bytes(32, "big") + data))
    return out


def succeeded(out) -> bool:
    return out.context.output.error is None


def feasible(out, *conds) -> bool:
    solver = Solver()
    solver.add(*out.path.conditions)
    solver.add(*conds)
    return solver.check() == sat


def model_of(out, *conds):
    solver = Solver()
    solver.add(*out.path.conditions)
    solver.add(*conds)
    return solver.model() if solver.check() == sat else None


def always(out, cond) -> bool:
    solver = Solver()
    solver.add(*out.path.conditions)
    solver.add(Not(cond))
    return solver.check() == unsat


def subcalls(context, depth=1):
    """the frames of a transaction, with their depth, in order"""
    for sub in context.subcalls():
        yield depth, sub
        yield from subcalls(sub, depth + 1)


def calls_to(out, to: int):
    target = addr(to)
    from z3 import eq

    for _, sub in subcalls(out.context):
        t = sub.message.target
        t = t.as_z3() if hasattr(t, "as_z3") else t
        if eq(t, target):
            yield sub
