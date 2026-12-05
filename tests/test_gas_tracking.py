"""
Gas tracking (--gas-tracking): what depends on the gas in the contracts under test.
"""

import pytest
from z3 import (
    Array,
    BitVec,
    BitVecSort,
    BitVecVal,
    If,
    K,
    Select,
    Store,
)

from dolmos.__main__ import mk_block, mk_solver
from dolmos.bitvec import DolmosBitVec as BV
from dolmos.bytevec import ByteVec
from dolmos.calldata import FunctionInfo
from dolmos.config import ConfigSource, default_config
from dolmos.gastrack import (
    GAS,
    INPUT,
    STIPEND,
    STORAGE,
    TermScanner,
    gas_kind,
)
from dolmos.sevm import (
    FOUNDRY_TEST,
    SEVM,
    CallContext,
    Contract,
    Message,
    Path,
    con,
    f_gas,
)
from dolmos.utils import EVM

THIS = 0xAAAA
OTHER = 0xBBBB
SENDER = 0xCCCC

# calldata of the test: a symbolic word, as for a parameter of a check_ function
INPUT_WORD = BitVec("p_x_uint256_00", 256)


def addr(n: int):
    return BitVecVal(n, 160)


def push(n: int, size: int = 1) -> str:
    return f"{0x5F + size:02x}{n:0{2 * size}x}"


def call(to: int, gas: str, value: str = "6000") -> str:
    """CALL with no input and no output; `gas` and `value` are the code that pushes them"""
    return f"6000600060006000{value}{push(to, 2)}{gas}f1"


def run(
    hexcode: str,
    fun_info=None,
    this=None,
    extra_code=None,
    **options,
) -> SEVM:
    """runs the code with --gas-tracking and returns the SEVM, with its findings"""
    options = {"gas_tracking": True} | options
    args = default_config().with_overrides(ConfigSource.command_line, **options)
    fun_info = fun_info or FunctionInfo("T", "check", "check()", "00000000")
    sevm = SEVM(args, fun_info)

    this = this if this is not None else addr(THIS)
    bytecode = Contract.from_hexcode(hexcode)
    code = {this: bytecode}
    storage = {this: sevm.mk_storagedata()}
    transient_storage = {this: sevm.mk_storagedata()}
    for address, other_hexcode in (extra_code or {OTHER: "00"}).items():
        code[addr(address)] = Contract.from_hexcode(other_hexcode)
        storage[addr(address)] = sevm.mk_storagedata()
        transient_storage[addr(address)] = sevm.mk_storagedata()

    balance = Store(K(BitVecSort(160), BitVecVal(0, 256)), this, BitVecVal(100, 256))

    message = Message(
        target=this,
        caller=addr(SENDER),
        origin=addr(SENDER),
        value=0,
        data=ByteVec(INPUT_WORD),
        call_scheme=EVM.CALL,
    )

    ex = sevm.mk_exec(
        code=code,
        storage=storage,
        transient_storage=transient_storage,
        balance=balance,
        block=mk_block(),
        context=CallContext(message),
        pgm=bytecode,
        path=Path(mk_solver(args)),
    )
    for _ in sevm.run(ex):
        pass
    return sevm


def findings(sevm: SEVM) -> list[tuple[str, str]]:
    """(warning code, what) of each finding"""
    return [(code, what) for code, _, what in sevm.gas_findings]


#
# options
#


def test_off_by_default(fun_info):
    args = default_config()
    assert not args.gas_tracking
    assert not SEVM(args, fun_info).gas_tracking


def test_needs_the_symbolic_gas(fun_info):
    args = default_config().with_overrides(
        ConfigSource.command_line, gas_tracking=True, gas_model="metered"
    )
    with pytest.raises(ValueError, match="--gas-model symbolic"):
        SEVM(args, fun_info)


def test_nothing_without_the_option():
    sevm = run(call(OTHER, push(3000, 2)) + "00", gas_tracking=False)
    assert findings(sevm) == []


#
# calls
#


@pytest.mark.parametrize(
    "gas, value, what",
    [
        (push(3000, 2), "6000", "call with a constant gas amount (3000)"),
        (push(0), "6001", "call with the 2300 stipend (transfer or send)"),
        (push(2300, 2), "6000", "call with the 2300 stipend (transfer or send)"),
        # PUSH2 1000; GAS; SUB: gasleft() - 1000
        ("6103e85a03", "6000", "call with a gas amount computed from gasleft()"),
        # CALLDATALOAD(0)
        ("600035", "6000", "call with a gas amount taken from the input"),
    ],
)
def test_call_gas(gas, value, what):
    sevm = run(call(OTHER, gas, value) + "00")
    assert findings(sevm) == [("gas-dependent-call", what)]


def test_call_forwarding_gasleft_is_not_reported():
    sevm = run(call(OTHER, "5a") + "00")
    assert findings(sevm) == []


def test_call_value_from_gasleft():
    # value = gasleft(), gas = gasleft()
    sevm = run(call(OTHER, "5a", value="5a") + "00")
    assert findings(sevm) == [
        ("gas-dependent-value", "call value computed from gasleft()")
    ]


def test_calls_to_cheatcodes_are_ignored():
    # vm.roll(5), with a constant gas
    code = (
        "631f7b4f30" + "60e0" + "1b" + "6000" + "52"  # selector at 0
        "6005" + "6004" + "52"  # argument at 4
        "6000" + "6000" + "6024" + "6000" + "6000"  # out, in, value
        "73" + "7109709ecfa91a80626ff3989d68f67f5b1dd12d" + push(3000, 2) + "f1" + "00"
    )
    sevm = run(code)
    assert findings(sevm) == []


#
# gasleft() in computations
#


def test_branch_on_gasleft():
    # PUSH2 50000; GAS; LT; PUSH1 10; JUMPI; STOP; STOP; JUMPDEST; STOP
    sevm = run("61c3505a10600a570000" + "5b00")
    assert findings(sevm) == [("gas-dependent-branch", "branch decided by gasleft()")]


def test_difference_of_two_readings():
    sevm = run("5a5a0300")
    assert findings(sevm) == [("gas-delta", "difference of two gasleft() readings")]


def test_gasleft_minus_a_constant_is_not_a_delta():
    sevm = run("6103e85a0300")
    assert findings(sevm) == []


def test_store_of_gasleft():
    # SSTORE(0, gasleft())
    sevm = run("5a60005500")
    assert findings(sevm) == [
        ("gas-dependent-store", "storage write of a value computed from gasleft()")
    ]


def test_reported_once_per_site():
    # the same call, reached twice: once on each side of a symbolic branch
    the_call = call(OTHER, push(3000, 2))
    # PUSH1 0; CALLDATALOAD; PUSH1 9; JUMPI; PUSH1 9; JUMP; JUMPDEST; <call>; STOP
    code = "600035" + "6009" + "57" + "6009" + "56" + "5b" + the_call + "00"
    sevm = run(code)
    assert findings(sevm) == [
        ("gas-dependent-call", "call with a constant gas amount (3000)")
    ]
    [message] = sevm.gas_findings.values()
    assert message.startswith("check(): call with a constant gas amount (3000) at ")


#
# scope
#


def test_test_contract_is_not_reported():
    sevm = run(call(OTHER, push(3000, 2)) + "00", this=FOUNDRY_TEST)
    assert findings(sevm) == []


@pytest.mark.parametrize(
    "fun_info",
    [
        FunctionInfo("T", "setUp", "setUp()", "0a9254e4"),
        FunctionInfo("T", "setUpSymbolic", "setUpSymbolic(uint256)", "00000000"),
        FunctionInfo(),  # the deployment of a test contract without setUp
    ],
)
def test_setup_is_not_reported(fun_info):
    sevm = run(call(OTHER, push(3000, 2)) + "00", fun_info=fun_info)
    assert not sevm.gas_tracking
    assert findings(sevm) == []


#
# terms
#


def test_tags():
    scanner = TermScanner()
    gas = f_gas(con(1))
    slot = Select(Array("storage_aaaa_0_0_0_00", BitVecSort(256), BitVecSort(256)), 0)
    word = BitVec("p_gas_uint256_00", 256)

    assert scanner.tags(gas + 1) == {GAS}
    assert scanner.tags(slot * 2) == {STORAGE}
    assert scanner.tags(word) == {INPUT}
    assert scanner.tags(If(word == 0, BitVecVal(2300, 256), 0)) == {INPUT, STIPEND}
    assert scanner.tags(BitVec("other", 256)) == set()
    assert scanner.tags(gas - slot + word) == {GAS, STORAGE, INPUT}


def test_tags_are_cached():
    scanner = TermScanner()
    term = f_gas(con(1)) + BitVec("x", 256)
    scanner.tags(term)
    size = len(scanner.cache)
    assert scanner.tags(term) == {GAS}
    assert len(scanner.cache) == size


def test_deep_terms():
    # a long chain of additions: walked without recursion
    scanner = TermScanner()
    term = f_gas(con(1))
    for i in range(5000):
        term = term + BitVec(f"x{i}", 256)
    assert scanner.tags(term) == {GAS}


@pytest.mark.parametrize(
    "gas, value, kind",
    [
        (BV(5000), BV(0), "constant"),
        (BV(0), BV(0), "constant"),
        (BV(0), BV(1), "stipend"),
        (BV(0), BV(BitVec("v", 256)), "stipend"),
        (BV(2300), BV(0), "stipend"),
        (BV(f_gas(con(1))), BV(0), None),
        (BV(f_gas(con(1)) - 5000), BV(0), "derived"),
        (
            BV(If(BitVec("v", 256) == 0, BitVecVal(2300, 256), BitVecVal(0, 256))),
            BV(BitVec("v", 256)),
            "stipend",
        ),
        (BV(BitVec("p_g_uint256_00", 256)), BV(0), "input"),
        (BV(BitVec("other", 256)), BV(0), "symbolic"),
    ],
)
def test_gas_kind(gas, value, kind):
    assert gas_kind(gas, value, TermScanner()) == kind
