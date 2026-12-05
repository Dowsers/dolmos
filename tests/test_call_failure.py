"""
Call failure injection (--call-failure): the calls made by the contracts under test
may fail, as if the callee ran out of gas.
"""

import pytest
from z3 import BitVec, BitVecSort, BitVecVal, K, Not, Solver, Store, unsat

from dolmos.__main__ import mk_block, mk_solver
from dolmos.bytevec import ByteVec
from dolmos.calldata import FunctionInfo
from dolmos.config import ConfigSource, default_config
from dolmos.exceptions import InjectedCallFailure, Revert
from dolmos.mapper import BuildOut
from dolmos.sevm import (
    FOUNDRY_TEST,
    SEVM,
    CallContext,
    Contract,
    Message,
    Path,
    int_of,
)
from dolmos.utils import EVM

THIS = 0xAAAA
OTHER = 0xBBBB
THIRD = 0xDDDD
SENDER = 0xCCCC

TEST_FUNCTION = FunctionInfo("T", "check", "check()", "00000000")


@pytest.fixture(autouse=True)
def empty_build_out(monkeypatch):
    """contract creations look the new code up in the build output"""
    build_out = BuildOut()
    for attr in ("_build_out_map_reverse", "_build_out_map_code", "_vyper_code"):
        monkeypatch.setattr(build_out, attr, None)
    monkeypatch.setattr(build_out, "_build_out_map", {})


def addr(n: int):
    return BitVecVal(n, 160)


def push(n: int, size: int = 1) -> str:
    return f"{0x5F + size:02x}{n:0{2 * size}x}"


def call(to: int, gas: str, value: int = 0) -> str:
    """
    CALL with no input and no output; `gas` is the code that pushes the gas.
    17 bytes, the CALL itself at offset 16.
    """
    return f"6000600060006000{push(value)}{push(to, 2)}{gas}f1"


# a constant gas, which --call-failure bounded makes fail
CONST = push(50000, 2)
# gasleft(), forwarded unchanged
GASLEFT = "5a"

# SSTORE(0, 1)
WRITE = "6001600055"

# the result of the call is ignored, then storage is written
TOLERANT = call(OTHER, CONST) + "50" + WRITE + "00"

# require(success): PUSH1 25; JUMPI; REVERT(0, 0); JUMPDEST; SSTORE(0, 1)
STRICT = call(OTHER, CONST) + "6019" + "57" + "60006000fd" + "5b" + WRITE + "00"


def run(
    hexcode: str,
    extra_code=None,
    fun_info=None,
    this=None,
    data=None,
    **options,
):
    """runs the code with --call-failure bounded, returns the SEVM and the paths"""
    options = {"call_failure": "bounded"} | options
    args = default_config().with_overrides(ConfigSource.command_line, **options)
    sevm = SEVM(args, fun_info or TEST_FUNCTION)

    this = this if this is not None else addr(THIS)
    bytecode = Contract.from_hexcode(hexcode)
    code = {this: bytecode}
    storage = {this: sevm.mk_storagedata()}
    transient_storage = {this: sevm.mk_storagedata()}
    # by default, the callee writes to its storage: SSTORE(1, 1)
    for address, other_hexcode in (extra_code or {OTHER: "6001600155" + "00"}).items():
        code[addr(address)] = Contract.from_hexcode(other_hexcode)
        storage[addr(address)] = sevm.mk_storagedata()
        transient_storage[addr(address)] = sevm.mk_storagedata()

    balance = Store(K(BitVecSort(160), BitVecVal(0, 256)), this, BitVecVal(100, 256))

    message = Message(
        target=this,
        caller=addr(SENDER),
        origin=addr(SENDER),
        value=0,
        data=data if data is not None else ByteVec(),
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
    return sevm, list(sevm.run(ex))


def site(address: int, pc: int) -> str:
    return f"0x{address:040x} pc {pc}"


def holds(out, cond) -> bool:
    """whether the condition holds on the path"""
    solver = Solver()
    solver.add(*out.path.conditions)
    solver.add(Not(cond))
    return solver.check() == unsat


def balance(out, address: int):
    return out.balance_of(addr(address))


def failed(outs) -> list:
    """the paths where a call was made to fail"""
    return [out for out in outs if out.context.injected_failures]


def codes(sevm: SEVM) -> list[str]:
    return [key[0] for key in sevm.failure_findings]


#
# options
#


def test_off_by_default(fun_info):
    args = default_config()
    assert args.call_failure == "none"
    assert args.call_failure_limit == 1
    assert SEVM(args, fun_info).call_failure == "none"


def test_no_failure_without_the_option():
    sevm, outs = run(TOLERANT, call_failure="none")
    assert len(outs) == 1
    assert failed(outs) == []


def test_needs_the_symbolic_gas(fun_info):
    args = default_config().with_overrides(
        ConfigSource.command_line, call_failure="all", gas_model="metered"
    )
    with pytest.raises(ValueError, match="--gas-model symbolic"):
        SEVM(args, fun_info)


#
# the failure
#


def test_tolerated_failure():
    sevm, outs = run(TOLERANT)

    # the call succeeds on one path, and fails on the other
    assert len(outs) == 2
    [out] = failed(outs)
    assert out.context.output.error is None
    assert out.context.injected_failures == (site(THIS, 16),)
    assert out.context.writes_after_failure == ((site(THIS, 16), site(THIS, 22)),)

    assert sevm.failure_findings == {
        ("tolerated-call-failure", site(THIS, 16)): (
            f"check(): the call at {site(THIS, 16)} can fail"
            " and the transaction still succeeds"
        ),
        ("write-after-failed-call", site(THIS, 16), site(THIS, 22)): (
            f"check(): after the failed call at {site(THIS, 16)}, storage is written"
            f" at {site(THIS, 22)}, and the write persists"
        ),
    }


def test_failure_that_reverts_is_not_reported():
    sevm, outs = run(STRICT)

    assert len(outs) == 2
    [out] = failed(outs)
    assert isinstance(out.context.output.error, Revert)
    assert out.context.writes_after_failure == ()
    assert sevm.failure_findings == {}


def test_failed_call_returns_zero_and_no_data():
    # the callee returns one word; the caller keeps the result, then RETURNDATASIZE
    callee = "602a60005260206000f3"
    code = call(OTHER, CONST) + "3d" + "00"
    _, outs = run(code, extra_code={OTHER: callee})

    [out] = failed(outs)
    assert int_of(out.st.stack[-2]) == 0  # the result of the call
    assert int_of(out.st.stack[-1]) == 0  # the size of the return data

    [ok] = [out for out in outs if not out.context.injected_failures]
    assert int_of(ok.st.stack[-2]) == 1
    assert int_of(ok.st.stack[-1]) == 32


def test_failed_callee_has_no_effect():
    # one wei to the callee, which writes to its storage
    code = call(OTHER, CONST, value=1) + "50" + "00"
    _, outs = run(code)

    [out] = failed(outs)
    assert holds(out, balance(out, OTHER) == 0)
    assert holds(out, balance(out, THIS) == 100)
    # the callee did not write: its storage is not in the trace
    assert len(list(out.context.subcalls())) == 1
    assert out.context.last_subcall().trace == []

    [ok] = [out for out in outs if not out.context.injected_failures]
    assert holds(ok, balance(ok, OTHER) == 1)
    assert holds(ok, balance(ok, THIS) == 99)


def test_failure_in_the_trace_and_the_counterexample_notes():
    _, outs = run(TOLERANT)
    [out] = failed(outs)

    subcall = out.context.last_subcall()
    assert isinstance(subcall.output.error, InjectedCallFailure)
    assert subcall.output.data == ByteVec()
    assert out.calldata_choices == [
        f"the call at {site(THIS, 16)} fails (--call-failure)"
    ]


#
# scope
#


def test_bounded_scope_skips_the_calls_that_forward_gasleft():
    _, outs = run(call(OTHER, GASLEFT) + "50" + WRITE + "00")
    assert len(outs) == 1


def test_all_scope_includes_them():
    sevm, outs = run(call(OTHER, GASLEFT) + "50" + WRITE + "00", call_failure="all")
    assert len(outs) == 2
    assert codes(sevm) == ["tolerated-call-failure", "write-after-failed-call"]


def test_accounts_without_code_do_not_fail():
    _, outs = run(call(THIRD, CONST) + "50" + "00", call_failure="all")
    assert len(outs) == 1


@pytest.mark.parametrize("limit, paths", [(1, 3), (2, 4)])
def test_limit_per_path(limit, paths):
    code = call(OTHER, CONST) + "50" + call(OTHER, CONST) + "50" + "00"
    _, outs = run(code, call_failure_limit=limit)

    assert len(outs) == paths
    failures = sorted(len(out.context.injected_failures) for out in outs)
    assert failures == [0, 1, 1, 2][:paths]


def test_test_contract_calls_do_not_fail():
    _, outs = run(TOLERANT, this=FOUNDRY_TEST)
    assert len(outs) == 1


@pytest.mark.parametrize(
    "fun_info",
    [
        FunctionInfo("T", "setUp", "setUp()", "0a9254e4"),
        FunctionInfo(),  # the deployment of a test contract without setUp
    ],
)
def test_setup_calls_do_not_fail(fun_info):
    sevm, outs = run(TOLERANT, fun_info=fun_info)
    assert sevm.call_failure == "none"
    assert len(outs) == 1


#
# what persists
#


def test_failure_tolerated_by_a_callee():
    # OTHER tolerates the failure of its call to THIRD, then the caller writes
    code = call(OTHER, GASLEFT) + "50" + WRITE + "00"
    tolerant_callee = call(THIRD, CONST) + "50" + WRITE + "00"
    sevm, outs = run(code, extra_code={OTHER: tolerant_callee, THIRD: "00"})

    [out] = failed(outs)
    assert out.context.output.error is None
    assert out.context.injected_failures == (site(OTHER, 16),)
    assert out.context.writes_after_failure == (
        (site(OTHER, 16), site(OTHER, 22)),
        (site(OTHER, 16), site(THIS, 20)),
    )
    assert codes(sevm) == [
        "tolerated-call-failure",
        "write-after-failed-call",
        "write-after-failed-call",
    ]


def test_failure_of_a_reverted_callee_does_not_persist():
    # OTHER requires the success of its call, and the caller ignores that OTHER reverted
    code = call(OTHER, GASLEFT) + "50" + WRITE + "00"
    strict_callee = STRICT.replace(push(OTHER, 2), push(THIRD, 2))
    sevm, outs = run(code, extra_code={OTHER: strict_callee, THIRD: "00"})

    assert len(outs) == 2
    assert failed(outs) == []
    assert sevm.failure_findings == {}


def test_failure_tolerated_by_a_constructor():
    # initcode: a tolerated call to OTHER, then RETURN of empty code (23 bytes)
    initcode = call(OTHER, CONST) + "50" + "60006000f3"
    assert len(initcode) == 2 * 23
    # PUSH23 initcode; PUSH1 0; MSTORE; CREATE(0, 9, 23); STOP
    code = "76" + initcode + "600052" + "6017" + "6009" + "6000" + "f0" + "00"
    sevm, outs = run(code)

    [out] = failed(outs)
    assert out.context.output.error is None
    assert len(out.context.injected_failures) == 1
    assert codes(sevm) == ["tolerated-call-failure"]


def test_reported_once_per_test():
    # the same tolerated failure on two paths: once on each side of a branch
    # PUSH1 0; CALLDATALOAD; PUSH1 9; JUMPI; PUSH1 9; JUMP; JUMPDEST; <TOLERANT>
    code = "600035" + "6009" + "57" + "6009" + "56" + "5b" + TOLERANT
    sevm, outs = run(code, data=ByteVec(BitVec("p_x_uint256_00", 256)))
    assert len(failed(outs)) == 2
    assert sorted(codes(sevm)) == ["tolerated-call-failure", "write-after-failed-call"]
