"""
Metered gas model (--gas-model metered): costs of the instructions, calls, out of gas,
and the state gas of Amsterdam (EIP-8037, EIP-8038).
"""

import pytest
from z3 import (
    UGE,
    ULT,
    BitVec,
    BitVecSort,
    BitVecVal,
    Implies,
    K,
    Not,
    Solver,
    Store,
    unsat,
)

from dolmos.__main__ import mk_block, mk_solver
from dolmos.bytevec import ByteVec
from dolmos.calldata import FunctionInfo
from dolmos.config import ConfigSource, default_config
from dolmos.exceptions import DolmosException, OutOfGasError, StackOverflowError
from dolmos.gas import (
    AMSTERDAM_SCHEDULE,
    BERLIN_SCHEDULE,
    NO_GAS,
    Amount,
    add,
    all_but_one_64th,
    amount,
    ite,
    minimum,
    parse_gas_params,
    schedule_for,
    sub,
)
from dolmos.mapper import BuildOut
from dolmos.sevm import (
    EMPTY_BALANCE,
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
DELEGATE = 0xDDDD
SENDER = 0xCCCC
LIMIT = 1_000_000

# the value of the transaction is symbolic: a way to get a symbolic word on the stack
VALUE = BitVec("msg_value", 256)

STATE_SET = 64 * 1530  # state gas of a new storage slot (EIP-8037)
STATE_ACCOUNT = 120 * 1530  # state gas of a new account


@pytest.fixture(autouse=True)
def empty_build_out(monkeypatch):
    """contract creations look the new code up in the build output"""
    build_out = BuildOut()
    for attr in ("_build_out_map_reverse", "_build_out_map_code", "_vyper_code"):
        monkeypatch.setattr(build_out, attr, None)
    monkeypatch.setattr(build_out, "_build_out_map", {})


def addr(n: int):
    return BitVecVal(n, 160)


def iter_run(
    hexcode: str,
    fun_info,
    evm_version: str = "osaka",
    extra_code=None,
    tx_gas_limit: int = LIMIT,
    balance=None,
    nonce: int | None = None,
    **options,
):
    args = default_config().with_overrides(
        ConfigSource.command_line,
        evm_version=evm_version,
        gas_model="metered",
        tx_gas_limit=tx_gas_limit,
        **options,
    )
    sevm = SEVM(args, fun_info)

    this = addr(THIS)
    bytecode = Contract.from_hexcode(hexcode)
    code = {this: bytecode}
    storage = {this: sevm.mk_storagedata()}
    transient_storage = {this: sevm.mk_storagedata()}
    for address, other_hexcode in (extra_code or {}).items():
        code[addr(address)] = Contract.from_hexcode(other_hexcode)
        storage[addr(address)] = sevm.mk_storagedata()
        transient_storage[addr(address)] = sevm.mk_storagedata()

    if balance is None:
        balance = K(BitVecSort(160), BitVecVal(0, 256))
        balance = Store(balance, this, BitVecVal(100, 256))

    message = Message(
        target=this,
        caller=addr(SENDER),
        origin=addr(SENDER),
        value=VALUE,
        data=ByteVec(),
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
    if nonce is not None:
        ex.set_nonce(this, nonce)
    # the paths share their solver: the conditions of a path can only be checked
    # when it is yielded, before the next one is explored
    yield from sevm.run(ex)


def run_all(hexcode: str, fun_info, *args, **kwargs):
    return list(iter_run(hexcode, fun_info, *args, **kwargs))


def run(hexcode: str, fun_info, *args, **kwargs):
    [out] = run_all(hexcode, fun_info, *args, **kwargs)
    return out


def holds(out, cond) -> bool:
    """whether the condition holds on the path (the solver of the path has a timeout)"""
    solver = Solver()
    solver.add(*out.path.conditions)
    solver.add(Not(cond))
    return solver.check() == unsat


def reachable(out, gas: int) -> bool:
    """whether the path is feasible when msg.value, used as an amount of gas, is `gas`"""
    solver = Solver()
    solver.add(*out.path.conditions)
    solver.add(gas == VALUE)
    return solver.check() != unsat


def used(out, limit: int = LIMIT) -> int:
    """execution gas used by the top-level frame"""
    left = out.context.gas.left
    assert left.is_concrete
    return limit - left.term


def top(out) -> int:
    return int_of(out.st.stack[-1])


def push(n: int, size: int = 1) -> str:
    return f"{0x5F + size:02x}{n:0{2 * size}x}"


def call(to: int, gas: str, value: int = 0, opcode: str = "f1") -> str:
    """CALL with no input and no output; `gas` is the code that pushes the gas"""
    value_arg = "" if opcode in ("f4", "fa") else push(value)
    return f"6000600060006000{value_arg}{push(to, 2)}{gas}{opcode}"


#
# amounts
#


def test_amounts():
    x = Amount(BitVec("x", 256), 10, 20)
    assert add(amount(1), amount(2)) == amount(3)
    assert sub(amount(5), amount(2)) == amount(3)
    assert all_but_one_64th(amount(6400)) == amount(6300)

    assert (add(x, amount(5)).lo, add(x, amount(5)).hi) == (15, 25)
    assert (sub(amount(100), x).lo, sub(amount(100), x).hi) == (80, 90)
    assert minimum(x, amount(5)) == amount(5)
    assert minimum(x, amount(30)) is x
    assert (minimum(x, amount(15)).lo, minimum(x, amount(15)).hi) == (10, 15)

    cond = BitVec("c", 256) == 0
    choice = ite(cond, amount(100), amount(2600))
    assert (choice.lo, choice.hi) == (100, 2600)
    assert ite(True, amount(1), amount(2)) == amount(1)
    assert ite(cond, amount(7), amount(7)) == amount(7)


def test_schedules():
    assert schedule_for("osaka") is not None
    assert schedule_for("berlin") == BERLIN_SCHEDULE
    assert schedule_for("amsterdam") == AMSTERDAM_SCHEDULE
    assert AMSTERDAM_SCHEDULE.state_storage_set == STATE_SET
    assert AMSTERDAM_SCHEDULE.state_new_account == STATE_ACCOUNT
    assert BERLIN_SCHEDULE.state_storage_set == 0

    with pytest.raises(DolmosException):
        schedule_for("istanbul")


def test_gas_params():
    assert parse_gas_params("") == {}
    assert parse_gas_params("cost_per_state_byte=1174, cold-account-access=0xbb8") == {
        "cost_per_state_byte": 1174,
        "cold_account_access": 3000,
    }
    schedule = schedule_for("amsterdam", "cost_per_state_byte=1000")
    assert schedule.state_storage_set == 64000

    for invalid in ("unknown=1", "create", "create=abc", "create=-1"):
        with pytest.raises(DolmosException):
            parse_gas_params(invalid)


#
# instructions
#


def test_not_metered_by_default(fun_info):
    args = default_config()
    assert args.gas_model == "symbolic"
    sevm = SEVM(args, fun_info)
    assert sevm.gas is None


@pytest.mark.parametrize(
    "hexcode, expected",
    [
        ("6001600201", 3 + 3 + 3),  # PUSH1; PUSH1; ADD
        ("5a", 2),  # GAS
        ("5b", 1),  # JUMPDEST
        ("6001600052", 3 + 3 + 3 + 3),  # MSTORE: one word of memory
        ("600160005260016000 52", 3 + 3 + 3 + 3 + 3 + 3 + 3),  # no new expansion
        ("600161040052", 3 + 3 + 3 + (3 * 33 + 33 * 33 // 512)),  # 33 words
        ("60006000 20", 3 + 3 + 30),  # SHA3 of nothing
        ("60406000 20", 3 + 3 + 30 + 6 * 2 + 3 * 2),  # SHA3 of two words
        ("6002600a0a", 3 + 3 + 10 + 50),  # EXP with a one-byte exponent
        ("610100600a0a", 3 + 3 + 10 + 100),  # two-byte exponent
        ("60006000a0", 3 + 3 + 375),  # LOG0
        ("600160206000a1", 3 * 3 + 750 + 8 * 32 + 3),  # LOG1 of one word
        ("600054", 3 + 2100),  # cold SLOAD
        ("600054600054", 3 + 2100 + 3 + 100),  # then warm
        ("3031", 2 + 100),  # BALANCE of the executing account: warm
        (f"{push(OTHER, 2)}31", 3 + 2600),  # cold account
        (f"{push(OTHER, 2)}31{push(OTHER, 2)}3b", 3 + 2600 + 3 + 100),  # then warm
        ("600131", 3 + 100),  # precompiles are warm
        ("6001600055", 3 + 3 + 22100),  # SSTORE: cold, zero to nonzero
        ("6000600055", 3 + 3 + 2100 + 100),  # cold, no change
        ("60016000556002600055", 6 + 22100 + 6 + 100),  # second write: dirty slot
        ("600054506001600055", 3 + 2100 + 2 + 6 + 20000),  # warmed by the SLOAD
        ("60006000f3", 6),  # RETURN of nothing
        ("60206000fd", 6 + 3),  # REVERT of one word
    ],
)
def test_instruction_costs(hexcode, expected, fun_info):
    out = run(hexcode.replace(" ", "") + "00", fun_info)
    assert used(out) == expected


@pytest.mark.parametrize(
    "hexcode, expected",
    [
        ("600456fe5b00", 3 + 8 + 1),  # PUSH1 4; JUMP; INVALID; JUMPDEST; STOP
        ("6001600657fe5b00", 3 + 3 + 10 + 1),  # PUSH1 1; PUSH1 6; JUMPI; ...
    ],
)
def test_jump_pays_for_its_jumpdest(hexcode, expected, fun_info):
    assert used(run(hexcode, fun_info)) == expected


def test_gas_opcode(fun_info):
    out = run("5a5a00", fun_info)
    assert [int_of(x) for x in out.st.stack] == [LIMIT - 2, LIMIT - 4]


def test_out_of_gas(fun_info):
    out = run("600160020100", fun_info, tx_gas_limit=8)
    assert isinstance(out.context.output.error, OutOfGasError)

    out = run("600160020100", fun_info, tx_gas_limit=9)
    assert out.context.output.error is None


def test_sstore_needs_more_than_the_stipend(fun_info):
    # EIP-2200: SSTORE fails with 2300 gas left or less, whatever its cost
    out = run("6000600055", fun_info, tx_gas_limit=6 + 2300)
    assert isinstance(out.context.output.error, OutOfGasError)


def test_symbolic_sstore(fun_info):
    # SSTORE of a symbolic value: the cost depends on whether it is zero
    [out] = run_all("3460005500", fun_info)
    left = out.context.gas.left
    assert not left.is_concrete
    assert left.lo == LIMIT - 2 - 3 - 22100
    assert left.hi == LIMIT - 2 - 3 - 2200
    z = left.z3()
    assert holds(out, Implies(VALUE == 0, z == LIMIT - 5 - 2200))
    assert holds(out, Implies(VALUE != 0, z == LIMIT - 5 - 22100))


#
# calls
#

# callee: PUSH1 0; SLOAD; STOP
SLOAD_CALLEE = "60005400"
SLOAD_CALLEE_COST = 3 + 2100

# cost of the caller around the call: seven pushes
PUSHES = 5 * 3 + 3 + 3


def test_call_with_enough_gas(fun_info):
    code = call(OTHER, push(3000, 2)) + "00"
    out = run(code, fun_info, extra_code={OTHER: SLOAD_CALLEE})

    assert top(out) == 1
    assert used(out) == PUSHES + 2600 + SLOAD_CALLEE_COST

    [subcall] = out.context.subcalls()
    assert subcall.gas.left == amount(3000 - SLOAD_CALLEE_COST)


def test_call_without_enough_gas(fun_info):
    code = call(OTHER, push(2000, 2)) + "00"
    out = run(code, fun_info, extra_code={OTHER: SLOAD_CALLEE})

    # the callee runs out of gas: the call fails, and the gas given to it is spent
    assert top(out) == 0
    [subcall] = out.context.subcalls()
    assert isinstance(subcall.output.error, OutOfGasError)
    assert used(out) == PUSHES + 2600 + 2000


def test_reverted_call_gives_its_gas_back(fun_info):
    # callee: PUSH1 0; PUSH1 0; REVERT
    code = call(OTHER, push(3000, 2)) + "00"
    out = run(code, fun_info, extra_code={OTHER: "60006000fd"})

    assert top(out) == 0
    assert used(out) == PUSHES + 2600 + 6


def test_all_but_one_64th(fun_info):
    # CALL with all the gas (GAS as the gas argument)
    code = call(OTHER, "5a") + "00"
    out = run(code, fun_info, extra_code={OTHER: "00"})

    [subcall] = out.context.subcalls()
    before = LIMIT - (6 * 3 + 2) - 2600
    assert subcall.gas.left == amount(before - before // 64)
    assert used(out) == 6 * 3 + 2 + 2600


def test_stipend(fun_info):
    # CALL with value and no gas: the callee has the 2300 stipend
    code = call(OTHER, push(0), value=1) + "00"
    out = run(code, fun_info, extra_code={OTHER: "5a00"})

    assert top(out) == 1
    [subcall] = out.context.subcalls()
    assert subcall.gas.left == amount(2300 - 2)
    # the caller pays for the value, and gets the unused stipend
    assert used(out) == 7 * 3 + 2600 + 9000 - 2298


def test_stipend_is_not_enough_to_write(fun_info):
    # callee: PUSH1 1; PUSH1 0; SSTORE; STOP
    code = call(OTHER, push(0), value=1) + "00"
    out = run(code, fun_info, extra_code={OTHER: "600160005500"})

    assert top(out) == 0
    [subcall] = out.context.subcalls()
    assert isinstance(subcall.output.error, OutOfGasError)


def test_value_to_a_new_account(fun_info):
    code = call(OTHER, push(0), value=1) + "00"
    out = run(code, fun_info)

    assert top(out) == 1
    # cold access, value, new account; the stipend comes back
    assert used(out) == 7 * 3 + 2600 + 9000 + 25000 - 2300


def test_call_to_precompile(fun_info):
    # identity, with no input: 15 gas
    out = run(call(4, push(100)) + "00", fun_info)
    assert top(out) == 1
    assert used(out) == 7 * 3 + 100 + 15

    # not enough gas for the precompile: the call fails and its gas is spent
    out = run(call(4, push(14)) + "00", fun_info)
    assert top(out) == 0
    assert used(out) == 7 * 3 + 100 + 14


def test_precompile_costs(fun_info):
    # MODEXP with no input: its minimum, 500 from Osaka (EIP-7883)
    out = run(call(5, push(500, 2)) + "00", fun_info)
    assert top(out) == 1
    assert used(out) == 7 * 3 + 100 + 500

    # P256VERIFY (EIP-7951): 6900, and one less is not enough
    for gas, success in ((6900, 1), (6899, 0)):
        out = run(call(0x100, push(gas, 2)) + "00", fun_info, concrete_precompiles=True)
        assert top(out) == success
        assert used(out) == 7 * 3 + 100 + gas

    # BLS12-381 G1ADD (EIP-2537) with no input: 375, and it fails
    out = run(call(0x0B, push(1000, 2)) + "00", fun_info, concrete_precompiles=True)
    assert top(out) == 0
    assert used(out) == 7 * 3 + 100 + 1000


def test_bep736_precompile_costs(fun_info):
    # --chain-precompiles bsc-hooke: warm, and a fixed cost whatever the input (BEP-736)
    for to, cost in ((0x71, 9000), (0x72, 30000)):
        for gas, success in ((cost, 1), (cost - 1, 0)):
            code = call(to, push(gas, 2), opcode="fa") + "00"
            out = run(code, fun_info, chain_precompiles="bsc-hooke")
            assert top(out) == success
            assert used(out) == 6 * 3 + 100 + gas

    # --gas-params changes the cost
    code = call(0x71, push(12000, 2), opcode="fa") + "00"
    params = "mldsa65_verify=12000"
    out = run(code, fun_info, chain_precompiles="bsc-hooke", gas_params=params)
    assert top(out) == 1
    assert used(out) == 6 * 3 + 100 + 12000

    # without it, as on Ethereum: a cold account without code, which costs nothing
    out = run(call(0x71, push(9000, 2), opcode="fa") + "00", fun_info)
    assert top(out) == 1
    assert used(out) == 6 * 3 + 2600


def test_value_to_bep736_precompile(fun_info):
    # the precompile exists (EIP-161): the value does not create an account, and the
    # call gets the gas that it forwards, the stipend, and gives back what is left
    code = call(0x71, push(9000, 2), value=1) + "00"
    out = run(code, fun_info, chain_precompiles="bsc-hooke")
    assert top(out) == 1
    assert used(out) == 7 * 3 + 100 + 9000 + 9000 - (9000 + 2300 - 9000)

    # without --chain-precompiles: a new account, cold, and nothing to pay in the call
    out = run(code, fun_info)
    assert top(out) == 1
    assert used(out) == 7 * 3 + 2600 + 9000 + 25000 - 2300


def test_concrete_ecrecover(fun_info):
    words = (
        0x456E9AEA5E197A1F1AF7A3E85A3212FA4049A3BA34C2289B4C860FC0B0C64EF3,
        28,
        0x9242685BF161793CC25603C231BC2F568EB630EA16AA137D2664AC8038825608,
        0x4F8AE3BD7535248D0BD448298CC2E2071E56992D0774DC340C368AE950852ADA,
    )
    code = "".join(push(w, 32) + push(32 * i) + "52" for i, w in enumerate(words))
    # CALL(0xffff, 1, 0, 0, 0x80, 0x80, 0x20); MLOAD(0x80)
    code += "60206080608060006000600161fffff150" + "60805100"
    out = run(code, fun_info, concrete_precompiles=True)
    assert top(out) == 0x7156526FBD7A3C72969B54F64E42C10FBB768C8A

    # by default the signer is symbolic
    out = run(code, fun_info)
    assert not out.st.stack[-1].is_concrete


def test_callcode_without_the_balance(fun_info):
    # the balance is 100: the call is not made, and there is no path where it is
    code = call(OTHER, push(0), value=101, opcode="f2") + "00"
    out = run(code, fun_info, extra_code={OTHER: "00"})
    assert top(out) == 0

    out = run(call(OTHER, push(0), value=100, opcode="f2") + "00", fun_info)
    assert top(out) == 1


def test_delegated_account(fun_info):
    # OTHER delegates to DELEGATE (EIP-7702): a call to it runs the code of DELEGATE,
    # and pays for the access to both accounts
    designator = f"ef0100{DELEGATE:040x}"
    for delegate_code, success in (("00", 1), ("60006000fd", 0)):
        out = run(
            call(OTHER, push(100)) + "00",
            fun_info,
            extra_code={OTHER: designator, DELEGATE: delegate_code},
        )
        assert top(out) == success
        assert used(out) == 7 * 3 + 2600 + 2600 + (0 if success else 6)

    # the code runs as the account that delegates: ADDRESS is OTHER, or INVALID
    as_other = f"30{push(OTHER, 2)}14600957fe5b00"
    out = run(
        call(OTHER, push(100)) + "00",
        fun_info,
        extra_code={OTHER: designator, DELEGATE: as_other},
    )
    assert top(out) == 1

    # before Prague, the designator is code: it starts with an invalid opcode
    out = run(
        call(OTHER, push(100)) + "00",
        fun_info,
        "cancun",
        extra_code={OTHER: designator, DELEGATE: "00"},
    )
    assert top(out) == 0


def test_invalid_opcode_0xef(fun_info):
    # the callee halts on 0xEF: the call fails and its gas is spent
    out = run(call(OTHER, push(100)) + "00", fun_info, extra_code={OTHER: "ef"})
    assert top(out) == 0
    assert used(out) == 7 * 3 + 2600 + 100


def test_staticcall_and_delegatecall(fun_info):
    for opcode in ("fa", "f4"):
        code = call(OTHER, push(3000, 2), opcode=opcode) + "00"
        out = run(code, fun_info, extra_code={OTHER: "5a00"})
        assert top(out) == 1
        assert used(out) == 6 * 3 + 2600 + 2


def test_symbolic_gas_argument(fun_info):
    # CALL(gas = msg.value): the call succeeds iff the gas covers the callee
    code = call(OTHER, "34") + "00"
    results = set()
    for out in iter_run(code, fun_info, extra_code={OTHER: SLOAD_CALLEE}):
        results.add(top(out))
        if top(out) == 1:
            # the path of the success excludes the gas amounts that are too small
            assert holds(out, UGE(VALUE, SLOAD_CALLEE_COST))
            assert used(out) == 6 * 3 + 2 + 2600 + SLOAD_CALLEE_COST
        else:
            assert holds(out, ULT(VALUE, SLOAD_CALLEE_COST))
            [subcall] = out.context.subcalls()
            assert isinstance(subcall.output.error, OutOfGasError)

    assert results == {0, 1}


def test_one_out_of_gas_path_per_frame(fun_info):
    # a callee of 200 JUMPDESTs with msg.value gas: it may run out of gas at each of
    # them, which makes one path, not 200
    callee = "5b" * 200 + "00"
    outs = run_all(call(OTHER, "34") + "00", fun_info, extra_code={OTHER: callee})

    assert len(outs) == 2
    [enough] = [out for out in outs if top(out) == 1]
    [out_of_gas] = [out for out in outs if top(out) == 0]
    assert holds(enough, UGE(VALUE, 200))
    assert holds(out_of_gas, ULT(VALUE, 200))
    assert reachable(enough, 200) and reachable(out_of_gas, 199)


def test_out_of_gas_before_gas_comes_back(fun_info):
    # SSTORE(0, 1); SSTORE(0, 0) with msg.value gas: the state gas of the slot comes
    # back when it is cleared, but the frame must have had it, and more than the
    # sentry of the second SSTORE
    callee = "6001600055" + "6000600055" + "00"
    outs = run_all(
        call(OTHER, "34") + "00", fun_info, "amsterdam", extra_code={OTHER: callee}
    )
    least = 2 * 3 + (2100 + 10000) + STATE_SET + 2 * 3 + 2300 + 1

    [enough] = [out for out in outs if top(out) == 1]
    [out_of_gas] = [out for out in outs if top(out) == 0]
    assert holds(enough, UGE(VALUE, least))
    assert holds(out_of_gas, ULT(VALUE, least))
    assert reachable(enough, least) and reachable(out_of_gas, least - 1)


def test_create(fun_info):
    # CREATE with empty initcode
    out = run("600060006000f000", fun_info)
    assert top(out) != 0
    assert used(out) == 3 * 3 + 32000


def test_created_account_is_warm(fun_info):
    # CREATE with empty initcode, then CALL(0, new account, 0, 0, 0, 0, 0)
    code = "600060006000f0" + "6000600060006000600085" + "6000f1" + "00"
    out = run(code, fun_info)
    assert top(out) == 1
    assert used(out) == 3 * 3 + 32000 + 7 * 3 + 100


def test_create_pays_for_the_code(fun_info):
    # initcode: PUSH1 0x20; PUSH1 0; RETURN (32 zero bytes of code)
    initcode = "60206000f3"
    code = f"64{initcode}600052" + "6005601b6000f0" + "00"
    out = run(code, fun_info)

    assert top(out) != 0
    creation = 3 + 3 + 3 + 3 + 3 * 3 + 32000 + 2  # MSTORE, CREATE, one word of initcode
    assert used(out) == creation + (3 + 3 + 3) + 200 * 32


#
# Amsterdam: EIP-8038 and EIP-8037
#

BIG_LIMIT = 2**24 + 300_000  # 300000 gas in the state gas reservoir


def test_amsterdam_access_costs(fun_info):
    out = run(f"{push(OTHER, 2)}3100", fun_info, "amsterdam")
    assert used(out) == 3 + 3000

    # EXTCODESIZE pays an additional warm access
    out = run(f"{push(OTHER, 2)}3b00", fun_info, "amsterdam")
    assert used(out) == 3 + 3000 + 100


def test_reservoir(fun_info):
    out = run("00", fun_info, "amsterdam", tx_gas_limit=BIG_LIMIT)
    meter = out.context.gas
    assert meter.left == amount(2**24)
    assert meter.reservoir == amount(300_000)

    # no reservoir before Amsterdam, or under the limit
    out = run("00", fun_info, "osaka", tx_gas_limit=BIG_LIMIT)
    assert out.context.gas.left == amount(BIG_LIMIT)
    assert out.context.gas.reservoir == amount(0)

    out = run("00", fun_info, "amsterdam")
    assert out.context.gas.left == amount(LIMIT)
    assert out.context.gas.reservoir == amount(0)


def test_new_slot_is_paid_from_the_reservoir(fun_info):
    out = run("600160005500", fun_info, "amsterdam", tx_gas_limit=BIG_LIMIT)

    meter = out.context.gas
    assert meter.left == amount(2**24 - 6 - 2100 - 10000)
    assert meter.reservoir == amount(300_000 - STATE_SET)
    assert meter.state_from_left == amount(0)


def test_new_slot_is_paid_from_the_gas_left_without_reservoir(fun_info):
    out = run("600160005500", fun_info, "amsterdam")

    meter = out.context.gas
    assert meter.left == amount(LIMIT - 6 - 2100 - 10000 - STATE_SET)
    assert meter.state_from_left == amount(STATE_SET)


def test_gasleft_can_increase(fun_info):
    # SSTORE(0, 1); GAS; SSTORE(0, 0); GAS: clearing the slot gives the state gas back
    out = run("60016000555a60006000555a00", fun_info, "amsterdam")

    first, second = (int_of(x) for x in out.st.stack)
    assert first == LIMIT - 6 - 12100 - STATE_SET - 2
    assert second == first - 6 - 100 + STATE_SET - 2
    assert second > first
    assert out.context.gas.state_from_left == amount(0)

    # not before Amsterdam
    out = run("60016000555a60006000555a00", fun_info, "osaka")
    first, second = (int_of(x) for x in out.st.stack)
    assert second < first


def test_gas_does_not_see_the_reservoir(fun_info):
    out = run("5a00", fun_info, "amsterdam", tx_gas_limit=BIG_LIMIT)
    assert top(out) == 2**24 - 2


WRITER = "600160005500"  # PUSH1 1; PUSH1 0; SSTORE; STOP
WRITER_COST = 6 + 2100 + 10000


def test_reservoir_is_passed_whole_to_the_callee(fun_info):
    # the callee gets 20000 gas: enough to execute, not to pay the state gas
    code = call(OTHER, push(20000, 2)) + "00"

    # with a reservoir, the state gas of the callee is paid from it
    out = run(
        code, fun_info, "amsterdam", extra_code={OTHER: WRITER}, tx_gas_limit=BIG_LIMIT
    )
    assert top(out) == 1
    assert out.context.gas.reservoir == amount(300_000 - STATE_SET)
    assert used(out, 2**24) == PUSHES + 3000 + WRITER_COST

    # without it, the callee runs out of gas
    out = run(code, fun_info, "amsterdam", extra_code={OTHER: WRITER})
    assert top(out) == 0
    [subcall] = out.context.subcalls()
    assert isinstance(subcall.output.error, OutOfGasError)
    assert used(out) == PUSHES + 3000 + 20000


def test_state_gas_of_a_reverted_callee_comes_back(fun_info):
    # callee: SSTORE(0, 1); REVERT
    callee = "600160005560006000fd"
    code = call(OTHER, push(20000, 2)) + "00"
    out = run(
        code, fun_info, "amsterdam", extra_code={OTHER: callee}, tx_gas_limit=BIG_LIMIT
    )

    assert top(out) == 0
    assert out.context.gas.reservoir == amount(300_000)
    assert used(out, 2**24) == PUSHES + 3000 + WRITER_COST + 6


def test_state_gas_paid_by_the_callee_from_its_gas(fun_info):
    # no reservoir, and enough gas for the callee to pay the state gas itself
    code = call(OTHER, push(200_000, 3)) + "00"
    out = run(code, fun_info, "amsterdam", extra_code={OTHER: WRITER})

    assert top(out) == 1
    meter = out.context.gas
    assert used(out) == PUSHES + 3000 + WRITER_COST + STATE_SET
    # the caller now owes it, if the slot is cleared later in the transaction
    assert meter.state_from_left == amount(STATE_SET)


def test_amsterdam_create(fun_info):
    out = run("600060006000f000", fun_info, "amsterdam", tx_gas_limit=BIG_LIMIT)
    assert top(out) != 0
    assert used(out, 2**24) == 3 * 3 + 12000
    assert out.context.gas.reservoir == amount(300_000 - STATE_ACCOUNT)


def test_amsterdam_value_to_a_new_account(fun_info):
    code = call(OTHER, push(0), value=1) + "00"
    out = run(code, fun_info, "amsterdam", tx_gas_limit=BIG_LIMIT)

    assert top(out) == 1
    assert used(out, 2**24) == 7 * 3 + 3000 + 11300 - 2300
    assert out.context.gas.reservoir == amount(300_000 - STATE_ACCOUNT)


def test_no_state_gas_with_a_zero_cost_per_state_byte(fun_info):
    out = run("600160005500", fun_info, "amsterdam", gas_params="cost_per_state_byte=0")
    assert used(out) == 6 + 2100 + 10000


def test_amsterdam_create_pays_for_the_code(fun_info):
    # initcode: PUSH1 0x20; PUSH1 0; RETURN (32 zero bytes of code)
    initcode = "60206000f3"
    code = f"64{initcode}600052" + "6005601b6000f0" + "00"
    out = run(code, fun_info, "amsterdam", tx_gas_limit=BIG_LIMIT)

    assert top(out) != 0
    creation = 3 + 3 + 3 + 3 + 3 * 3 + 12000 + 2
    # hashing the code is execution gas, storing it is state gas
    assert used(out, 2**24) == creation + (3 + 3 + 3) + 6
    assert out.context.gas.reservoir == amount(300_000 - STATE_ACCOUNT - 1530 * 32)


def test_failed_creation_gives_the_state_gas_back(fun_info):
    # initcode: PUSH1 0; PUSH1 0; REVERT
    initcode = "60006000fd"
    code = f"64{initcode}600052" + "6005601b6000f0" + "00"
    out = run(code, fun_info, "amsterdam", tx_gas_limit=BIG_LIMIT)

    assert top(out) == 0
    assert out.context.gas.reservoir == amount(300_000)


def test_branches_keep_their_own_gas(fun_info):
    # JUMPI on a symbolic condition: one more JUMPDEST on the taken branch
    #   CALLVALUE; PUSH1 6; JUMPI; STOP; INVALID; JUMPDEST; JUMPDEST; STOP
    lefts = set()
    for out in iter_run("3460065700fe5b5b00", fun_info):
        assert out.context.output.error is None
        lefts.add(used(out))
    assert lefts == {2 + 3 + 10, 2 + 3 + 10 + 1 + 1}


def test_gas_of_each_transaction(fun_info):
    # the meter of a frame is not shared between the paths that branch from it
    [first] = run_all("5a00", fun_info)
    [second] = run_all("5a5a00", fun_info)
    assert used(first) == 2
    assert used(second) == 4


#
# Amsterdam: CREATE2 in a frame with a bounded gas, and to an address that exists
#

FACTORY = OTHER
SALT = 0x42
CODE_SIZE = 45  # the size of an EIP-1167 clone

# initcode: SSTORE(0, 1), an initialization; RETURN of CODE_SIZE zero bytes
INIT_AND_DEPLOY = "6001600055" + push(CODE_SIZE) + "6000f3"
# initcode: RETURN of CODE_SIZE zero bytes
DEPLOY = push(CODE_SIZE) + "6000f3"


def create2(initcode: str) -> str:
    """the initcode at the end of word 0, then CREATE2(0, 32 - n, n, SALT)"""
    n = len(initcode) // 2
    return (
        f"{0x5F + n:02x}{initcode}600052"
        + push(SALT)
        + push(n)
        + push(32 - n)
        + "6000f5"
    )


def factory(initcode: str) -> str:
    """CREATE2, then returns the address of the new account (0 if it failed)"""
    return create2(initcode) + "600052" + "60206000f3"


def predict(initcode: str) -> str:
    """keccak256(0xff ++ FACTORY ++ SALT ++ keccak256(initcode)), on the stack"""
    n = len(initcode) // 2
    code = f"{0x5F + n:02x}{initcode}600052" + push(n) + push(32 - n) + "20"
    code += "607552"  # MSTORE(0x75, keccak256(initcode))
    code += push(FACTORY, 2) + "603552"  # FACTORY at 0x41
    code += "60ff604053"  # MSTORE8(0x40, 0xff)
    code += push(SALT) + "605552"  # SALT at 0x55
    return code + "6055" + "6040" + "20"  # keccak256 of the 85 bytes at 0x40


def relayer(gas: str, fund: str = "") -> str:
    """
    Calls FACTORY with the gas pushed by `gas`, then pushes the success of the call
    and the address that FACTORY returned. `fund` runs first.
    """
    return (
        fund
        + "6000600052"  # MSTORE(0, 0)
        + "6020600060006000"  # out: 0, 32; in: 0, 0
        + push(0)
        + push(FACTORY, 2)
        + gas
        + "f1"
        + "600051"  # MLOAD(0)
        + "00"
    )


def deployed(out) -> bool:
    success, address = out.st.stack[-2:]
    return int_of(success) == 1 and int_of(address) != 0


@pytest.mark.parametrize(
    "evm_version, tx_gas_limit, expected",
    [
        ("osaka", LIMIT, True),
        # the state gas comes out of the 200000 gas given to the factory
        ("amsterdam", LIMIT, False),
        # the reservoir is given whole to the factory, and pays the state gas
        ("amsterdam", 2**24 + LIMIT, True),
    ],
)
def test_create2_with_a_bounded_gas(evm_version, tx_gas_limit, expected, fun_info):
    code = relayer(push(200_000, 3))
    out = run(
        code,
        fun_info,
        evm_version,
        extra_code={FACTORY: factory(INIT_AND_DEPLOY)},
        tx_gas_limit=tx_gas_limit,
    )
    assert deployed(out) == expected


def test_create2_least_gas(fun_info):
    # the factory is given msg.value gas, without a reservoir
    outs = run_all(
        relayer("34"),
        fun_info,
        "amsterdam",
        extra_code={FACTORY: factory(INIT_AND_DEPLOY)},
    )

    # the factory, up to CREATE2: 6 pushes and an MSTORE of the first word, then
    # CREATE2 with one word of initcode, and the new account
    before = 6 * 3 + 3 + 3 + 12000 + 2 + 6 + STATE_ACCOUNT
    # the frame of the creation: 4 pushes, a cold SSTORE of a new slot, a RETURN that
    # touches 2 words of memory, and the deposit of the code
    frame = 4 * 3 + 2100 + 10000 + STATE_SET + 6 + 6 * 2 + 1530 * CODE_SIZE
    # the frame gets all but one 64th of what the factory has left
    rest = next(n for n in range(frame, 2 * frame) if n - n // 64 >= frame)
    least = before + rest

    deploys = [out for out in outs if deployed(out)]
    assert deploys
    for out in deploys:
        assert holds(out, UGE(VALUE, BitVecVal(least, 256)))

    # with exactly that much gas, the factory deploys
    solver = Solver()
    solver.add(*deploys[0].path.conditions)
    solver.add(least == VALUE)
    assert solver.check() != unsat


@pytest.mark.parametrize("funded", [False, True])
def test_create2_to_a_funded_address(funded, fun_info):
    # the relayer sends 1 wei to the address of the clone before the factory deploys
    # it with 200000 gas: the account then exists, and only its code is paid
    fund = predict(DEPLOY) + "6000600060006000" + push(1) + "85" + push(0) + "f15050"
    code = relayer(push(200_000, 3), fund if funded else "")
    out = run(code, fun_info, "amsterdam", extra_code={FACTORY: factory(DEPLOY)})
    assert deployed(out) == funded


def test_create2_to_a_funded_address_pays_its_code(fun_info):
    fund = predict(DEPLOY) + "6000600060006000" + push(1) + "85" + push(0) + "f15050"
    code = relayer(push(5_000_000, 3), fund)
    out = run(
        code,
        fun_info,
        "amsterdam",
        extra_code={FACTORY: factory(DEPLOY)},
        tx_gas_limit=BIG_LIMIT,
    )
    assert deployed(out)
    # the transfer of 1 wei creates the account, the creation only pays the code
    assert out.context.gas.reservoir == amount(
        300_000 - STATE_ACCOUNT - 1530 * CODE_SIZE
    )


def test_create_without_enough_balance_pays_no_account(fun_info):
    # CREATE(200, 0, 0) with a balance of 100
    outs = run_all("6000600060c8f000", fun_info, "amsterdam", tx_gas_limit=BIG_LIMIT)
    [out] = [out for out in outs if out.context.output.error is None]
    assert top(out) == 0
    assert used(out, 2**24) == 3 * 3 + 12000
    assert out.context.gas.reservoir == amount(300_000)


def test_create2_collision(fun_info):
    # the same CREATE2 twice: the second collides with the account of the first
    code = create2("60016000f3") + "50" + create2("60016000f3") + "00"
    out = run(code, fun_info, "amsterdam", tx_gas_limit=BIG_LIMIT)

    assert top(out) == 0
    # the account and its byte of code are paid once
    assert out.context.gas.reservoir == amount(300_000 - STATE_ACCOUNT - 1530)
    # the gas set aside for the second creation is spent
    assert out.context.gas.left.term < 2**24 // 64


def test_create2_code_deposit_out_of_gas(fun_info):
    # the factory is given msg.value gas: with one gas less than what the creation
    # needs, the initcode runs, the frame cannot pay for its code, and CREATE2 fails
    outs = run_all(
        relayer("34"), fun_info, "amsterdam", extra_code={FACTORY: factory(DEPLOY)}
    )

    before = 6 * 3 + 3 + 3 + 12000 + 2 + 6 + STATE_ACCOUNT
    # the frame of the creation: 2 pushes, a RETURN that touches 2 words of memory,
    # and the deposit of the code
    initcode_gas = 2 * 3 + 6
    frame = initcode_gas + 6 * 2 + 1530 * CODE_SIZE
    rest = next(n for n in range(frame, 2 * frame) if n - n // 64 >= frame)
    least = before + rest

    def deposit_failed(out) -> bool:
        if out.context.output.error is not None:
            return False
        [call_to_factory] = out.context.subcalls()
        if call_to_factory.output.error is not None:
            return False
        creations = list(call_to_factory.subcalls())
        return (
            bool(creations) and str(creations[-1].output.error) == "gas: code deposit"
        )

    [deploys] = [out for out in outs if deployed(out)]
    assert holds(deploys, UGE(VALUE, BitVecVal(least, 256)))
    assert reachable(deploys, least)

    [fails] = [out for out in outs if deposit_failed(out)]
    # the factory goes on with the 64th that it kept, and returns the zero address
    success, address = fails.st.stack[-2:]
    assert int_of(success) == 1 and int_of(address) == 0
    assert reachable(fails, least - 1)
    assert not reachable(fails, least)
    # the initcode itself had enough gas
    assert holds(fails, UGE(VALUE, BitVecVal(before + initcode_gas, 256)))
    # the state gas of the account came back with the failure
    assert fails.context.gas.state_from_left == NO_GAS


@pytest.mark.parametrize(
    "code",
    [
        "600060006000f000",  # CREATE
        call(OTHER, push(0), value=1) + "00",  # CALL with value
        push(OTHER, 2) + "ff",  # SELFDESTRUCT
    ],
)
def test_account_without_balance(code, fun_info):
    # no balance was ever written: reading one gives a constant, not a term
    outs = run_all(code, fun_info, "amsterdam", balance=EMPTY_BALANCE)
    assert outs
    for out in outs:
        assert not out.context.is_stuck()


@pytest.mark.parametrize(
    "name, expected",
    [("check_x", 1000), ("setUp", 2000), ("setUpSymbolic", 2000), (None, 2000)],
)
def test_setup_gas_limit(name, expected):
    # setUp() and the deployment of the test contract (no name) have their own gas
    args = default_config().with_overrides(
        ConfigSource.command_line,
        gas_model="metered",
        tx_gas_limit=1000,
        setup_gas_limit=2000,
    )
    fun_info = (
        FunctionInfo("T", name, f"{name}()", "00000000") if name else FunctionInfo()
    )
    assert SEVM(args, fun_info).gas.tx_gas_limit == expected


#
# found by the state tests of execution-specs (benchmarks/statetests)
#


def test_jump_to_the_start_of_the_code(fun_info):
    # JUMPDEST; GAS; PUSH2 5000; LT; PUSH1 0; JUMPI; STOP: loops while gas > 5000
    out = run("5b5a611388106000570000", fun_info, tx_gas_limit=10_000)
    # the last reading is at most 5000, less than a turn (22 gas) under it; the
    # instructions after it take 19
    assert 5000 + 19 <= used(out, 10_000) < 5000 + 19 + 22


def test_stipend_comes_back_without_enough_balance(fun_info):
    # CALL(0, OTHER, 200) with a balance of 100: the call is not made
    code = call(OTHER, push(0), value=200) + "00"
    [out] = [out for out in run_all(code, fun_info) if top(out) == 0]
    # the access, the value and the new account are paid; the stipend is not kept
    assert used(out) == 7 * 3 + 2600 + 9000 + 25000 - 2300


def test_create2_with_empty_initcode(fun_info):
    out = run("6000600060006000f500", fun_info)
    assert top(out) != 0


def test_code_that_starts_with_0xef_is_rejected(fun_info):
    # initcode: MSTORE8(0, 0xEF); RETURN(0, 1)
    initcode = "60ef60005360016000f3"
    out = run(create2(initcode) + "00", fun_info)
    assert top(out) == 0
    # the creation halts: it keeps none of the gas that it was given
    [creation] = out.context.subcalls()
    assert str(type(creation.output.error).__name__) == "InvalidContractPrefix"

    # before London, the code is stored
    out = run(create2(initcode) + "00", fun_info, "berlin")
    assert top(out) != 0


def test_failed_creation_leaves_no_nonce(fun_info):
    # the initcode reverts: the account is not created, and can be created later
    out = run(create2("60006000fd") + "00", fun_info)
    assert top(out) == 0
    [creation] = out.context.subcalls()
    assert out.nonce_of(creation.message.target) == 0


def test_stack_limit(fun_info):
    # 1024 words fit on the stack, not one more
    out = run("6000" * 1024 + "00", fun_info)
    assert out.context.output.error is None

    out = run("6000" * 1025 + "00", fun_info)
    assert isinstance(out.context.output.error, StackOverflowError)

    # DUP1 on a full stack
    out = run("6000" * 1024 + "8000", fun_info)
    assert isinstance(out.context.output.error, StackOverflowError)


@pytest.mark.parametrize(
    "evm_version, limit", [("osaka", 2 * 0x6000), ("amsterdam", 2 * 0x10000)]
)
def test_initcode_size_limit(evm_version, limit, fun_info):
    def create(size: int):
        # CREATE(0, 0, size): the initcode is zeros, a STOP
        code = push(size, 3) + "60006000f000"
        return run(code, fun_info, evm_version, tx_gas_limit=2**24 + 10**6)

    assert top(create(limit)) != 0
    # over the limit, the frame of the creator halts (EIP-3860)
    assert isinstance(create(limit + 1).context.output.error, OutOfGasError)


def test_code_size_limit(fun_info):
    def create(size: int, **options):
        # initcode: RETURN(0, size)
        initcode = push(size, 2) + "6000f3"
        return run(create2(initcode) + "00", fun_info, tx_gas_limit=10**7, **options)

    assert top(create(0x6000)) != 0
    # code over the limit is not stored: the creation fails (EIP-170)
    out = create(0x6001)
    assert top(out) == 0
    [creation] = out.context.subcalls()
    assert isinstance(creation.output.error, OutOfGasError)

    # --code-size-limit
    assert top(create(0x6001, code_size_limit=0x7000)) != 0
    assert top(create(0x7001, code_size_limit=0x7000)) == 0


def test_code_size_limit_of_amsterdam(fun_info):
    # 64 KiB from Amsterdam (EIP-7954); the reservoir pays for the code
    def create(size: int):
        initcode = push(size, 3) + "6000f3"
        code = create2(initcode) + "00"
        return run(code, fun_info, "amsterdam", tx_gas_limit=2**24 + 2 * 10**8)

    assert top(create(0x10000)) != 0
    assert top(create(0x10001)) == 0


def test_creator_nonce_at_its_maximum(fun_info):
    # the creation is not made: nothing is set aside for it, and the nonce stays
    out = run("600060006000f000", fun_info, nonce=2**64 - 1)
    assert top(out) == 0
    assert used(out) == 3 * 3 + 32000
    assert out.nonce_of(addr(THIS)) == 2**64 - 1

    out = run("600060006000f000", fun_info, nonce=2**64 - 2)
    assert top(out) != 0
    assert out.nonce_of(addr(THIS)) == 2**64 - 1


def test_creation_without_enough_balance_keeps_the_nonce(fun_info):
    # CREATE(200, 0, 0) with a balance of 100
    outs = run_all("6000600060c8f000", fun_info, nonce=7)
    [out] = [out for out in outs if out.context.output.error is None]
    assert top(out) == 0
    assert out.nonce_of(addr(THIS)) == 7
