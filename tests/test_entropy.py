import dataclasses
import json
import math

import pytest
from z3 import ULE, ULT, BitVec, Extract, Or, Solver, sat

from dolmos.__main__ import _main
from dolmos.config import (
    ConfigSource,
    ParseCSVEntropyInputs,
    arg_parser,
    default_config,
)
from dolmos.entropy import (
    CALLABLE,
    NOT_CALLABLE,
    EntropyMeter,
    InputVar,
    StateEntropy,
    entropy_key,
    log2_sum_exp2,
    render_value,
    split,
    splittable,
    value_bits,
)

#
# the measure
#


def mk_meter(**overrides) -> EntropyMeter:
    args = default_config().with_overrides(ConfigSource.command_line, **overrides)
    return EntropyMeter(args)


def mk_input(name: str, typ: str = "uint256", kind: str = "args") -> InputVar:
    term = BitVec(name, 160 if kind == "sender" else 256)
    lo, hi = value_bits(typ, term.size())
    return InputVar(name, kind, typ, term, lo, hi)


def free_bits(constraints, inputs) -> tuple[list[int], int]:
    meter = mk_meter()
    solver = Solver()
    solver.add(*constraints)
    status, values = meter.check(solver, [], [i.term for i in inputs])
    assert status == sat
    fixed, unresolved = meter.backbone(solver, inputs, [v.as_long() for v in values])
    free = [i.width - mask.bit_count() for i, mask in zip(inputs, fixed, strict=True)]
    return free, unresolved


@pytest.mark.parametrize(
    "typ, size, expected",
    [
        ("uint256", 256, (0, 255)),
        ("uint", 256, (0, 255)),
        ("uint8", 256, (0, 7)),
        ("int16", 256, (0, 15)),
        ("address", 256, (0, 159)),
        ("bool", 256, (0, 0)),
        ("bytes4", 256, (224, 255)),
        ("bytes32", 256, (0, 255)),
        ("bytes", 2048, (0, 2047)),
        ("length", 256, (0, 255)),
    ],
)
def test_value_bits(typ, size, expected):
    assert value_bits(typ, size) == expected


def test_free_bits_bound():
    x = mk_input("x")
    assert free_bits([ULT(x.term, 100)], [x]) == ([7], 0)


def test_free_bits_unconstrained_and_fixed():
    x, y = mk_input("x"), mk_input("y")
    assert free_bits([y.term == 42], [x, y]) == ([256, 0], 0)


def test_free_bits_only_value_bits():
    # an ABI-validated uint8: the padding bits are not counted
    x = mk_input("x", "uint8")
    assert free_bits([ULE(x.term, 255)], [x]) == ([8], 0)

    # bytes4: the value is in the high bits
    b = mk_input("b", "bytes4")
    assert free_bits([Extract(255, 248, b.term) == 0xAB], [b]) == ([24], 0)


def test_free_bits_union_of_paths():
    # x == 3 (0b011) or x == 5 (0b101): bit 0 is fixed, bits 1 and 2 are free
    x = mk_input("x")
    assert free_bits([Or(x.term == 3, x.term == 5)], [x]) == ([2], 0)


def test_free_bits_parity():
    x = mk_input("x")
    assert free_bits([Extract(0, 0, x.term) == 0], [x]) == ([255], 0)


def test_free_bits_ignore_correlations():
    # an upper bound: x == y counts the bits of both
    x, y = mk_input("x"), mk_input("y")
    assert free_bits([x.term == y.term], [x, y]) == ([256, 256], 0)


def test_free_bits_sender():
    sender = mk_input("sender", "address", "sender")
    assert free_bits([sender.term == 0x1234], [sender]) == ([0], 0)


def test_log2_sum_exp2():
    assert log2_sum_exp2([]) is None
    assert log2_sum_exp2([0]) == 0
    assert log2_sum_exp2([3, 3]) == 4
    assert math.isclose(log2_sum_exp2([10, 0]), math.log2(1025))
    # no overflow for large exponents
    assert math.isclose(log2_sum_exp2([2000, 2000]), 2001)


def mk_state(callable: int, free_bits: int, depth: int = 1) -> StateEntropy:
    bits = [free_bits] if callable else []
    return StateEntropy(
        depth=depth,
        sequence=[],
        callable=callable,
        targets=3,
        free_bits=free_bits,
        total_entropy=log2_sum_exp2(bits),
    )


def test_entropy_key():
    deadlock = mk_state(0, 0)
    narrow = mk_state(1, 300)
    wide = mk_state(2, 10, depth=0)

    # lex: fewer callable functions first, whatever their domains
    assert sorted([wide, narrow, deadlock], key=lambda s: entropy_key(s, "lex")) == [
        deadlock,
        narrow,
        wide,
    ]

    # total: log2(sum of 2^free bits)
    ordered = sorted([narrow, wide, deadlock], key=lambda s: entropy_key(s, "total"))
    assert ordered == [deadlock, wide, narrow]

    # ties: the shortest sequence first
    assert entropy_key(mk_state(1, 5, depth=0), "lex") < entropy_key(
        mk_state(1, 5, depth=2), "lex"
    )


def test_split():
    assert not splittable([(0, 0b1)])
    assert splittable([(0, 0b11)])
    assert splittable([(0, 0b1), (1, 0b1)])
    assert split([(0, 0b1), (1, 0b10), (2, 0b100)]) == [
        [(0, 0b1)],
        [(1, 0b10), (2, 0b100)],
    ]
    assert split([(0, 0b11110000)]) == [[(0, 0b00110000)], [(0, 0b11000000)]]


def test_render_value():
    assert render_value(mk_input("x", "int8"), 0xFF, None) == "-1"
    assert render_value(mk_input("b", "bool"), 1, None) == "true"
    assert render_value(mk_input("a", "address"), 0xBEEF, None) == "0xbeef"
    assert render_value(mk_input("x"), 42, None) == "42"
    assert render_value(mk_input("x"), 2**255, None) == hex(2**255)

    content = InputVar("s", "args", "string", BitVec("s", 256), 0, 255)
    value = int.from_bytes(b"hi".ljust(32, b"\0"), "big")
    assert render_value(content, value, 2) == "'hi'"


#
# options
#


def test_parse_entropy_inputs():
    assert ParseCSVEntropyInputs.parse("args,sender,value") == (
        "args",
        "sender",
        "value",
    )
    assert ParseCSVEntropyInputs.parse(" args , args ") == ("args",)
    assert ParseCSVEntropyInputs.parse("") == ()
    assert ParseCSVEntropyInputs.unparse(("args", "value")) == "args,value"
    with pytest.raises(ValueError):
        ParseCSVEntropyInputs.parse("args,calldata")


def test_entropy_options_defaults():
    config = default_config()
    assert config.entropy_search is False
    assert config.entropy_depth is None
    assert config.entropy_concrete is True
    assert config.entropy_objective == "lex"
    assert config.entropy_inputs == ("args", "sender", "value")
    assert config.entropy_solver_timeout == 5


def test_entropy_options_command_line():
    args = arg_parser().parse_args(
        [
            "--entropy-search",
            "--entropy-depth",
            "3",
            "--no-entropy-concrete",
            "--entropy-inputs",
            "args",
            "--entropy-objective",
            "total",
            "--entropy-solver-timeout",
            "200ms",
        ]
    )
    config = default_config().with_overrides(ConfigSource.command_line, **vars(args))
    assert config.entropy_search is True
    assert config.entropy_depth == 3
    assert config.entropy_concrete is False
    assert config.entropy_inputs == ("args",)
    assert config.entropy_objective == "total"
    assert config.entropy_solver_timeout == 0.2


#
# end to end, on tests/entropy/test/Entropy.t.sol
#


def run_entropy(contract: str, dolmos_options: str, *options: str):
    result = _main(
        ["--root", "tests/entropy", "--contract", contract, "--entropy-search"]
        + list(options)
        + dolmos_options.split()
    )
    assert result.exitcode == 0
    assert result.test_results == {}
    [report] = result.entropy_results.values()
    return report


def functions_by_name(state: StateEntropy) -> dict:
    return {f.function: f for f in state.functions}


def test_entropy_lock(dolmos_options):
    report = run_entropy("LockEntropyTest", dolmos_options, "--entropy-depth", "2")
    best = report.best[0]

    # lock() by the owner: nothing is callable afterwards
    assert (best.depth, best.callable, best.targets) == (1, 0, 3)
    assert [s.rpartition("::")[2] for s in best.sequence] == ["lock()"]
    assert "msg.sender=0x1234" in best.witness[0]

    # in the setUp state, everything is callable; lock() only by the owner
    setup = report.per_depth[0]
    assert setup.callable == 3
    lock = functions_by_name(setup)["lock()"]
    assert lock.status == CALLABLE
    assert {i.name: i.fixed_value for i in lock.inputs}["msg.sender"] == "0x1234"


def test_entropy_gate_concrete(dolmos_options):
    report = run_entropy("GateEntropyTest", dolmos_options, "--entropy-depth", "1")
    best = report.best[0]

    # setCap(0): setCap() itself is not callable anymore
    assert (best.depth, best.callable) == (1, 0)
    assert best.concrete
    assert "setCap(c=0)" in best.witness[0]


def test_entropy_gate_view(dolmos_options):
    report = run_entropy(
        "GateEntropyTest", dolmos_options, "--entropy-depth", "1", "--entropy-view"
    )
    best = report.best[0]

    # with the view functions: only the getter cap() is left after setCap(0)
    functions = functions_by_name(best)
    assert functions["enter(uint256)"].status == NOT_CALLABLE
    assert functions["enter(uint256)"].view
    assert functions["setCap(uint256)"].status == NOT_CALLABLE
    assert functions["cap()"].status == CALLABLE
    assert best.callable == 1


def test_entropy_gate_symbolic(dolmos_options):
    # the union of the concrete states after setCap(c): setCap() is callable in some
    report = run_entropy(
        "GateEntropyTest",
        dolmos_options,
        "--entropy-depth",
        "1",
        "--no-entropy-concrete",
    )
    assert not report.concrete
    assert all(state.callable == 1 for state in report.best)


def test_entropy_narrow(dolmos_options):
    report = run_entropy("NarrowEntropyTest", dolmos_options, "--entropy-depth", "1")
    best = report.best[0]

    # setCap(1): setCap() is not callable, enter() only takes x = 0
    assert (best.depth, best.callable) == (1, 1)
    assert "setCap(c=1)" in best.witness[0]
    enter = functions_by_name(best)["enter(uint256)"]
    inputs = {i.name: i for i in enter.inputs}
    assert inputs["x"].fixed_value == "0x0"
    assert inputs["msg.value"].fixed_value == "0x0"
    assert inputs["msg.sender"].free_bits == 160
    assert best.free_bits == enter.free_bits == 160


def test_entropy_auction(dolmos_options):
    report = run_entropy("AuctionEntropyTest", dolmos_options, "--entropy-depth", "1")

    # time passes after setUp: withdraw() is callable in the setUp state
    setup = report.per_depth[0]
    assert setup.callable == 2

    # a bid of 2^256-1 before the deadline: bid() is not callable anymore
    best = report.best[0]
    assert (best.depth, best.callable) == (1, 1)
    functions = functions_by_name(best)
    assert functions["bid(uint256)"].status == NOT_CALLABLE
    assert functions["withdraw()"].status == CALLABLE
    assert f"amount={hex(2**256 - 1)}" in best.witness[0]


def test_entropy_call_failure(dolmos_options):
    # without --call-failure, the call of poke() to the callee always succeeds
    report = run_entropy("FragileEntropyTest", dolmos_options, "--entropy-depth", "1")
    assert report.best[0].callable == 2

    # with it, the call fails once: poke() is not callable anymore, and the witness
    # shows the call made to fail
    report = run_entropy(
        "FragileEntropyTest",
        dolmos_options,
        "--entropy-depth",
        "1",
        "--call-failure",
        "all",
    )
    best = report.best[0]
    assert (best.depth, best.callable) == (1, 1)
    functions = functions_by_name(best)
    assert functions["poke()"].status == NOT_CALLABLE
    assert functions["ping()"].status == CALLABLE
    [step] = best.witness
    assert "Fragile@" in step and "::poke()" in step
    assert "[the call at Fragile pc " in step and step.endswith(" fails]")


def test_entropy_objective_callable(dolmos_options):
    report = run_entropy(
        "LockEntropyTest",
        dolmos_options,
        "--entropy-depth",
        "1",
        "--entropy-objective",
        "callable",
    )
    assert report.best[0].callable == 0
    # the input domains are not measured
    setup = report.per_depth[0]
    assert setup.free_bits is None
    assert math.isclose(setup.total_entropy, math.log2(3))


def test_entropy_beam(dolmos_options):
    report = run_entropy(
        "LockEntropyTest",
        dolmos_options,
        "--entropy-depth",
        "3",
        "--entropy-beam",
        "1",
        "--entropy-top",
        "1",
    )
    assert len(report.best) == 1
    assert report.best[0].callable == 0
    # one state extended per depth: the deadlock, which has no successors
    assert report.states <= 1 + 3


def test_entropy_json(dolmos_options, tmp_path):
    json_path = tmp_path / "entropy.json"
    run_entropy(
        "GateEntropyTest",
        dolmos_options,
        "--entropy-depth",
        "1",
        "--json-output",
        str(json_path),
    )
    with open(json_path) as f:
        output = json.load(f)
    [report] = output["entropy_results"].values()
    assert report["best"][0]["callable"] == 0
    assert report["best"][0]["witness"]


def test_entropy_no_harness(dolmos_options):
    # Gate has no setUp: it is a target, not a test contract
    result = _main(
        ["--root", "tests/entropy", "--contract", "Gate", "--entropy-search"]
        + dolmos_options.split()
    )
    assert result.exitcode != 0
    assert dataclasses.asdict(result)["entropy_results"] == {}
