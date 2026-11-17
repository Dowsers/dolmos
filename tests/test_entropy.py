import dataclasses
import json
import math

import pytest
from z3 import (
    ULE,
    ULT,
    And,
    BitVec,
    BitVecVal,
    Extract,
    Or,
    Solver,
    ZeroExt,
    sat,
    unsat,
)

from dolmos.__main__ import _main
from dolmos.calldata import FunctionInfo
from dolmos.config import (
    ConfigSource,
    ParseCSVEntropyActors,
    ParseCSVEntropyInputs,
    ParseEntropyExclude,
    arg_parser,
    default_config,
)
from dolmos.entropy import (
    CALLABLE,
    NOT_CALLABLE,
    EntropyMeter,
    InputVar,
    StateEntropy,
    TargetFunction,
    entropy_key,
    excluded_by,
    log2_sum_exp2,
    max_key,
    render_number,
    render_value,
    setup_symbol_name,
    split,
    splittable,
    value_bits,
    without_definitions,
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


#
# actors
#


def test_parse_entropy_actors():
    assert ParseCSVEntropyActors.parse("admin, ops=0x1234") == (
        "admin",
        "ops=0x0000000000000000000000000000000000001234",
    )
    assert ParseCSVEntropyActors.parse("") == ()
    assert ParseCSVEntropyActors.unparse(("a", "b=0x01")) == "a,b=0x01"
    for invalid in ("a=xyz", "a,a", "=0x1", "a=0x0", f"a={hex(2**160)}"):
        with pytest.raises(ValueError):
            ParseCSVEntropyActors.parse(invalid)


def test_actor_options():
    config = default_config()
    assert config.entropy_actors == ()
    assert config.entropy_auto_actors is False
    assert config.entropy_maxsetup is False
    assert config.entropy_maxsetup_depth == 0

    args = arg_parser().parse_args(
        [
            "--entropy-actors",
            "admin,alice",
            "--maxsetup",
            "--entropy-maxsetup-depth",
            "2",
        ]
    )
    config = default_config().with_overrides(ConfigSource.command_line, **vars(args))
    assert config.entropy_actors == ("admin", "alice")
    assert config.entropy_maxsetup is True
    assert config.entropy_maxsetup_depth == 2


def test_without_definitions():
    sender, amount, balance = (
        BitVec("sender", 160),
        BitVec("amount", 256),
        BitVec("b", 256),
    )
    admin = BitVec("admin", 160)
    formula = And(sender == admin, ULE(amount, balance))

    # the sender is defined by the actor: substituted, the condition remains
    result = without_definitions(formula, lambda v: v.eq(sender))
    s = Solver()
    s.add(result != ULE(amount, balance))
    assert s.check() == unsat

    # protected variables are kept
    assert without_definitions(formula, lambda v: False).eq(formula)


def test_max_key():
    narrow = mk_state(1, 300)
    wide = mk_state(2, 10, depth=0)
    deep = mk_state(2, 10, depth=2)
    ordered = sorted(
        [narrow, deep, wide], key=lambda s: max_key(s, "lex"), reverse=True
    )
    # the most callable first, then the most free bits, then the shortest sequence
    assert ordered == [wide, deep, narrow]


def test_setup_symbols():
    assert setup_symbol_name("dolmos_cap_uint256_1fdba55_02") == ("cap", "uint256")
    assert setup_symbol_name("dolmos_paused_bool_4c2c253_01") == ("paused", "bool")
    assert setup_symbol_name("dolmos_block_timestamp_depth1_7") is None
    assert setup_symbol_name("dolmos_msg_sender_0xcccc_1_02") is None
    assert setup_symbol_name("p_amount_uint256_1_02") is None
    assert render_number(42) == "42"
    assert render_number(2**255) == "2**255"
    assert render_number(2**256 - 1) == "2**256-1"
    assert render_number(2**100 + 3) == hex(2**100 + 3)


def rights_of(state, actor: str) -> dict[str, str]:
    return {f.function: f.status for f in state.functions if f.actor == actor}


def short_rights(rights: list[str]) -> list[str]:
    """admin:Vault@0xcccc0002::pause() -> admin:pause()"""
    return sorted(f"{r.partition(':')[0]}:{r.rpartition('::')[2]}" for r in rights)


def test_actors_vault(dolmos_options):
    report = run_entropy(
        "VaultActorsTest",
        dolmos_options,
        "--entropy-depth",
        "1",
        "--entropy-actors",
        "admin,alice",
        "--entropy-objective",
        "privileges",
    )
    assert [(a.name, a.source) for a in report.actors] == [
        ("admin", "option"),
        ("alice", "option"),
        ("anyone", "any other sender"),
    ]
    assert short_rights(report.privileged) == [
        "admin:pause()",
        "admin:renounceAdmin()",
        "admin:setFee(uint8)",
        "admin:transferAdmin(address)",
        "admin:unpause()",
    ]

    # the setUp state: each (actor, function) right is measured; the sender of a named
    # actor is not part of its domain
    setup = report.per_depth[0]
    assert setup.targets == 6 * 3
    assert setup.privileges == 5
    deposit = {f.actor: f for f in setup.functions if f.function == "deposit(uint64)"}
    assert deposit["alice"].free_bits == 64
    assert deposit["anyone"].free_bits == 64 + 160

    # renounceAdmin() by the admin: all the privileges are lost, deposit() stays
    best = report.best[0]
    assert (best.depth, best.privileges, best.callable) == (1, 0, 3)
    assert best.witness[0].startswith("Vault@") and "by admin" in best.witness[0]
    assert short_rights(best.lost) == short_rights(report.privileged)
    [step] = best.timeline
    assert short_rights(step.lost) == short_rights(report.privileged)


def test_actors_desk_progressive(dolmos_options):
    # targetSender(admin), targetSender(alice): the senders are the actors, no anyone
    report = run_entropy(
        "DeskActorsTest",
        dolmos_options,
        "--entropy-depth",
        "2",
        "--entropy-actors",
        "admin,alice",
        "--entropy-objective",
        "privileges",
    )
    assert [a.name for a in report.actors] == ["admin", "alice"]

    # revokeOperator(alice), then renounceAdmin(): the actors lose their rights one
    # transaction at a time
    best = report.best[0]
    assert (best.depth, best.privileges, best.callable) == (2, 0, 0)
    assert "revokeOperator(account=alice) by admin" in best.witness[0]
    assert "renounceAdmin() by admin" in best.witness[1]
    first, second = best.timeline
    assert short_rights(first.lost) == ["alice:setPrice(uint256)"]
    assert short_rights(second.lost) == [
        "admin:renounceAdmin()",
        "admin:revokeOperator(address)",
    ]
    # the witness is readable: no delays
    assert all("(+" not in line for line in best.witness)


def test_actors_address(dolmos_options):
    # Lock(owner = 0x1234), without labels: the actor is given by its address
    report = run_entropy(
        "LockEntropyTest",
        dolmos_options,
        "--entropy-depth",
        "1",
        "--entropy-actors",
        "owner=0x1234",
    )
    assert report.actors[0].name == "owner"
    assert report.actors[0].address == "0x1234"
    best = report.best[0]
    assert best.callable == 0
    assert "lock() by owner" in best.witness[0]


def test_actors_unknown_label(dolmos_options):
    result = _main(
        ["--root", "tests/entropy", "--contract", "VaultActorsTest", "--entropy-search"]
        + ["--entropy-depth", "0", "--entropy-actors", "bob"]
        + dolmos_options.split()
    )
    assert result.exitcode != 0


def test_auto_actors(dolmos_options):
    # the owner is the test contract, which deployed Stepper: detected
    report = run_entropy(
        "StepperActorsTest",
        dolmos_options,
        "--entropy-depth",
        "1",
        "--entropy-auto-actors",
        "--entropy-objective",
        "privileges",
    )
    owner = report.actors[0]
    assert (owner.name, owner.source) == ("StepperActorsTest", "auto")
    assert short_rights(report.privileged) == [
        "StepperActorsTest:renounceOwnership()",
        "StepperActorsTest:setStep(uint256)",
    ]
    best = report.best[0]
    assert best.privileges == 0
    assert "renounceOwnership() by StepperActorsTest" in best.witness[0]


def test_actors_escalation(dolmos_options):
    report = run_entropy(
        "MinterActorsTest",
        dolmos_options,
        "--entropy-depth",
        "1",
        "--entropy-actors",
        "admin",
    )
    escalations = {
        r.rpartition("::")[2]: e
        for e in report.escalations
        if (r := e.right).startswith("anyone:")
    }
    # openMint() by the admin: anyone can mint
    mint = escalations["mint(uint64)"]
    assert mint.depth == 1
    assert "openMint() by admin" in mint.witness[0]


def test_actors_delegated_account(dolmos_options):
    # from Prague, alice delegates her account (EIP-7702): she is still an externally
    # owned account, a labeled actor who can renounce
    options = ["--entropy-depth", "1", "--entropy-auto-actors"]
    options += ["--entropy-objective", "privileges"]
    report = run_entropy(
        "DelegatedOwnerTest", dolmos_options, *options, "--evm-version", "prague"
    )
    assert [(a.name, a.source) for a in report.actors] == [
        ("alice", "label"),
        ("anyone", "any other sender"),
    ]
    assert short_rights(report.privileged) == ["alice:renounceOwnership()"]
    best = report.best[0]
    assert (best.depth, best.callable, best.privileges) == (1, 0, 0)
    assert "renounceOwnership() by alice" in best.witness[0]

    # before Prague, her account is a contract: it sends no transaction
    report = run_entropy(
        "DelegatedOwnerTest", dolmos_options, *options, "--evm-version", "cancun"
    )
    assert report.actors == []
    assert report.per_depth[0].callable == 0


#
# maximal setup
#


def test_maxsetup(dolmos_options):
    report = run_entropy(
        "PoolMaxSetupTest",
        dolmos_options,
        "--entropy-depth",
        "1",
        "--maxsetup",
        "--entropy-actors",
        "admin,alice",
        "--entropy-objective",
        "privileges",
    )
    # not paused (deposit() and pause() rather than unpause() only), the widest cap
    maxsetup = report.maxsetup
    assert maxsetup is not None and maxsetup.depth == 0
    assert "paused=false" in report.setup_values
    assert rights_of(maxsetup, "admin") == {
        "deposit(uint256)": CALLABLE,
        "pause()": CALLABLE,
        "renounceAdmin()": CALLABLE,
        "unpause()": NOT_CALLABLE,
    }
    deposit = {
        f.actor: f for f in maxsetup.functions if f.function == "deposit(uint256)"
    }
    assert deposit["admin"].free_bits == 256

    # the search starts from it: the admin renounces
    best = report.best[0]
    assert (best.depth, best.privileges) == (1, 0)
    assert "renounceAdmin() by admin" in best.witness[0]


def test_maxsetup_depth(dolmos_options):
    report = run_entropy(
        "Gate2MaxSetupTest",
        dolmos_options,
        "--entropy-depth",
        "1",
        "--maxsetup",
        "--entropy-maxsetup-depth",
        "1",
        "--entropy-actors",
        "admin",
        "--entropy-objective",
        "privileges",
    )
    # the maximal setup is open() by the admin: enter() opens for everyone
    maxsetup = report.maxsetup
    assert maxsetup.depth == 1
    assert "open() by admin" in maxsetup.witness[0]
    assert maxsetup.callable == 3

    # then close() by the admin, counted from the maximal setup
    best = report.best[0]
    assert (best.depth, best.setup_steps, best.privileges) == (1, 1, 0)
    assert "open() by admin" in best.witness[0]
    assert "close() by admin" in best.witness[1]


def test_maxsetup_json(dolmos_options, tmp_path):
    json_path = tmp_path / "entropy.json"
    run_entropy(
        "PoolMaxSetupTest",
        dolmos_options,
        "--entropy-depth",
        "0",
        "--maxsetup",
        "--entropy-actors",
        "admin",
        "--json-output",
        str(json_path),
    )
    with open(json_path) as f:
        [report] = json.load(f)["entropy_results"].values()
    assert report["maxsetup"]["callable"] >= 3
    assert "paused=false" in report["setup_values"]
    assert [a["name"] for a in report["actors"]] == ["admin", "anyone"]


def test_sender_address():
    from dolmos.__main__ import sender_address
    from dolmos.cheatcodes import f_vmaddr

    # concrete: as before
    assert sender_address(BitVecVal(0xBEEF, 256)).eq(BitVecVal(0xBEEF, 160))

    # symbolic (makeAddr): a 160-bit term, no longer an error that drops the targets
    addr = f_vmaddr(BitVecVal(42, 256))
    word = ZeroExt(96, addr)
    assert sender_address(word).eq(addr)


#
# excluded functions
#


def test_parse_entropy_exclude():
    parse = ParseEntropyExclude.parse
    assert parse("renounceOwnership, Vault.setLimits(uint256, uint256),0x715018A6") == (
        "renounceOwnership",
        "Vault.setLimits(uint256,uint256)",
        "0x715018a6",
    )
    # dolmos.toml: a list
    assert parse(["transferOwnership(address)", "pause,unpause"]) == (
        "transferOwnership(address)",
        "pause",
        "unpause",
    )
    assert parse("") == ()
    assert parse("a,a") == ("a",)
    for invalid in ("f(uint256", "g)", "0x1234", "a-b"):
        with pytest.raises(ValueError):
            parse(invalid)


def test_excluded_by():
    target = TargetFunction(
        addr=BitVecVal(0xAAAA0002, 160),
        contract_name="Vault",
        abi={},
        fun_info=FunctionInfo(
            "Vault", "renounceOwnership", "renounceOwnership()", "715018a6"
        ),
    )
    for pattern in (
        "renounceOwnership",
        "renounceOwnership()",
        "Vault.renounceOwnership",
        "Vault.renounceOwnership()",
        "renounce*",
        "Vault.*",
        "0x715018a6",
    ):
        assert excluded_by(target, (pattern,)) == pattern
    for pattern in ("renounce", "Token.*", "renounceOwnership(address)", "0x12345678"):
        assert excluded_by(target, (pattern,)) is None
    # the first pattern that matches
    assert excluded_by(target, ("pause", "renounce*", "0x715018a6")) == "renounce*"


def function_names(state) -> set[str]:
    return {f.function for f in state.functions}


def test_exclude_cli(dolmos_options):
    # without renounceAdmin() and transferAdmin(), the admin keeps his privileges: the
    # lowest entropy is pause() (nobody can deposit)
    report = run_entropy(
        "VaultActorsTest",
        dolmos_options,
        "--entropy-depth",
        "1",
        "--entropy-actors",
        "admin,alice",
        "--entropy-objective",
        "privileges",
        "--entropy-exclude",
        "renounceAdmin,transferAdmin(address)",
    )
    assert report.excluded == ["Vault.renounceAdmin()", "Vault.transferAdmin(address)"]
    for state in report.best + report.per_depth:
        assert not function_names(state) & {"renounceAdmin()", "transferAdmin(address)"}
        assert all("renounceAdmin" not in line for line in state.witness or [])
    best = report.best[0]
    assert (best.privileges, best.privileges_total) == (3, 3)
    assert "pause() by admin" in best.witness[0]


def test_exclude_config_file(dolmos_options, tmp_path):
    # project configuration: dolmos.toml, with a list
    config = tmp_path / "dolmos.toml"
    config.write_text(
        '[global]\nentropy-exclude = ["renounceAdmin", "Vault.transfer*"]\n'
    )
    report = run_entropy(
        "VaultActorsTest",
        dolmos_options,
        "--config",
        str(config),
        "--entropy-depth",
        "1",
        "--entropy-actors",
        "admin",
    )
    assert report.excluded == ["Vault.renounceAdmin()", "Vault.transferAdmin(address)"]


def test_exclude_annotation(dolmos_options):
    # @custom:dolmos --entropy-exclude renounceOwnership on the test contract
    report = run_entropy(
        "StepperNoRenounceTest",
        dolmos_options,
        "--entropy-depth",
        "1",
        "--entropy-auto-actors",
        "--entropy-objective",
        "privileges",
    )
    assert report.excluded == ["Stepper.renounceOwnership()"]
    # the owner can no longer renounce: he keeps setStep()
    best = report.best[0]
    assert best.privileges == best.privileges_total == 1
    assert "renounceOwnership()" not in function_names(best)


def test_exclude_maxsetup(dolmos_options):
    # the excluded functions are not used to reach the maximal setup either
    report = run_entropy(
        "Gate2MaxSetupTest",
        dolmos_options,
        "--entropy-depth",
        "1",
        "--maxsetup",
        "--entropy-maxsetup-depth",
        "1",
        "--entropy-actors",
        "admin",
        "--entropy-exclude",
        "open",
    )
    assert report.excluded == ["Gate2.open()"]
    assert report.maxsetup.depth == 0
