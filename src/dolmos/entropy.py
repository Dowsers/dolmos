# SPDX-License-Identifier: AGPL-3.0

"""
Entropy search (--entropy-search): find the reachable state that leaves the least
freedom to the next transaction, without any test or property.

The states are those of invariant testing: the setUp states, then the states reached
by sequences of up to N transactions to the invariant targets (target contracts,
selectors and senders, as for `invariant_*` tests). In each state, every target
function f is executed symbolically once more, with fresh inputs, and measured:

- f is *callable* if it has a feasible path that does not revert;

- the *input domain* of a callable f is the set of inputs (calldata arguments,
  msg.sender, msg.value, see --entropy-inputs) of its non-reverting paths. It is
  measured by its number of *free bits*: the value bits of the inputs (e.g. the low 8
  bits of a uint8, the 160 bits of an address) that are not in the backbone of

      S ∧ (π_1 ∨ … ∨ π_k)        π_i: path condition of the i-th non-reverting path

  i.e. that are not forced to the same value by every solution. As the domain only
  holds inputs that agree with the backbone, log2 |domain| ≤ free bits: the measure is
  an upper bound of the entropy (in bits) of a uniform input of f. It ignores the
  correlations between inputs (x == y counts the bits of both).

A symbolic state stands for a set of concrete states: the values of the inputs of the
previous transactions, of symbolic setUp values, ... (the state variables Y). By default
(--entropy-concrete), each symbolic state is measured in one of its concrete states,
chosen to minimize the entropy, which a concrete sequence of transactions (the witness)
reaches:

- kill: functions are made not callable greedily, which is an ∃∀ problem,
  ∃y. S(y) ∧ ∀x. ¬Succ_f(y, x), solved by counterexample-guided refinement, with a
  quantified query as a last resort (e.g. setCap(0) makes enter(x), `x < cap`, not
  callable);
- shrink: the most significant free bits of the inputs of the remaining functions are
  zeroed greedily, the same way (e.g. setCap(1) leaves only enter(0)).

Both phases are heuristics: the reported state is a reachable state with the reported
entropy, not necessarily the minimum. With --no-entropy-concrete, the union of the
concrete states is measured instead (a function is callable if it is in some of them).

The states are ordered by --entropy-objective: by default, the number of callable
functions first, then the sum of the free bits of the callable functions.

The measure is sound with respect to the paths explored by dolmos: a solver timeout
counts as callable, or as a free bit, so it can only overestimate the entropy of the
measured state. Bounded loops (--loop), stuck paths and the array lengths considered
can hide paths; the functions concerned are flagged in the report.

Unlike invariant testing, time may pass between setUp and the first transaction: the
next transaction happens at any time from the previous one, and its timestamp is an
input of the transaction (not a state variable), so time-locks are not "killed" by
choosing an early time. The senders are externally owned accounts: not address(0),
not a contract (but the test contract, the deployer of setUp); from Prague, an account
delegated with EIP-7702 stays an externally owned account.

Actors (--entropy-actors): each function is measured once per actor, as an (actor,
function) right, plus once for anyone (every other sender). The privileged rights of
setUp are those of a function some actors can call and some others cannot; each state
reports the privileged rights still held, the rights lost and gained, and the timeline
of its witness (the rights each transaction made the actors lose or gain);
--entropy-objective privileges minimizes the privileged rights still held.

Maximal setup (--entropy-maxsetup): the search first chooses the setup of maximal
entropy, the existential counterpart of the concrete states: the values of the symbols
of setUp (and, with --entropy-maxsetup-depth, the first transactions) that make the
most rights callable together, ∃y ∃x_1…x_k ∧ Succ_i(y, x_i), then free the most input
bits, with two witnesses per set of bits. The search for the minimum starts from it.
"""

import dataclasses
import math
import re
import time
import traceback
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from fnmatch import fnmatchcase

from rich.markup import escape
from rich.table import Table

from dolmos.bytevec import SymbolicChunk
from dolmos.calldata import (
    BaseType,
    Calldata,
    DynamicArrayType,
    EncodingResult,
    FunctionInfo,
    Type,
)
from dolmos.cheatcodes import snapshot_state
from dolmos.config import Config as DolmosConfig
from dolmos.evm_version import is_at_least
from dolmos.logs import debug, error, warn
from dolmos.mapper import DeployAddressMapper
from dolmos.sevm import (
    FOUNDRY_TEST,
    SEVM,
    Exec,
    Message,
    Path,
    delegate_of,
    resolve_evm_version,
)
from dolmos.ui import ui
from dolmos.utils import (
    EVM,
    Address,
    Word,
    color_good,
    color_info,
    color_warn,
    create_solver,
    hexify,
    int_of,
    is_concrete,
    smt_and,
    smt_or,
    uid,
)
from dolmos.zfast import (
    BitVec,
    BitVecRef,
    BitVecVal,
    BoolRef,
    BoolVal,
    CheckSatResult,
    Const,
    ExprRef,
    Extract,
    ForAll,
    Not,
    Solver,
    ZeroExt,
    is_and,
    is_app,
    is_array,
    is_bool,
    is_bv,
    is_bv_value,
    is_const,
    is_eq,
    is_false,
    is_or,
    is_true,
    sat,
    simplify,
    substitute,
    unsat,
)

# statuses of a target function in a state
CALLABLE, NOT_CALLABLE, UNKNOWN = "callable", "not callable", "unknown"

# on a solver timeout, a set of candidate fixed bits is split in two, at most this many times
MAX_SPLITS = 3

# max number of queries to measure the input domain of one function in one state; the
# bits still undecided are then counted as free
MAX_QUERIES_PER_FUNCTION = 512

# concrete states (--entropy-concrete): max number of refinement rounds to make one
# more function not callable, to zero some bits of an input, and to zero input bits in
# one state
MAX_KILL_ROUNDS = 8
MAX_SHRINK_ROUNDS_PER_ATTEMPT = 3
MAX_SHRINK_ROUNDS = 48

# maximal setup (--entropy-maxsetup): max number of queries to free input bits in one
# state
MAX_WIDEN_QUERIES = 48

# max number of refinement rounds to make the witness of a reported state readable
MAX_POLISH_ROUNDS = 64

# the quantified query, last resort of the refinement, often ends with unknown: it gets
# this fraction of --entropy-solver-timeout
QUANTIFIED_TIMEOUT_DIVISOR = 5


#
# targets and transactions (provided by dolmos.__main__, as for invariant testing)
#


@dataclass(frozen=True)
class TargetFunction:
    addr: Address
    contract_name: str
    abi: dict
    fun_info: FunctionInfo
    # view and pure functions are measured (--entropy-view), but never extend sequences
    view: bool = False

    @property
    def label(self) -> str:
        return f"{self.contract_name}@{short_addr(self.addr)}::{self.fun_info.sig}"


def short_addr(addr: Address) -> str:
    return hex(int_of(addr))


@dataclass(frozen=True)
class TxEnv:
    tx_origin: Address
    msg_sender: Address
    msg_value: Word
    # restriction of msg.sender to the target senders, if any
    msg_sender_cond: BoolRef | None


@dataclass(frozen=True)
class EntropyHooks:
    """
    The functions of invariant testing used by the search, injected by dolmos.__main__
    (which cannot be imported from here).
    """

    # the target addresses in a state
    target_contracts: Callable[[Exec], Iterable[Address]]

    # the target functions of a target address in a state
    target_functions: Callable[[Exec, Address], list[TargetFunction]]

    # fresh symbolic tx.origin, msg.sender and msg.value for a transaction to an address
    tx_env: Callable[[Exec, Address], TxEnv]

    # the target senders (targetSender), which are then the only senders
    target_senders: frozenset = frozenset()


#
# actors
#

# the actor standing for every other sender
ANYONE = "anyone"

# at most this many senders allowed to call a function in the setUp state make them
# actors (--entropy-auto-actors); more, and the function is considered public
MAX_AUTO_SENDERS = 4


@dataclass(frozen=True)
class Actor:
    """A sender of transactions, whose rights are measured separately."""

    name: str
    # the address, as a 160-bit term (vm.addr gives symbolic ones); None for anyone
    addr: ExprRef | None
    # how it was found: "option", "label", "target sender", "auto"
    source: str

    def cond(self, sender: ExprRef, named: list["Actor"]) -> BoolRef | None:
        """The constraint on msg.sender for a transaction sent by this actor."""
        if self.addr is not None:
            return sender == self.addr
        if not named:
            return None
        return smt_and([sender != a.addr for a in named])


@dataclass
class ActorInfo:
    name: str
    address: str
    source: str


def same_address(a: ExprRef, b: ExprRef) -> bool:
    a, b = simplify(a), simplify(b)
    if is_bv_value(a) and is_bv_value(b):
        return a.as_long() == b.as_long()
    return a.eq(b)


def render_address(addr: ExprRef) -> str:
    addr = simplify(addr)
    if is_bv_value(addr):
        return hex(addr.as_long())
    if is_app(addr) and addr.decl().name() == "f_vmaddr":
        return "vm.addr(...)"  # makeAddr
    text = str(addr)
    return text if len(text) <= 40 else text[:37] + "..."


def is_contract(code, eip7702: bool) -> bool:
    """
    Whether an account with this code is a contract, which only sends through its own
    code. From Prague, an account whose code is a delegation designator (EIP-7702) is
    an externally owned account that runs the code of its delegate when it is called:
    it still signs transactions.
    """
    return not (eip7702 and delegate_of(code) is not None)


def sender_assumption(ex: Exec, sender: ExprRef, eip7702: bool = False) -> BoolRef:
    """
    Transactions are sent by externally owned accounts: nobody signs for address(0),
    and a contract only sends through its own code. The test contract stays allowed:
    it stands for the deployer of setUp (e.g. the owner of what it deployed), and so
    do the accounts delegated with EIP-7702, from Prague (`eip7702`).
    """
    conds = [sender != BitVecVal(0, 160)]
    for addr, code in ex.code.items():
        if int_of(addr) != int_of(FOUNDRY_TEST) and is_contract(code, eip7702):
            conds.append(sender != BitVecVal(int_of(addr), 160))
    return smt_and(conds)


#
# inputs of a transaction
#


@dataclass(frozen=True)
class InputVar:
    """A symbolic input of a transaction, and the bits [lo, hi] that carry its value."""

    name: str  # e.g. "amount", "orders[1].price", "data.length", "msg.sender"
    kind: str  # "args", "sender" or "value" (see --entropy-inputs)
    typ: str  # ABI type, or "length" for the length of a dynamic parameter
    term: BitVecRef
    lo: int
    hi: int

    @property
    def width(self) -> int:
        return self.hi - self.lo + 1

    @property
    def mask(self) -> int:
        return ((1 << self.width) - 1) << self.lo


def value_bits(typ: str, size: int) -> tuple[int, int]:
    """
    The bits of an ABI-encoded word that carry the value of the given type: the other
    bits are padding, rejected by the ABI decoder (or ignored by older ones).
    """
    if m := re.fullmatch(r"u?int(\d*)", typ):
        return 0, int(m.group(1) or 256) - 1
    if typ == "address":
        return 0, 159
    if typ == "bool":
        return 0, 0
    if m := re.fullmatch(r"bytes(\d+)", typ):
        return 256 - 8 * int(m.group(1)), 255
    # bytes, string, lengths, msg.value
    return 0, size - 1


class RecordingCalldata(Calldata):
    """Creates the symbolic calldata like dolmos does, and records the input symbols."""

    def __init__(self, args: DolmosConfig, new_symbol_id: Callable | None) -> None:
        super().__init__(args, new_symbol_id)
        self.inputs: list[InputVar] = []

    def _record(self, name: str, typ: str, term: BitVecRef) -> None:
        lo, hi = value_bits(typ, term.size())
        self.inputs.append(InputVar(name or "_", "args", typ, term, lo, hi))

    def encode(self, name: str, typ: Type) -> EncodingResult:
        result = super().encode(name, typ)

        if isinstance(typ, DynamicArrayType):
            # [size symbol] + elements (recorded by the recursive calls)
            self._record(f"{name}.length", "length", result.data[0])

        elif isinstance(typ, BaseType):
            if typ.typ in ("bytes", "string"):
                # [size symbol] + optional content symbol
                self._record(f"{name}.length", "length", result.data[0])
                for content in result.data[1:]:
                    self._record(name, typ.typ, content)
            else:
                self._record(name, typ.typ, result.data[0])

        return result


def tx_inputs(env: TxEnv) -> list[InputVar]:
    return [
        InputVar("msg.sender", "sender", "address", env.msg_sender, 0, 159),
        InputVar("msg.value", "value", "uint256", env.msg_value, 0, 255),
    ]


#
# symbolic execution of a target function from a state
#


@dataclass
class Probe:
    target: TargetFunction
    env: TxEnv
    inputs: list[InputVar] = field(default_factory=list)  # args, then sender and value
    successes: list[Exec] = field(default_factory=list)
    reverted: int = 0
    stuck: int = 0
    bounded_loops: bool = False
    error: str | None = None


def run_probe(
    args: DolmosConfig,
    ex: Exec,
    target: TargetFunction,
    env: TxEnv,
    eoa_senders: bool = True,
) -> Probe:
    """
    Executes a target function from the given state, as invariant testing does; with
    `eoa_senders`, msg.sender is an externally owned account (see sender_assumption).
    """
    probe = Probe(target, env)

    sevm = SEVM(args, target.fun_info)
    solver = create_solver(timeout=int(args.solver_timeout_branching * 1000))
    try:
        path = Path(solver)
        path.extend_path(ex.path)

        calldata_builder = RecordingCalldata(args, ex.new_symbol_id)
        calldata, dyn_params = calldata_builder.create(target.abi, target.fun_info)
        path.process_dyn_params(dyn_params)
        probe.inputs = calldata_builder.inputs + tx_inputs(env)

        if env.msg_sender_cond is not None:
            path.append(env.msg_sender_cond)
        if eoa_senders:
            sender = z3_term(env.msg_sender)
            path.append(sender_assumption(ex, sender, sevm.eip7702))

        message = Message(
            target=target.addr,
            caller=env.msg_sender,
            origin=env.tx_origin,
            value=env.msg_value,
            data=calldata,
            call_scheme=EVM.CALL,
            fun_info=target.fun_info,
        )

        for post_ex in sevm.run_message(ex, message, path):
            subcall = post_ex.context
            if subcall.is_stuck():
                probe.stuck += 1
                debug(f"{target.label}: {subcall.get_stuck_reason()}")
            elif subcall.output.error is not None:
                # reverts, including panics: there are no properties here
                probe.reverted += 1
            else:
                probe.successes.append(post_ex)

        probe.bounded_loops = bool(sevm.logs.bounded_loops)

    except Exception as err:
        probe.error = f"{type(err).__name__}: {err}"
        error(f"entropy search: {target.label}: {probe.error}")
        if args.debug:
            traceback.print_exc()

    finally:
        solver.reset()

    return probe


#
# the measure
#


@dataclass
class InputEntropy:
    name: str
    type: str
    free_bits: int
    width: int
    # the value when all the bits are fixed, e.g. the only allowed msg.sender
    fixed_value: str | None = None


@dataclass
class FunctionEntropy:
    contract: str
    address: str
    function: str
    status: str  # CALLABLE, NOT_CALLABLE or UNKNOWN (counted as callable)
    # sum of the free bits of the measured inputs (None when not measured)
    free_bits: int | None
    max_bits: int
    view: bool = False
    # the actor sending the transaction (None without named actors)
    actor: str | None = None
    inputs: list[InputEntropy] = field(default_factory=list)
    paths: int = 0  # non-reverting paths
    reverted: int = 0
    stuck: int = 0
    # bits counted as free because of solver timeouts
    unresolved_bits: int = 0
    # paths may be missing: loop unrolling bound reached, stuck paths
    incomplete: bool = False

    @property
    def counted(self) -> bool:
        return self.status != NOT_CALLABLE

    @property
    def right(self) -> str:
        """The (actor, function) pair, e.g. "admin:Vault@0xaaaa0002::pause()"."""
        return f"{self.actor or ANYONE}:{self.contract}@{self.address}::{self.function}"


@dataclass
class Escalation:
    """A right gained since setUp (or the maximal setup), first reached by `witness`."""

    right: str
    depth: int
    witness: list[str] | None = None


@dataclass
class TimelineStep:
    """The rights lost and gained by the actors with a transaction of the witness."""

    step: int
    transaction: str
    lost: list[str] = field(default_factory=list)
    gained: list[str] = field(default_factory=list)


@dataclass
class StateEntropy:
    depth: int
    # the transactions from setUp, e.g. "Vault@0xaaaa0002::deposit(uint256)"
    sequence: list[str]
    callable: int  # including the functions of unknown status
    targets: int
    free_bits: int | None
    # log2(sum of 2^free_bits over the callable functions), None when none is callable
    total_entropy: float | None
    unknown: int = 0
    feasibility: str = "sat"  # or "unknown" (solver timeout)
    # measured in a concrete state of the symbolic state (--entropy-concrete)
    concrete: bool = False
    functions: list[FunctionEntropy] = field(default_factory=list)
    # concrete inputs of a sequence reaching the state (for the reported states)
    witness: list[str] | None = None
    # actors: the privileged rights of setUp still held (None without named actors),
    # out of `privileges_total`; the rights lost and gained since setUp
    privileges: int | None = None
    privileges_total: int = 0
    lost: list[str] = field(default_factory=list)
    gained: list[str] = field(default_factory=list)
    # actors: the rights lost and gained by each transaction of the witness
    timeline: list[TimelineStep] | None = None
    # --entropy-maxsetup: the first transactions of the sequence lead to the maximal
    # setup, the search starts from there (and `depth` counts from there)
    setup_steps: int = 0


def log2_sum_exp2(bits: list[int]) -> float | None:
    if not bits:
        return None
    m = max(bits)
    return m + math.log2(sum(2.0 ** (b - m) for b in bits))


def entropy_key(state: StateEntropy, objective: str) -> tuple:
    """Smaller is lower entropy; ties are broken by the shortest sequence."""
    if objective == "callable":
        return (state.callable, state.depth)
    if objective == "total":
        total = -math.inf if state.total_entropy is None else state.total_entropy
        return (total, state.callable, state.free_bits, state.depth)
    if objective == "privileges":
        privileges = state.privileges or 0
        return (privileges, state.callable, state.free_bits, state.depth)
    return (state.callable, state.free_bits, state.depth)


def max_key(state: StateEntropy, objective: str) -> tuple:
    """Larger is higher entropy (--entropy-maxsetup); ties: the shortest sequence."""
    free_bits = state.free_bits or 0
    if objective == "total":
        total = -math.inf if state.total_entropy is None else state.total_entropy
        return (total, state.callable, free_bits, -state.depth)
    if objective == "callable":
        return (state.callable, -state.depth)
    return (state.callable, free_bits, -state.depth)


class EntropyMeter:
    """The queries of the measure, with z3, on a solver holding the conditions of a state."""

    def __init__(self, args: DolmosConfig):
        self.timeout_ms = int(args.entropy_solver_timeout * 1000)
        self.kinds = set(args.entropy_inputs)
        self.measure_domains = args.entropy_objective != "callable"
        self.queries = 0
        self.unknown_queries = 0

    def open_state(self, ex: Exec) -> tuple[Solver, CheckSatResult]:
        """A solver holding the path conditions of the state, and their satisfiability."""
        solver = create_solver(timeout=self.timeout_ms)
        solver.add(*ex.path.conditions)
        result, _ = self.check(solver, [], [])
        return solver, result

    def check(
        self, solver: Solver, extra: list[BoolRef], terms: list[ExprRef]
    ) -> tuple[CheckSatResult, list[ExprRef] | None]:
        """Checks the extra constraints; on sat, returns the values of the terms."""
        solver.push()
        try:
            solver.add(*extra)
            result = solver.check()
            self.queries += 1
            if result == sat:
                model = solver.model()
                return result, [model.eval(t, model_completion=True) for t in terms]
            if result != unsat:
                self.unknown_queries += 1
            return result, None
        finally:
            solver.pop()

    @staticmethod
    def domain(ex: Exec, probe: Probe) -> BoolRef | None:
        """
        The non-reverting paths of a probe, as a formula over the variables of the state
        and the inputs: the disjunction of their own path conditions (None if no path).
        """
        if not probe.successes:
            return None

        # the paths extend the state: their own conditions come after those of the state
        num_state_conds = len(ex.path.conditions)
        disjuncts = []
        for post_ex in probe.successes:
            own_conds = list(post_ex.path.conditions)[num_state_conds:]
            disjuncts.append(smt_and(own_conds) if own_conds else BoolVal(True))
        return smt_or(disjuncts)

    def measure(
        self, solver: Solver, probe: Probe, domain: BoolRef | None, full: bool = True
    ) -> "Measure":
        """
        Measures a function on the states of the solver: callability and, if `full`,
        the free bits of the inputs.
        """
        target = probe.target
        inputs = [i for i in probe.inputs if i.kind in self.kinds]
        result = FunctionEntropy(
            contract=target.contract_name,
            address=short_addr(target.addr),
            function=target.fun_info.sig,
            status=NOT_CALLABLE,
            free_bits=None,
            max_bits=sum(i.width for i in inputs),
            view=target.view,
            paths=len(probe.successes),
            reverted=probe.reverted,
            stuck=probe.stuck,
            incomplete=probe.bounded_loops or probe.stuck > 0 or bool(probe.error),
        )
        measure = Measure(result, inputs, domain)

        def all_free() -> Measure:
            # conservative: the whole domain
            result.status = UNKNOWN
            result.free_bits = result.max_bits
            result.unresolved_bits = result.max_bits
            result.inputs = [
                InputEntropy(i.name, i.typ, i.width, i.width) for i in inputs
            ]
            return measure

        if domain is None:
            # without any non-reverting path, a stuck path or an error leaves it open
            return all_free() if (probe.stuck or probe.error) else measure

        solver.push()
        try:
            solver.add(domain)
            status, values = self.check(solver, [], [i.term for i in inputs])

            if status == unsat:
                return measure  # every non-reverting path is infeasible

            if status != sat:
                return all_free()

            result.status = CALLABLE
            if not (full and self.measure_domains):
                return measure

            ref = [v.as_long() for v in values]
            fixed, unresolved = self.backbone(solver, inputs, ref)
            measure.fixed = fixed

            result.unresolved_bits = unresolved
            for i, value, fixed_mask in zip(inputs, ref, fixed, strict=True):
                free = i.width - fixed_mask.bit_count()
                fixed_value = None
                if free == 0:
                    fixed_value = hex((value & i.mask) >> i.lo)
                result.inputs.append(
                    InputEntropy(i.name, i.typ, free, i.width, fixed_value)
                )
            result.free_bits = sum(x.free_bits for x in result.inputs)
            return measure

        finally:
            solver.pop()

    def backbone(
        self, solver: Solver, inputs: list[InputVar], ref: list[int]
    ) -> tuple[list[int], int]:
        """
        Computes the fixed value bits of the inputs under the constraints of the solver,
        given a reference solution `ref` (the values of the inputs in a model).

        Returns, for each input, the mask of its fixed bits, and the number of bits that
        could not be decided (solver timeouts), which are counted as free.

        A bit is free as soon as a solution differs from the reference on it. Each query
        asks for a solution that differs on at least one of the remaining candidates:
        sat frees at least one bit (often many), unsat fixes all the remaining
        candidates at once. Flipping all the bits of an input first frees the
        unconstrained inputs with a single query.
        """
        n = len(inputs)
        terms = [i.term for i in inputs]
        candidates = [i.mask for i in inputs]
        budget = [MAX_QUERIES_PER_FUNCTION]
        unresolved = 0

        def free_differing(values: list[ExprRef]) -> None:
            for k in range(n):
                candidates[k] &= ~(values[k].as_long() ^ ref[k])

        def query(extra: BoolRef):
            budget[0] -= 1
            return self.check(solver, [extra], terms)

        def masked(k: int, mask: int) -> BitVecRef:
            return terms[k] & BitVecVal(mask, terms[k].size())

        def const(k: int, value: int) -> BitVecRef:
            return BitVecVal(value, terms[k].size())

        # 1. flip all the candidate bits of each input
        for k in range(n):
            mask = candidates[k]
            if not mask or budget[0] <= 0:
                continue
            status, values = query(masked(k, mask) == const(k, ~ref[k] & mask))
            if status == sat:
                free_differing(values)

        # 2. refine groups of candidates: (input index, mask) pairs
        def differs(group: list[tuple[int, int]]) -> BoolRef:
            return smt_or(
                [masked(k, mask) != const(k, ref[k] & mask) for k, mask in group]
            )

        def refine(group: list[tuple[int, int]], splits: int) -> None:
            nonlocal unresolved
            while True:
                group = [(k, mask & candidates[k]) for k, mask in group]
                group = [(k, mask) for k, mask in group if mask]
                if not group:
                    return

                if budget[0] <= 0:
                    status = None
                else:
                    status, values = query(differs(group))

                if status == sat:
                    free_differing(values)
                    continue

                if status == unsat:
                    return  # the remaining candidates of the group are fixed

                # unknown: split the group, or count it as free
                if splits < MAX_SPLITS and budget[0] > 0 and splittable(group):
                    for half in split(group):
                        refine(half, splits + 1)
                    return

                for k, mask in group:
                    unresolved += mask.bit_count()
                    candidates[k] &= ~mask
                return

        refine([(k, candidates[k]) for k in range(n)], 0)

        return candidates, unresolved


def splittable(group: list[tuple[int, int]]) -> bool:
    return len(group) > 1 or group[0][1].bit_count() > 1


def split(group: list[tuple[int, int]]) -> list[list[tuple[int, int]]]:
    if len(group) > 1:
        mid = len(group) // 2
        return [group[:mid], group[mid:]]

    # one input: split its bits
    [(k, mask)] = group
    bits = [b for b in range(mask.bit_length()) if mask >> b & 1]
    low = sum(1 << b for b in bits[: len(bits) // 2])
    return [[(k, low)], [(k, mask & ~low)]]


@dataclass
class Measure:
    """The measure of a function in a state, with what the concretization needs."""

    entropy: FunctionEntropy
    inputs: list[InputVar]  # the measured inputs
    domain: BoolRef | None  # the non-reverting paths
    fixed: list[int] | None = None  # mask of the fixed bits of each input


#
# concrete states
#


def is_value_var(v: ExprRef) -> bool:
    return is_bv(v) or is_bool(v)


def z3_term(x) -> ExprRef | None:
    """The z3 term of a symbolic value (None if concrete)."""
    if is_concrete(x):
        return None
    return x.as_z3() if hasattr(x, "as_z3") else x


def value_mask(i: InputVar) -> BitVecRef:
    """The value bits of an input, as a constant of its size."""
    return BitVecVal(i.mask, i.term.size())


def as_term(x: Word) -> ExprRef:
    """The z3 term of a word, symbolic or concrete."""
    term = z3_term(x)
    return BitVecVal(int_of(x), 256) if term is None else term


def state_vars(ex: Exec) -> list[ExprRef]:
    """
    The variables of the symbolic state `ex`: those of its path conditions and of its
    storage, balances and code (the inputs of the previous transactions, symbolic setUp
    values, storage arrays, ...), except the timestamp of the next transaction, which is
    chosen with the transaction.

    A concrete state gives a value to those of bit-vector and boolean sorts. The arrays
    are left to the constraints of the state: e.g. the initial storage of a contract in
    the generic layout, whose slots are constrained to 0 lazily, as they are read.
    """
    path = ex.path
    found: dict[int, ExprRef] = {}

    def add(value) -> None:
        if (term := z3_term(value)) is None:
            return
        for v in path.get_var_set(term):
            found.setdefault(v.get_id(), v)

    for cond in path.conditions:
        add(cond)
    add(ex.balance)
    for contract in ex.code.values():
        for chunk in contract._code.chunks.values():
            if isinstance(chunk, SymbolicChunk):
                add(chunk.data)
    for storage in ex.storage.values():
        for value in storage._mapping.values():
            add(value)

    for v in next_tx_vars(ex):
        found.pop(v.get_id(), None)

    return list(found.values())


def vmaddr_terms(ex: Exec, extra: list[ExprRef] = ()) -> list[ExprRef]:
    """
    The addresses given by vm.addr in the state (makeAddr): applications of an
    uninterpreted function, which a concrete state gives a value to, like a variable,
    so that an account has the same address in every query of its measure.
    """
    found: dict[int, ExprRef] = {}
    seen: set[int] = set()

    def walk(term: ExprRef) -> None:
        todo = [term]
        while todo:
            t = todo.pop()
            if t.get_id() in seen:
                continue
            seen.add(t.get_id())
            if is_app(t) and t.decl().name() == "f_vmaddr":
                found.setdefault(t.get_id(), t)
            todo.extend(t.children())

    for cond in ex.path.conditions:
        walk(cond)
    for storage in ex.storage.values():
        for value in storage._mapping.values():
            if (term := z3_term(value)) is not None:
                walk(term)
    for term in extra:
        walk(term)
    return list(found.values())


def without_definitions(
    formula: BoolRef, defined: Callable[[ExprRef], bool]
) -> BoolRef:
    """
    Substitutes the variables defined by an equality `v == t` in a conjunction (e.g. the
    storage array after a write, `st_2 == Store(st_1, slot, value)`) with their
    definition, for the variables v such that `defined(v)`; the result has the same
    solutions for the other variables.
    """
    if is_or(formula):
        return smt_or([without_definitions(c, defined) for c in formula.children()])

    conjuncts = list(formula.children()) if is_and(formula) else [formula]
    for _ in range(len(conjuncts)):
        definition = None
        for idx, c in enumerate(conjuncts):
            if not is_eq(c):
                continue
            for lhs, rhs in ((c.arg(0), c.arg(1)), (c.arg(1), c.arg(0))):
                if is_const(lhs) and defined(lhs) and not occurs(lhs, rhs):
                    definition = idx, lhs, rhs
                    break
            if definition:
                break
        if definition is None:
            break
        idx, var, term = definition
        conjuncts = [
            substitute(c, (var, term)) for i, c in enumerate(conjuncts) if i != idx
        ]

    return smt_and(conjuncts) if conjuncts else BoolVal(True)


def occurs(var: ExprRef, term: ExprRef) -> bool:
    if term.eq(var):
        return True
    return any(occurs(var, child) for child in term.children())


def next_tx_vars(ex: Exec) -> list[ExprRef]:
    timestamp = z3_term(ex.block.timestamp)
    return [] if timestamp is None else list(ex.path.get_var_set(timestamp))


@dataclass
class Obligation:
    """
    A property of the concrete state: no non-reverting call satisfies `bad`, i.e.
    ∀ inner: ¬bad, where the inner variables are the inputs of the call.
    """

    bad: BoolRef
    inner: list[ExprRef]
    # preferred counterexamples, tried in order: the arguments at 0 often succeed in
    # every state, which ends the refinement at once (e.g. a transfer of 0 tokens); at
    # their maximum, they give the bound of a monotone condition at once (e.g.
    # `amount > best`: best = 2^256-1)
    prefer: list[list[BoolRef]] = field(default_factory=list)


class Concretizer:
    """
    Chooses a concrete state, i.e. values y of the state variables Y, in a symbolic
    state S, to minimize the entropy.

    Making a function f not callable is an ∃∀ problem:

        ∃y. S(y) ∧ ∀x. ¬Succ_f(y, x)

    solved by counterexample-guided refinement (CEGIS): a candidate y is checked
    against each obligation; a counterexample x* (a non-reverting call in y) adds the
    necessary condition ¬Succ_f(Y, x*) for the next candidates. The functions are
    made not callable greedily, one at a time (kill), then the free bits of the
    remaining functions are fixed greedily, from the most significant (shrink).
    """

    def __init__(
        self,
        meter: EntropyMeter,
        solver: Solver,
        ex: Exec,
        prev_timestamp: Word | None,
        accounts: list[ExprRef] = (),
    ):
        self.meter = meter
        self.solver = solver
        self.path = ex.path
        variables = state_vars(ex)
        self.state_ids = {v.get_id() for v in variables}
        # the variables of the state, and the addresses given by vm.addr (`accounts`:
        # those of the actors)
        self.y_vars = [v for v in variables if is_value_var(v)]
        self.y_vars += vmaddr_terms(ex, accounts)
        self.y_ids = {v.get_id() for v in self.y_vars}

        # the timestamp of the next transaction is chosen with it, after the timestamp of
        # the previous one: a counterexample gives it relative to the previous timestamp,
        # so that it stays valid for other candidates (e.g. to pass a deadline)
        self.next_vars = {v.get_id(): v for v in next_tx_vars(ex)}
        self.next_tx_conds = [
            cond
            for cond in ex.path.conditions
            if any(v.get_id() in self.next_vars for v in ex.path.get_var_set(cond))
        ]
        self.prev_timestamp = (
            None if prev_timestamp is None else z3_term(prev_timestamp)
        )
        self.state_conds = list(ex.path.conditions)

    @property
    def trivial(self) -> bool:
        """No state variable: the symbolic state is a single concrete state."""
        return not self.y_vars

    def fix(self, y: list[ExprRef]) -> list[BoolRef]:
        return [v == value for v, value in zip(self.y_vars, y, strict=True)]

    def candidate(
        self, learned: list[BoolRef]
    ) -> tuple[CheckSatResult, list[ExprRef] | None]:
        return self.meter.check(self.solver, learned, self.y_vars)

    def quantified_candidate(
        self, obligations: list[Obligation], learned: list[BoolRef]
    ) -> list[ExprRef] | None:
        """
        Solves ∃y. S(y) ∧ learned(y) ∧ ∀x. ¬bad(y, x) with z3's quantifier support, when
        the refinement does not converge (e.g. `amount > best`, killed by best = 2^256-1
        only). The result is checked by the caller with quantifier-free queries.
        """
        solver = Solver()
        solver.set(timeout=max(self.meter.timeout_ms // QUANTIFIED_TIMEOUT_DIVISOR, 1))
        solver.add(*self.state_conds, *learned)
        for ob in obligations:
            solver.add(ForAll(ob.inner, Not(ob.bad)) if ob.inner else Not(ob.bad))
        status, values = self.meter.check(solver, [], self.y_vars)
        return values if status == sat else None

    def obligation(
        self,
        domain: BoolRef,
        inputs: list[InputVar],
        cond: BoolRef | None = None,
    ) -> Obligation:
        # the arrays created by the call (storage after a write, in the generic layout)
        # are substituted with their definition, so that every inner variable is an input
        def created(v: ExprRef) -> bool:
            return is_array(v) and v.get_id() not in self.state_ids

        # so are the inner variables defined by an equality, like the sender of a named
        # actor (`sender == f_vmaddr(k)`): a counterexample then excludes the actor,
        # whatever its address, rather than one value of it. The inputs constrained by
        # the caller, and the timestamp of the transaction, are kept
        protected = {i.term.get_id() for i in inputs} | set(self.next_vars)
        if cond is not None:
            protected |= {v.get_id() for v in self.path.get_var_set(cond)}

        def defined(v: ExprRef) -> bool:
            if v.get_id() in self.state_ids or v.get_id() in protected:
                return False
            return is_array(v) or is_value_var(v)

        domain = without_definitions(domain, defined)
        parts = [domain] + ([cond] if cond is not None else [])
        inner: dict[int, ExprRef] = {}

        def add_vars(part: BoolRef) -> None:
            for v in self.path.get_var_set(part):
                if v.get_id() not in self.state_ids and (is_value_var(v) or created(v)):
                    inner.setdefault(v.get_id(), v)

        for part in parts:
            add_vars(part)

        # only the calls that read the timestamp depend on its constraints
        if any(var_id in self.next_vars for var_id in inner):
            parts = self.next_tx_conds + parts
            for part in self.next_tx_conds:
                add_vars(part)

        args = [
            i
            for i in inputs
            if i.kind in ("args", "value") and i.term.get_id() in inner
        ]
        prefer = []
        if args:
            prefer.append(
                [i.term & value_mask(i) == BitVecVal(0, i.term.size()) for i in args]
            )
        # msg.value is left free: non-payable functions require 0
        if calldata := [i for i in args if i.kind == "args"]:
            prefer.append([i.term & value_mask(i) == value_mask(i) for i in calldata])
        return Obligation(smt_and(parts), list(inner.values()), prefer)

    def counterexample(
        self, ob: Obligation, fixed: list[BoolRef]
    ) -> tuple[CheckSatResult, BoolRef | None]:
        """
        Looks for a call violating the obligation in the concrete state; returns the
        constraint on Y that excludes it (a necessary condition of the obligation).
        """
        reads_time = any(v.get_id() in self.next_vars for v in ob.inner)
        prev = self.prev_timestamp if reads_time else None
        terms = ob.inner + ([prev] if prev is not None else [])

        for prefer in ob.prefer + [[]]:
            status, values = self.meter.check(
                self.solver, fixed + [ob.bad] + prefer, terms
            )
            if status == sat:
                break
        if status != sat:
            return status, None

        prev_value = values.pop().as_long() if prev is not None else None
        subst = []
        for v, value in zip(ob.inner, values, strict=True):
            if is_array(v):
                # left free (weaker, still necessary): the model value of an array can
                # be a lambda, which the quantifier-free solver does not decide
                continue
            if prev is not None and v.get_id() in self.next_vars:
                # next timestamp = previous timestamp + the delay of the counterexample,
                # which stays a valid timestamp for the other candidates
                size = v.size()
                delay = value.as_long() - (prev_value & ((1 << size) - 1))
                value = Extract(size - 1, 0, prev) + BitVecVal(delay, size)
            subst.append((v, value))

        return sat, Not(substitute(ob.bad, *subst))

    def cegis(
        self,
        obligations: list[Obligation],
        learned: list[BoolRef],
        rounds: int,
        budget: list[int],
        quantified: bool = True,
    ) -> tuple[list[ExprRef] | None, list[BoolRef]]:
        """
        A concrete state satisfying all the obligations, and the conditions learned.
        After `rounds` refinements, a last candidate is given by a quantified query.
        """
        new: list[BoolRef] = []
        for round in range(rounds + quantified):
            if budget[0] <= 0:
                break
            budget[0] -= 1

            if round < rounds:
                status, y = self.candidate(learned + new)
                if status != sat:
                    break  # no candidate left (or unknown)
            else:
                y = self.quantified_candidate(obligations, learned + new)
                if y is None:
                    break

            fixed = self.fix(y)
            done = True
            for ob in obligations:
                status, excluded = self.counterexample(ob, fixed)
                if status == unsat:
                    continue
                if status != sat:
                    return None, new
                done = False
                new.append(excluded)

            if done:
                return y, new

        return None, new

    def copy(self, ob: Obligation, cond: Callable | None = None) -> BoolRef:
        """
        The calls of an obligation with fresh inner variables (inputs): `bad` holds
        for some inputs, independently of the other copies. `cond` maps the renaming
        of the inner variables to an extra condition on the copy.
        """
        self.copies = getattr(self, "copies", 0) + 1
        renaming = {
            v.get_id(): Const(f"{v.decl().name()}__max{self.copies}", v.sort())
            for v in ob.inner
        }
        copy = substitute(ob.bad, *[(v, renaming[v.get_id()]) for v in ob.inner])
        if cond is not None:
            copy = smt_and([copy, cond(lambda v: renaming.get(v.get_id(), v))])
        return copy

    def grow(
        self, functions: list[tuple[BoolRef, list[InputVar]]]
    ) -> tuple[list[ExprRef] | None, list[BoolRef]]:
        """
        Greedily makes the given functions (domain, inputs) callable together: a set
        of functions is callable in a concrete state y iff ∃y ∃x_1…x_k ∧ Succ_i(y, x_i),
        a purely existential query, with a copy of the inputs for each function.
        Returns the concrete state, if any, and the conjunction of the copies.
        """
        witnesses: list[BoolRef] = []
        for domain, inputs in functions:
            copy = self.copy(self.obligation(domain, inputs))
            status, _ = self.meter.check(self.solver, witnesses + [copy], [])
            if status == sat:
                witnesses.append(copy)
        status, y = self.candidate(witnesses)
        return (y if status == sat else None), witnesses

    def widen(
        self, measures: list["Measure"], witnesses: list[BoolRef]
    ) -> list[ExprRef] | None:
        """
        Greedily frees the most significant fixed bits of the inputs of the callable
        functions, keeping the functions made callable so far: a set of bits P of an
        input x is free with two witnesses, x & P == P and x & P == 0, which are again
        an existential query. For each input, the longest prefix of its fixed bits
        (from the most significant one) is found by binary search, after checking that
        the first one can be freed. Returns the new concrete state, if any.
        """
        budget = MAX_WIDEN_QUERIES
        witnesses = list(witnesses)
        y_star = None

        def attempt(m: "Measure", i: InputVar, bits: list[int], n: int) -> bool:
            nonlocal budget, y_star
            budget -= 1
            prefix = BitVecVal(sum(1 << b for b in bits[:n]), i.term.size())
            zero = BitVecVal(0, i.term.size())
            ob = self.obligation(m.domain, m.inputs)
            ones = self.copy(ob, lambda r: r(i.term) & prefix == prefix)
            zeros = self.copy(ob, lambda r: r(i.term) & prefix == zero)
            status, y = self.candidate(witnesses + [ones, zeros])
            if status != sat:
                return False
            witnesses.extend([ones, zeros])
            y_star = y
            return True

        callable_measures = [
            m for m in measures if m.entropy.status == CALLABLE and m.fixed is not None
        ]
        for m in callable_measures:
            for i, fixed in zip(m.inputs, m.fixed, strict=True):
                if budget <= 0:
                    return y_star
                bits = [b for b in reversed(range(i.lo, i.hi + 1)) if fixed >> b & 1]
                if not bits or not attempt(m, i, bits, 1):
                    continue
                if len(bits) == 1 or attempt(m, i, bits, len(bits)):
                    continue
                lo, hi = 1, len(bits)
                while hi - lo > 1 and budget > 0:
                    mid = (lo + hi) // 2
                    if attempt(m, i, bits, mid):
                        lo = mid
                    else:
                        hi = mid

        return y_star

    def kill(
        self, functions: list[tuple[BoolRef, list[InputVar]]], y0: list[ExprRef]
    ) -> tuple[list[ExprRef], list[Obligation], list[BoolRef]]:
        """
        Greedily makes the given functions (domain, inputs) not callable; returns the
        concrete state, and the obligations and conditions learned for it.
        """
        obligations: list[Obligation] = []
        learned: list[BoolRef] = []
        y_star = y0
        budget = [(MAX_KILL_ROUNDS + 1) * len(functions)]

        for domain, inputs in functions:
            ob = self.obligation(domain, inputs)
            y, new = self.cegis(obligations + [ob], learned, MAX_KILL_ROUNDS, budget)
            if y is not None:
                obligations.append(ob)
                learned += new
                y_star = y

        return y_star, obligations, learned

    def shrink(
        self,
        measures: list[Measure],
        obligations: list[Obligation],
        learned: list[BoolRef],
    ) -> tuple[list[ExprRef] | None, list[Obligation], list[BoolRef]]:
        """
        Greedily fixes to 0 the most significant free bits of the inputs of the callable
        functions (bounds like `x <= cap`), keeping the functions killed so far not
        callable. For each input, the longest prefix of its free bits (from the most
        significant one) that can be zeroed is found by binary search, after checking
        that the first one can. msg.sender is left out: its restrictions come from the
        state (owners, roles), and are already fixed in the concrete state.

        Returns the new concrete state, if any, and the obligations and conditions
        learned for it.
        """
        budget = [MAX_SHRINK_ROUNDS]
        y_star = None
        obligations, learned = list(obligations), list(learned)

        def attempt(m: Measure, i: InputVar, bits: list[int], n: int) -> bool:
            nonlocal y_star, learned
            prefix = sum(1 << b for b in bits[:n])
            width = i.term.size()
            nonzero = i.term & BitVecVal(prefix, width) != BitVecVal(0, width)
            ob = self.obligation(m.domain, m.inputs, nonzero)
            y, new = self.cegis(
                obligations + [ob],
                learned,
                MAX_SHRINK_ROUNDS_PER_ATTEMPT,
                budget,
                quantified=False,
            )
            if y is None:
                return False
            obligations.append(ob)
            learned = learned + new
            y_star = y
            return True

        callable_measures = [
            m for m in measures if m.entropy.status == CALLABLE and m.fixed is not None
        ]
        callable_measures.sort(key=lambda m: -m.entropy.free_bits)

        for m in callable_measures:
            for i, fixed in zip(m.inputs, m.fixed, strict=True):
                if budget[0] <= 0:
                    return y_star, obligations, learned
                if i.kind == "sender":
                    continue

                free = i.mask & ~fixed
                bits = [b for b in reversed(range(i.lo, i.hi + 1)) if free >> b & 1]
                if not bits or not attempt(m, i, bits, 1):
                    continue
                if len(bits) == 1 or attempt(m, i, bits, len(bits)):
                    continue

                # bits[:lo] can be zeroed, bits[:hi] cannot
                lo, hi = 1, len(bits)
                while hi - lo > 1 and budget[0] > 0:
                    mid = (lo + hi) // 2
                    if attempt(m, i, bits, mid):
                        lo = mid
                    else:
                        hi = mid

        return y_star, obligations, learned


#
# the search
#


@dataclass
class Step:
    """A transaction of a sequence, for the report."""

    label: str
    inputs: list[InputVar]
    # the time of the transaction, and of the previous one (or of setUp)
    timestamp: Word
    prev_timestamp: Word
    # --call-failure: the calls made to fail in the transaction, by their site
    failures: tuple[str, ...] = ()


@dataclass
class Node:
    ex: Exec
    depth: int
    steps: list[Step]
    # the timestamp of the state the last transaction was sent from (None for setUp)
    prev_timestamp: Word | None = None
    # the values of the state variables of the measured concrete state (--entropy-concrete)
    fixed: list[BoolRef] | None = None
    # the state the last transaction was sent from
    parent: "Node | None" = None
    # actors: the domain of each (actor, function) right, for the timeline of a witness
    rights: list[tuple[str, BoolRef]] | None = None
    # the probes of a setUp state, run by the discovery of the actors
    probes: list[Probe] | None = None
    # what the measured concrete state satisfies, and how to measure it again (polish)
    obligations: list[Obligation] | None = None
    learned: list[BoolRef] | None = None
    measured: tuple[list[Probe], list[BoolRef | None], list[str | None]] | None = None

    def chain(self) -> list["Node"]:
        """The states of the sequence, from setUp to this one."""
        chain, node = [], self
        while node is not None:
            chain.append(node)
            node = node.parent
        return chain[::-1]


@dataclass
class EntropyReport:
    contract: str
    max_depth: int
    objective: str
    inputs: list[str]
    concrete: bool
    # the senders whose rights are measured separately (empty without named actors)
    actors: list[ActorInfo] = field(default_factory=list)
    # the privileged rights of setUp: callable by some actors only
    privileged: list[str] = field(default_factory=list)
    # states measured, and states found infeasible
    states: int = 0
    infeasible: int = 0
    queries: int = 0
    unknown_queries: int = 0
    time: float = 0.0
    # the lowest-entropy states, lowest first
    best: list[StateEntropy] = field(default_factory=list)
    # the lowest-entropy state of each depth
    per_depth: list[StateEntropy] = field(default_factory=list)
    # --entropy-maxsetup: the state of maximal entropy the search starts from, and the
    # values of the symbols of setUp it gives (svm.create*, vm.addr)
    maxsetup: StateEntropy | None = None
    setup_values: list[str] = field(default_factory=list)
    # actors: the rights gained since the reference (e.g. anyone can mint), each with
    # the shortest sequence found
    escalations: list[Escalation] = field(default_factory=list)
    # --entropy-exclude: the target functions excluded, e.g. "Vault.renounceAdmin()"
    excluded: list[str] = field(default_factory=list)


class EntropySearch:
    def __init__(self, args: DolmosConfig, contract_name: str, hooks: EntropyHooks):
        self.args = args
        self.contract_name = contract_name
        self.hooks = hooks
        # from Prague, the accounts delegated with EIP-7702 are not contracts
        evm_version = resolve_evm_version(args.evm_version)
        self.eip7702 = is_at_least(evm_version, "prague")
        self.objective = args.entropy_objective
        self.concrete = args.entropy_concrete
        self.meter = EntropyMeter(args)
        self.visited: set[bytes] = set()

        # the actors (named ones, then anyone), see discover_actors()
        self.actors: list[Actor] = [Actor(ANYONE, None, "any sender")]
        self.named: list[Actor] = []

        # the rights of the setUp states (or of the maximal setup), and the privileged
        # ones among them
        self.rights_ref: set[str] = set()
        self.privileged_ref: set[str] = set()

        # --entropy-maxsetup: the transactions leading to the maximal setup
        self.setup_steps = 0

        # right gained -> (depth, node, state) of the first state where it is
        self.gains: dict[str, tuple[int, Node, StateEntropy]] = {}

        # --entropy-exclude: the functions excluded, and the patterns that matched
        self.excluded: set[str] = set()
        self.matched: set[str] = set()

        # (key, state, node), lowest first
        self.best: list[tuple[tuple, StateEntropy, Node]] = []
        self.per_depth: dict[int, tuple[tuple, StateEntropy, Node]] = {}

    @property
    def with_actors(self) -> bool:
        return bool(self.named)

    @property
    def eoa_senders(self) -> bool:
        # the target senders are taken as given
        return not self.hooks.target_senders

    def run(self, setup_exs: list[Exec], max_depth: int) -> EntropyReport:
        start = time.perf_counter()
        report = EntropyReport(
            contract=self.contract_name,
            max_depth=max_depth,
            objective=self.objective,
            inputs=list(self.args.entropy_inputs),
            concrete=self.concrete,
        )

        # setup states have been sliced by run_setup()
        frontier = []
        for setup_ex in setup_exs:
            state_id = get_state_id(setup_ex)
            if state_id not in self.visited:
                self.visited.add(state_id)
                setup_timestamp = setup_ex.block.timestamp
                set_next_timestamp(setup_ex, 0, setup_timestamp)
                frontier.append(Node(setup_ex, 0, [], prev_timestamp=setup_timestamp))

        self.discover_actors(frontier)

        if self.args.entropy_maxsetup:
            frontier = self.max_setup(frontier, report)

        if self.with_actors:
            report.actors = [
                ActorInfo(
                    a.name, "-" if a.addr is None else render_address(a.addr), a.source
                )
                for a in self.actors
            ]

        beam = self.args.entropy_beam
        for depth in range(max_depth + 1):
            expand = depth < max_depth
            visited: list[tuple[StateEntropy, Node, list[tuple[bytes, Node]]]] = []

            for idx, node in enumerate(frontier):
                self.update_status(depth, idx, len(frontier), report)
                state, children = self.visit(node, expand)
                if state is None:
                    report.infeasible += 1
                    continue
                report.states += 1
                visited.append((state, node, children))

            # the privileges are relative to the setUp states
            if depth == 0:
                self.set_reference([state for state, _, _ in visited])

            # (key, children) of each measured state
            measured: list[tuple[tuple, list[tuple[bytes, Node]]]] = []
            for state, node, children in visited:
                self.annotate(state)
                for right in state.gained:
                    if right not in self.gains:
                        self.gains[right] = (state.depth, node, state)
                key = entropy_key(state, self.objective)
                self.record(key, state, node)
                measured.append((key, children))

            if not expand:
                break

            if beam > 0:
                measured.sort(key=lambda x: x[0])
                measured = measured[:beam]

            frontier = []
            for _, children in measured:
                for state_id, child in children:
                    if state_id not in self.visited:
                        self.visited.add(state_id)
                        frontier.append(child)

            if not frontier:
                break

        report.privileged = sorted(self.privileged_ref)
        if report.maxsetup is not None:
            self.annotate(report.maxsetup)
        report.best = [state for _, state, _ in self.best]
        report.per_depth = [self.per_depth[d][1] for d in sorted(self.per_depth)]

        # concrete sequences for the reported states
        reported = {id(state): node for _, state, node in self.best}
        reported.update({id(s): n for _, s, n in self.per_depth.values()})
        for state in report.best + report.per_depth:
            if state.witness is None and (node := reported.get(id(state))):
                self.polish(node, state)
                state.witness, state.timeline = self.witness(node)

        witnesses: dict[int, list[str] | None] = {}
        for right, (depth, node, state) in sorted(self.gains.items()):
            if id(node) not in witnesses:
                if state.witness is None:
                    self.polish(node, state, keep_gained=True)
                witnesses[id(node)] = self.witness(node)[0]
            report.escalations.append(Escalation(right, depth, witnesses[id(node)]))

        report.excluded = sorted(self.excluded)
        for pattern in self.args.entropy_exclude:
            if pattern not in self.matched:
                warn(f"--entropy-exclude: no target function matches {pattern!r}")

        report.queries = self.meter.queries
        report.unknown_queries = self.meter.unknown_queries
        report.time = time.perf_counter() - start
        return report

    def update_status(self, depth: int, idx: int, total: int, report: EntropyReport):
        best = (
            f" | lowest: {color_info(self.describe_key(self.best[0][1]))}"
            if self.best
            else ""
        )
        ui.update_status(
            f"{self.contract_name}: entropy search | "
            f"depth: {color_info(depth)} | "
            f"states: {color_info(f'{idx}/{total}')} | "
            f"measured: {color_info(report.states)}{best}"
        )

    def describe_key(self, state: StateEntropy) -> str:
        text = f"{state.callable}/{state.targets} callable"
        if state.free_bits is not None:
            text += f", {state.free_bits} bits"
        if state.privileges is not None:
            text += f", {state.privileges}/{state.privileges_total} privileges"
        return text

    def record(self, key: tuple, state: StateEntropy, node: Node) -> None:
        top = self.args.entropy_top
        if top > 0:
            self.best.append((key, state, node))
            self.best.sort(key=lambda x: x[0])
            del self.best[top:]

        if (prev := self.per_depth.get(state.depth)) is None or key < prev[0]:
            self.per_depth[state.depth] = (key, state, node)

    #
    # actors
    #

    def run_probes(self, ex: Exec) -> list[Probe]:
        """Executes every target function from the state, but the excluded ones."""
        probes: list[Probe] = []
        for addr in sorted(self.hooks.target_contracts(ex), key=int_of):
            for target in self.hooks.target_functions(ex, addr):
                if (
                    pattern := excluded_by(target, self.args.entropy_exclude)
                ) is not None:
                    self.excluded.add(f"{target.contract_name}.{target.fun_info.sig}")
                    self.matched.add(pattern)
                    continue
                env = self.hooks.tx_env(ex, addr)
                probes.append(run_probe(self.args, ex, target, env, self.eoa_senders))
        return probes

    def discover_actors(self, nodes: list[Node]) -> None:
        """
        The actors, in this order: the --entropy-actors and, with --entropy-auto-actors,
        the target senders, the labeled accounts of setUp (vm.label, makeAddr) and the
        senders that are the only ones (at most MAX_AUTO_SENDERS) allowed to call a
        target function in a setUp state (e.g. the owner). Anyone stands for every other
        sender, unless the target senders are all named actors.
        """
        if not nodes:
            return
        setup_ex = nodes[0].ex
        labels = list(setup_ex.labels)
        named: list[Actor] = []

        def label_of(addr: ExprRef) -> str | None:
            for labeled, label in reversed(labels):
                if same_address(labeled, addr):
                    return label
            return None

        def name_of(addr: ExprRef) -> str:
            if (label := label_of(addr)) is not None:
                return label
            addr = simplify(addr)
            if is_bv_value(addr):
                key = hexify(addr)
                if (name := DeployAddressMapper().get_deployed_contract(key)) != key:
                    return name
            return render_address(addr)

        def add(name: str, addr: ExprRef, source: str) -> None:
            addr = addr_term(addr)
            if any(same_address(a.addr, addr) for a in named):
                return
            if name in {a.name for a in named} or name == ANYONE:
                name = f"{name}@{render_address(addr)}"
            named.append(Actor(name, addr, source))

        for entry in self.args.entropy_actors:
            name, _, address = entry.partition("=")
            if address:
                add(name, BitVecVal(int(address, 16), 160), "option")
                continue
            matches = [a for a, label in reversed(labels) if label == name]
            if not matches:
                raise ValueError(
                    f"--entropy-actors: no address labeled {name!r} in setUp "
                    "(vm.label, makeAddr); give it as name=0x..."
                )
            add(name, matches[0], "option")

        if self.args.entropy_auto_actors:
            for addr in self.hooks.target_senders:
                add(name_of(addr_term(addr)), addr, "target sender")

            # the latest label of each account, in the order of the labels
            for addr, label in labels:
                if (
                    not has_code(setup_ex, addr, self.eip7702)
                    and label_of(addr) == label
                ):
                    add(label, addr, "label")

            for node in nodes:
                node.probes = self.run_probes(node.ex)
                solver, _ = self.meter.open_state(node.ex)
                try:
                    for probe in node.probes:
                        domain = self.meter.domain(node.ex, probe)
                        if domain is None:
                            continue
                        for value in self.only_senders(solver, probe, domain, named):
                            add(name_of(value), value, "auto")
                finally:
                    solver.reset()

        self.named = named
        self.actors = list(named)

        # anyone: unless every target sender is a named actor
        covered = all(
            any(same_address(addr_term(t), a.addr) for a in named)
            for t in self.hooks.target_senders
        )
        if not (self.hooks.target_senders and covered):
            self.actors.append(Actor(ANYONE, None, "any other sender"))

    def only_senders(
        self, solver: Solver, probe: Probe, domain: BoolRef, named: list[Actor]
    ) -> list[ExprRef]:
        """
        The senders allowed to call a function, if they are at most MAX_AUTO_SENDERS
        concrete addresses, besides the named actors; [] otherwise.
        """
        sender = z3_term(probe.env.msg_sender)
        found: list[ExprRef] = []
        excluded: list[BoolRef] = []
        for _ in range(MAX_AUTO_SENDERS + 1):
            terms = [sender] + [a.addr for a in named]
            status, values = self.meter.check(solver, [domain] + excluded, terms)
            if status == unsat:
                return found
            if status != sat:
                return []
            value = values[0].as_long()
            actor = next(
                (
                    a
                    for a, v in zip(named, values[1:], strict=True)
                    if v.as_long() == value
                ),
                None,
            )
            if actor is not None:
                excluded.append(sender != actor.addr)
            else:
                found.append(BitVecVal(value, 160))
                excluded.append(sender != found[-1])
        return []

    def set_reference(self, states: list[StateEntropy]) -> None:
        """
        The rights of the setUp states, and the privileged ones: the functions some
        actor can call and some other cannot (e.g. the admin can pause, anyone cannot).
        """
        if not self.with_actors:
            return
        everyone = {a.name for a in self.actors}
        for state in states:
            callers: dict[tuple, set[str]] = {}
            for f in state.functions:
                if f.counted:
                    self.rights_ref.add(f.right)
                    callers.setdefault((f.contract, f.address, f.function), set()).add(
                        f.actor
                    )
            for f in state.functions:
                actors = callers.get((f.contract, f.address, f.function), set())
                if f.counted and actors != everyone:
                    self.privileged_ref.add(f.right)

    def annotate(self, state: StateEntropy) -> None:
        """The privileges of setUp still held in the state, the rights lost and gained."""
        if not self.with_actors:
            return
        rights = {f.right for f in state.functions if f.counted}
        state.privileges = len(self.privileged_ref & rights)
        state.privileges_total = len(self.privileged_ref)
        state.lost = sorted(self.privileged_ref - rights)
        state.gained = sorted(rights - self.rights_ref)

    #
    # states
    #

    def visit(
        self, node: Node, expand: bool, maximize: bool = False
    ) -> tuple[StateEntropy | None, list[tuple[bytes, Node]]]:
        """
        Measures a state, in its concrete state of minimal entropy (or of maximal
        entropy, with `maximize`), and returns its successors if `expand` is set.
        """
        ex = node.ex
        solver, feasibility = self.meter.open_state(ex)

        try:
            if feasibility == unsat:
                return None, []

            # execute every target function from the state, then split each into the
            # rights of the actors: (function index, actor, domain)
            probes = node.probes if node.probes is not None else self.run_probes(ex)
            node.probes = None
            domains = [self.meter.domain(ex, probe) for probe in probes]

            rights: list[tuple[int, Actor, BoolRef | None]] = []
            for idx, (probe, domain) in enumerate(zip(probes, domains, strict=True)):
                sender = z3_term(probe.env.msg_sender)
                for actor in self.actors:
                    cond = actor.cond(sender, self.named)
                    if domain is not None and cond is not None:
                        rights.append((idx, actor, smt_and([domain, cond])))
                    else:
                        rights.append((idx, actor, domain))
            # a named actor is the sender: its bits are not part of the domain
            right_probes = [
                probes[idx]
                if actor.addr is None
                else dataclasses.replace(
                    probes[idx],
                    inputs=[i for i in probes[idx].inputs if i.kind != "sender"],
                )
                for idx, actor, _ in rights
            ]
            right_domains = [domain for _, _, domain in rights]

            def name_actors(functions: list[FunctionEntropy]) -> None:
                if self.with_actors:
                    for f, (_, actor, _) in zip(functions, rights, strict=True):
                        f.actor = actor.name

            concrete = (self.concrete or maximize) and feasibility == sat
            if concrete:
                # callable in some concrete state of the symbolic state
                union = [
                    self.meter.measure(solver, p, d, full=False).entropy
                    for p, d in zip(right_probes, right_domains, strict=True)
                ]
                name_actors(union)
                measure = self.measure_max if maximize else self.measure_concrete
                measures, node.fixed = measure(
                    solver, node, right_probes, right_domains, union
                )
                node.measured = (
                    right_probes,
                    right_domains,
                    [f.actor for f in union],
                )
                counted = [f.counted for f in union]
            else:
                measures = self.measure_all(solver, right_probes, right_domains, [])
                counted = [m.entropy.counted for m in measures]
            name_actors([m.entropy for m in measures])

            if self.with_actors:
                node.rights = [
                    (m.entropy.right, domain)
                    for m, domain in zip(measures, right_domains, strict=True)
                    if domain is not None
                ]

            # the functions callable by some actor in some concrete state extend the
            # sequences
            extend = [False] * len(probes)
            for (idx, _, _), ok in zip(rights, counted, strict=True):
                extend[idx] = extend[idx] or ok

            children: list[tuple[bytes, Node]] = []
            if expand:
                for probe, ok in zip(probes, extend, strict=True):
                    if ok and not probe.target.view:
                        step = Step(
                            probe.target.label,
                            probe.inputs,
                            ex.block.timestamp,
                            node.prev_timestamp,
                        )
                        for post_ex in probe.successes:
                            children.append(self.successor(node, post_ex, step))

            state = self.state_entropy(node, [m.entropy for m in measures])
            state.setup_steps = self.setup_steps
            state.feasibility = "sat" if feasibility == sat else "unknown"
            # None: no concrete state could be chosen, the union was measured
            state.concrete = concrete and node.fixed is not None
            return state, children

        finally:
            solver.reset()

    def measure_all(
        self,
        solver: Solver,
        probes: list[Probe],
        domains: list[BoolRef | None],
        fixed: list[BoolRef],
    ) -> list[Measure]:
        solver.push()
        try:
            solver.add(*fixed)
            return [
                self.meter.measure(solver, probe, domain)
                for probe, domain in zip(probes, domains, strict=True)
            ]
        finally:
            solver.pop()

    def measure_concrete(
        self,
        solver: Solver,
        node: Node,
        probes: list[Probe],
        domains: list[BoolRef | None],
        union: list[FunctionEntropy],
    ) -> tuple[list[Measure], list[BoolRef] | None]:
        """Measures the concrete state of minimal entropy found in the symbolic state."""
        concretizer = self.concretizer(solver, node)
        if concretizer.trivial:
            return self.measure_all(solver, probes, domains, []), []

        status, y0 = concretizer.candidate([])
        if status != sat:
            return self.measure_all(solver, probes, domains, []), None

        # the rights callable in some concrete state are candidates to be killed, the
        # privileged ones first
        killable = [
            (d, p.inputs, f.right in self.privileged_ref)
            for p, d, f in zip(probes, domains, union, strict=True)
            if f.status == CALLABLE
        ]
        killable.sort(key=lambda x: not x[2])
        y_star, obligations, learned = concretizer.kill(
            [(d, inputs) for d, inputs, _ in killable], y0
        )
        fixed = concretizer.fix(y_star)
        measures = self.measure_all(solver, probes, domains, fixed)

        if self.objective != "callable":
            y_shrunk, shrunk_obligations, shrunk_learned = concretizer.shrink(
                measures, obligations, learned
            )
            if y_shrunk is not None:
                fixed_shrunk = concretizer.fix(y_shrunk)
                shrunk = self.measure_all(solver, probes, domains, fixed_shrunk)
                actors = [f.actor for f in union]
                if self.key_of(shrunk, actors) < self.key_of(measures, actors):
                    measures, fixed = shrunk, fixed_shrunk
                    obligations, learned = shrunk_obligations, shrunk_learned

        node.obligations, node.learned = obligations, learned
        return measures, fixed

    def measure_max(
        self,
        solver: Solver,
        node: Node,
        probes: list[Probe],
        domains: list[BoolRef | None],
        union: list[FunctionEntropy],
    ) -> tuple[list[Measure], list[BoolRef] | None]:
        """Measures the concrete state of maximal entropy found in the symbolic state."""
        concretizer = self.concretizer(solver, node)
        if concretizer.trivial:
            return self.measure_all(solver, probes, domains, []), []

        callable_rights = [
            (d, p.inputs)
            for p, d, f in zip(probes, domains, union, strict=True)
            if f.status == CALLABLE
        ]
        y, witnesses = concretizer.grow(callable_rights)
        if y is None:
            status, y = concretizer.candidate([])
            if status != sat:
                return self.measure_all(solver, probes, domains, []), None
        fixed = concretizer.fix(y)
        measures = self.measure_all(solver, probes, domains, fixed)

        if self.objective != "callable":
            y_wide = concretizer.widen(measures, witnesses)
            if y_wide is not None:
                fixed_wide = concretizer.fix(y_wide)
                wide = self.measure_all(solver, probes, domains, fixed_wide)
                actors = [f.actor for f in union]
                key = max_key(self.state_of(node, measures, actors), self.objective)
                wide_key = max_key(self.state_of(node, wide, actors), self.objective)
                if wide_key > key:
                    measures, fixed = wide, fixed_wide

        return measures, fixed

    def max_setup(self, frontier: list[Node], report: EntropyReport) -> list[Node]:
        """
        --entropy-maxsetup: the state of maximal entropy among the setUp states, in
        their concrete states of maximal entropy (the values of the symbols of setUp),
        and among the states reachable with up to --entropy-maxsetup-depth
        transactions. Its concrete values are fixed, and the search starts from it.
        """
        max_depth = self.args.entropy_maxsetup_depth
        visited = set(self.visited)
        best: tuple[tuple, StateEntropy, Node] | None = None

        for depth in range(max_depth + 1):
            expand = depth < max_depth
            next_frontier: list[Node] = []
            for idx, node in enumerate(frontier):
                ui.update_status(
                    f"{self.contract_name}: maximal setup | "
                    f"depth: {color_info(depth)} | "
                    f"states: {color_info(f'{idx}/{len(frontier)}')}"
                )
                state, children = self.visit(node, expand, maximize=True)
                if state is None:
                    continue
                key = max_key(state, self.objective)
                if best is None or key > best[0]:
                    best = (key, state, node)
                for state_id, child in children:
                    if state_id not in visited:
                        visited.add(state_id)
                        next_frontier.append(child)
            frontier = next_frontier
            if not frontier:
                break

        if best is None:
            return []

        _, state, node = best
        state.witness, state.timeline = self.witness(node)
        report.maxsetup = state
        report.setup_values = self.setup_values(node)

        # the search starts from the concrete maximal setup
        for cond in node.fixed or []:
            node.ex.path.append(cond)
        # the slice of the state, for the branching of the next transactions, now
        # includes the values
        node.ex.path.sliced = None
        node.ex.path_slice()
        root = Node(
            node.ex,
            0,
            node.steps,
            prev_timestamp=node.prev_timestamp,
            parent=node.parent,
            rights=node.rights,
        )
        self.setup_steps = len(node.steps)
        self.visited = {get_state_id(node.ex)}
        return [root]

    def setup_values(self, node: Node) -> list[str]:
        """The values of the symbols of setUp (svm.create*, vm.addr) in the state."""
        values = {}
        for cond in node.fixed or []:
            # `v == value` may be built as `value == v` (reflected __eq__ of numerals)
            term, value = cond.arg(0), cond.arg(1)
            if is_bv_value(term) or is_true(term) or is_false(term):
                term, value = value, term
            values[term.get_id()] = (term, value)

        def actor_of(value: ExprRef) -> str | None:
            for a in self.named:
                addr = simplify(a.addr)
                if not is_bv_value(addr) and addr.get_id() in values:
                    addr = values[addr.get_id()][1]
                if is_bv_value(addr) and addr.as_long() == simplify(value).as_long():
                    return a.name
            return None

        rendered = []
        for term, value in values.values():
            if is_app(term) and term.decl().name() == "f_vmaddr":
                continue  # the address of an account: shown as its actor
            symbol = setup_symbol_name(str(term))
            if symbol is None:
                continue
            name, typ = symbol
            if is_bool(value):
                text = "true" if is_true(value) else "false"
            elif typ == "bool":
                text = "true" if value.as_long() else "false"
            elif typ == "address" and (actor := actor_of(value)) is not None:
                text = actor
            else:
                text = render_number(value.as_long())
            rendered.append(f"{name}={text}")
        return sorted(rendered)

    def concretizer(self, solver: Solver, node: Node) -> Concretizer:
        accounts = [a.addr for a in self.named]
        return Concretizer(self.meter, solver, node.ex, node.prev_timestamp, accounts)

    def key_of(self, measures: list[Measure], actors: list[str | None]) -> tuple:
        state = self.state_of(Node(None, 0, []), measures, actors)
        return entropy_key(state, self.objective)

    def state_of(
        self, node: Node, measures: list[Measure], actors: list[str | None]
    ) -> StateEntropy:
        functions = [m.entropy for m in measures]
        for f, actor in zip(functions, actors, strict=True):
            f.actor = actor
        state = self.state_entropy(node, functions)
        self.annotate(state)
        return state

    def polish(
        self, node: Node, state: StateEntropy, keep_gained: bool = False
    ) -> None:
        """
        Looks for a more readable concrete state for the witness of a reported state:
        no delays between the transactions, and the inputs of the previous transactions
        at 0 or 1, one at a time, while the obligations of the measured concrete state
        still hold; it replaces the measured one only if its measure is the same.
        """
        if not (node.fixed and node.measured and node.obligations is not None):
            return

        solver, _ = self.meter.open_state(node.ex)
        try:
            concretizer = self.concretizer(solver, node)
            if concretizer.trivial:
                return

            budget = [MAX_POLISH_ROUNDS]

            def holds(prefer: list[BoolRef]) -> list[ExprRef] | None:
                # the learned conditions are only necessary: refine again
                y, _ = concretizer.cegis(
                    node.obligations, node.learned + prefer, MAX_KILL_ROUNDS, budget
                )
                return y

            # no delays: each transaction at the time of the previous one
            delays = [
                as_term(c.ex.block.timestamp) == as_term(c.prev_timestamp)
                for c in node.chain()[:-1]
                if c.prev_timestamp is not None
            ]
            prefer: list[BoolRef] = []
            y = None
            if delays and (found := holds(delays)) is not None:
                prefer, y = delays, found

            for step in node.steps:
                for i in step.inputs:
                    if i.kind == "sender":
                        continue
                    for value in (0, 1):
                        small = i.term == BitVecVal(value, i.term.size())
                        if (found := holds(prefer + [small])) is not None:
                            prefer, y = prefer + [small], found
                            break

            if y is None:
                return

            probes, domains, actors = node.measured
            fixed = concretizer.fix(y)
            measures = self.measure_all(solver, probes, domains, fixed)
            polished = self.state_of(node, measures, actors)
            if entropy_key(polished, self.objective) != entropy_key(
                state, self.objective
            ):
                return
            if keep_gained and not set(state.gained) <= set(polished.gained):
                return

            node.fixed = fixed
            kept = ("feasibility", "concrete", "witness", "timeline", "setup_steps")
            for f in dataclasses.fields(StateEntropy):
                if f.name not in kept:
                    setattr(state, f.name, getattr(polished, f.name))
        finally:
            solver.reset()

    @staticmethod
    def state_entropy(node: Node, functions: list[FunctionEntropy]) -> StateEntropy:
        counted = [f for f in functions if f.counted]
        bits = [f.free_bits for f in counted]
        measured = all(b is not None for b in bits)
        total = log2_sum_exp2(bits) if measured else None
        if not measured and counted:
            # --entropy-objective callable: H = log2(number of callable functions)
            total = math.log2(len(counted))
        return StateEntropy(
            depth=node.depth,
            sequence=[step.label for step in node.steps],
            callable=len(counted),
            targets=len(functions),
            free_bits=sum(bits) if measured else None,
            total_entropy=total,
            unknown=sum(f.status == UNKNOWN for f in functions),
            functions=functions,
        )

    def successor(self, node: Node, post_ex: Exec, step: Step) -> tuple[bytes, Node]:
        """Prepares a post state as a new frontier state, as invariant testing does."""
        pre_ex = node.ex
        depth = node.depth + 1

        post_ex.call_sequence = pre_ex.call_sequence + [post_ex.context]

        # --call-failure: the calls made to fail on this path are part of the witness
        if failures := post_ex.context.injected_failures:
            step = Step(
                step.label, step.inputs, step.timestamp, step.prev_timestamp, failures
            )

        post_ex.path_slice()
        state_id = get_state_id(post_ex)
        set_next_timestamp(post_ex, depth, pre_ex.block.timestamp)

        return state_id, Node(
            post_ex,
            depth,
            node.steps + [step],
            prev_timestamp=pre_ex.block.timestamp,
            parent=node,
        )

    def witness(self, node: Node) -> tuple[list[str] | None, list[TimelineStep] | None]:
        """
        Concrete inputs of a sequence of transactions reaching the measured state and,
        with actors, the rights each transaction made the actors lose or gain, in the
        concrete states of the sequence.
        """
        if not node.steps:
            return [], [] if self.with_actors else None

        chain = node.chain()

        # the variables of the states of the sequence, for the timeline
        chain_vars: dict[int, ExprRef] = {}
        if self.with_actors:
            for c in chain:
                for v in self.concrete_terms(c):
                    chain_vars.setdefault(v.get_id(), v)

        solver, _ = self.meter.open_state(node.ex)
        try:
            terms = []
            for step in node.steps:
                terms += [i.term for i in step.inputs]
                terms += [as_term(step.timestamp), as_term(step.prev_timestamp)]
            terms += [a.addr for a in self.named]
            terms += list(chain_vars.values())
            status, values = self.meter.check(solver, node.fixed or [], terms)
            if status != sat:
                return None, None
        finally:
            solver.reset()

        values = list(values)
        num_steps = len(terms) - len(self.named) - len(chain_vars)
        step_values = iter(v.as_long() for v in values[:num_steps])
        actor_values = values[num_steps : num_steps + len(self.named)]
        var_values = dict(
            zip(chain_vars, values[num_steps + len(self.named) :], strict=True)
        )

        lines = []
        for step in node.steps:
            inputs = {i.name: (i, next(step_values)) for i in step.inputs}
            delay = next(step_values) - next(step_values)
            accounts = {
                v.as_long(): a.name
                for a, v in zip(self.named, actor_values, strict=True)
            }
            sender = inputs["msg.sender"][1]
            by = accounts.get(sender, ANYONE) if self.with_actors else None
            lines.append(render_step(step, inputs, delay, by, accounts))

        if not self.with_actors:
            return lines, None

        rights = [self.rights_at(c, var_values) for c in chain]
        timeline = [
            TimelineStep(
                step=n,
                transaction=short_label(node.steps[n - 1].label),
                lost=sorted(rights[n - 1] - rights[n]),
                gained=sorted(rights[n] - rights[n - 1]),
            )
            for n in range(1, len(chain))
        ]
        return lines, timeline

    def concrete_terms(self, node: Node) -> list[ExprRef]:
        """The terms a concrete state of the node gives a value to."""
        terms = [v for v in state_vars(node.ex) if is_value_var(v)]
        return terms + vmaddr_terms(node.ex, [a.addr for a in self.named])

    def rights_at(self, node: Node, values: dict[int, ExprRef]) -> set[str]:
        """The rights in the concrete state of `node` given by the values."""
        solver, _ = self.meter.open_state(node.ex)
        try:
            fixed = [
                v == values[v.get_id()]
                for v in self.concrete_terms(node)
                if v.get_id() in values
            ]
            return {
                right
                for right, domain in node.rights or []
                if self.meter.check(solver, fixed + [domain], [])[0] != unsat
            }
        finally:
            solver.reset()


def setup_symbol_name(name: str) -> tuple[str, str] | None:
    """
    The name and type of a symbol created in setUp (svm.createUint256("cap"): "cap",
    "uint256"), None for the inputs and environment of the transactions.
    """
    if not name.startswith("dolmos_") or name.startswith(
        ("dolmos_block_timestamp", "dolmos_msg_", "dolmos_tx_origin")
    ):
        return None
    m = re.fullmatch(r"dolmos_(.+?)_(u?int\d*|address|bool|bytes\d*|string)_.*", name)
    return (m.group(1), m.group(2)) if m else (name.removeprefix("dolmos_"), "")


def render_number(n: int) -> str:
    """Decimal, or readable powers of 2 for the large values (2**255, 2**256-1)."""
    if n < 2**64:
        return str(n)
    for k in range(64, 257):
        if n == 2**k:
            return f"2**{k}"
        if n == 2**k - 1:
            return f"2**{k}-1"
    return hex(n)


def excluded_by(target: TargetFunction, patterns: tuple[str, ...]) -> str | None:
    """
    The first pattern of --entropy-exclude that matches the target function, if any:
    a selector (0x715018a6), or a pattern (fnmatch) of its name, its signature, or
    either after its contract name (renounceOwnership, renounce*, Vault.set*,
    Vault.setFee(uint8)).
    """
    info = target.fun_info
    selector = f"0x{info.selector}".lower() if info.selector else None
    contract = target.contract_name
    names = (info.name, info.sig, f"{contract}.{info.name}", f"{contract}.{info.sig}")
    for pattern in patterns:
        if pattern.startswith("0x"):
            if pattern == selector:
                return pattern
        elif any(fnmatchcase(name, pattern) for name in names if name):
            return pattern
    return None


def addr_term(addr) -> ExprRef:
    """An address as a 160-bit term."""
    term = z3_term(addr)
    if term is None:
        return BitVecVal(int_of(addr), 160)
    return term if term.size() == 160 else Extract(159, 0, term)


def has_code(ex: Exec, addr: ExprRef, eip7702: bool = False) -> bool:
    """Whether the address is that of a contract (see is_contract)."""
    addr = simplify(addr)
    if not is_bv_value(addr):
        return False  # vm.addr: not the address of a contract (halmos#413)
    return any(
        int_of(code_addr) == addr.as_long() and is_contract(code, eip7702)
        for code_addr, code in ex.code.items()
    )


def set_next_timestamp(ex: Exec, depth: int, prev: Word) -> None:
    """
    The next transaction happens at any time from the previous one, as in invariant
    testing; unlike invariant testing, this also holds after setUp, so that e.g. a
    function locked until a deadline is callable in the setUp state.
    """
    timestamp_name = f"dolmos_block_timestamp_depth{depth}_{uid()}"
    ex.block.timestamp = ZeroExt(192, BitVec(timestamp_name, 64))
    ex.path.append(ex.block.timestamp >= prev)


def get_state_id(ex: Exec) -> bytes:
    # same as dolmos.__main__.get_state_id: requires ex.path_slice()
    return snapshot_state(ex, include_path=True).unwrap()


#
# rendering
#


def render_value(i: InputVar, value: int, length: int | None) -> str:
    if i.typ in ("bytes", "string"):
        size = i.term.size() // 8
        data = value.to_bytes(size, "big")[: length if length is not None else size]
        if i.typ == "string":
            try:
                return repr(data.decode("utf8"))
            except UnicodeDecodeError:
                pass
        return "0x" + data.hex()

    value = (value & i.mask) >> i.lo
    if i.typ == "bool":
        return "true" if value else "false"
    if m := re.fullmatch(r"int(\d*)", i.typ):
        bits = int(m.group(1) or 256)
        if value >> (bits - 1):
            value -= 1 << bits
        return str(value)
    if i.typ in ("address",) or i.typ.startswith("bytes"):
        return hex(value)
    return str(value) if value < 2**64 else hex(value)


def render_step(
    step: Step,
    values: dict[str, tuple[InputVar, int]],
    delay: int = 0,
    by: str | None = None,
    accounts: dict[int, str] | None = None,
) -> str:
    args, env = [], []
    for name, (i, value) in values.items():
        if i.typ == "length" and name.removesuffix(".length") in values:
            continue  # shown with the content of bytes/string
        if name == "msg.sender" and by not in (None, ANYONE):
            continue  # shown as the actor
        length = None
        if (length_entry := values.get(f"{name}.length")) is not None:
            length = length_entry[1]
        if i.typ == "address" and accounts and value in accounts:
            rendered = f"{name}={accounts[value]}"
        else:
            rendered = f"{name}={render_value(i, value, length)}"
        (args if i.kind == "args" else env).append(rendered)
    if by is not None:
        env.insert(0, f"by {by}")
    if delay:
        env.append(f"(+{delay}s)")
    for site in step.failures:
        env.append(f"[the call at {site} fails]")
    contract_fun, _, sig = step.label.rpartition("::")
    fun_name = sig.split("(")[0]
    return f"{contract_fun}::{fun_name}({', '.join(args)}) {' '.join(env)}"


def describe_function(f: FunctionEntropy) -> str:
    if f.status == NOT_CALLABLE:
        return "not callable"
    parts = []
    if f.free_bits is not None:
        parts.append(f"{f.free_bits}/{f.max_bits} free bits")
        details = []
        for i in f.inputs:
            if i.name == "msg.sender" and f.actor not in (None, ANYONE):
                continue  # the actor
            if i.fixed_value is not None:
                details.append(f"{i.name}={i.fixed_value}")
            elif i.free_bits != i.width:
                details.append(f"{i.name}: {i.free_bits}/{i.width}")
        if details:
            parts.append("(" + ", ".join(details) + ")")
    else:
        parts.append("callable")
    if f.status == UNKNOWN:
        parts.append(color_warn("[unknown: counted as callable]"))
    elif f.unresolved_bits:
        parts.append(color_warn(f"[{f.unresolved_bits} bits undecided]"))
    if f.incomplete:
        parts.append(color_warn("[incomplete]"))
    return " ".join(parts)


def short_label(label: str) -> str:
    """Vault@0xaaaa0002::deposit(uint256) -> Vault.deposit(uint256)"""
    contract, _, rest = label.partition("@")
    return f"{contract}.{rest.partition('::')[2]}"


class Labels:
    """Short labels for functions and rights, unless a contract has several instances."""

    def __init__(self, report: "EntropyReport"):
        addresses: dict[str, set[str]] = {}
        for state in report.best + report.per_depth:
            for f in state.functions:
                addresses.setdefault(f.contract, set()).add(f.address)
        self.unique = all(len(a) == 1 for a in addresses.values())

    def function(self, label: str) -> str:
        return short_label(label) if self.unique else label

    def right(self, right: str) -> str:
        actor, _, label = right.partition(":")
        return f"{actor}:{self.function(label)}"

    def rights(self, rights: list[str]) -> str:
        """Grouped by actor: "admin: Vault.pause(), Vault.unpause(); alice: ..."."""
        by_actor: dict[str, list[str]] = {}
        for right in rights:
            actor, _, label = right.partition(":")
            by_actor.setdefault(actor, []).append(self.function(label))
        return "; ".join(f"{a}: {', '.join(fs)}" for a, fs in by_actor.items())


def state_row(state: StateEntropy, labels: Labels) -> list[str]:
    total = "-" if state.total_entropy is None else f"{state.total_entropy:.2f}"
    free_bits = "-" if state.free_bits is None else str(state.free_bits)
    sequence = " → ".join(labels.function(label) for label in state.sequence)
    row = [
        str(state.depth),
        f"{state.callable}/{state.targets}",
        free_bits,
        total,
    ]
    if state.privileges is not None:
        row.append(f"{state.privileges}/{state.privileges_total}")
    return row + [escape(sequence or "(setUp)")]


def print_table(
    title: str, rows: list[list[str]], ranked: bool, with_actors: bool
) -> None:
    table = Table(title=title, title_justify="left")
    columns = ["depth", "callable", "free bits", "H (bits)"]
    columns += ["privileges"] if with_actors else []
    columns += ["sequence"]
    for column in (["#"] if ranked else []) + columns:
        table.add_column(column)
    for rank, row in enumerate(rows, 1):
        table.add_row(*([str(rank)] if ranked else []), *row)
    ui.print(table)


def print_rights(state: StateEntropy, report: EntropyReport, labels: Labels) -> None:
    """The rights of the actors: a function per row, an actor per column."""
    actors = [a.name for a in report.actors]
    rows: dict[str, dict[str, FunctionEntropy]] = {}
    for f in state.functions:
        label = labels.function(f"{f.contract}@{f.address}::{f.function}")
        rows.setdefault(label, {})[f.actor] = f
    lost, gained = set(state.lost), set(state.gained)

    table = Table(title="Rights", title_justify="left")
    table.add_column("function")
    for actor in actors:
        table.add_column(escape(actor))
    for label, by_actor in rows.items():
        cells = [escape(label)]
        for actor in actors:
            f = by_actor.get(actor)
            if f is None:
                cells.append("")
            elif f.counted:
                bits = "" if f.free_bits is None else f" {f.free_bits}b"
                new = " [bold]new[/bold]" if f.right in gained else ""
                cells.append(f"[green]✓[/green]{bits}{new}")
            else:
                cells.append("✗ [bold]lost[/bold]" if f.right in lost else "✗")
        table.add_row(*cells)
    ui.print(table)


def print_state(title: str, state: StateEntropy, report: EntropyReport) -> None:
    labels = Labels(report)
    with_actors = state.privileges is not None
    what = "rights (actor, function)" if with_actors else "target functions"
    summary = f"{state.callable} of {state.targets} {what} callable"
    if state.free_bits is not None:
        summary += f", {state.free_bits} free input bits"
    if state.total_entropy is not None:
        summary += f", H <= {state.total_entropy:.2f} bits"
    print(f"\n{title} (depth {state.depth}): {summary}")
    if state.callable == 0:
        print(color_good("    no target function can be called in this state"))
    if with_actors:
        where = "the maximal setup" if report.maxsetup is not None else "setUp"
        print(
            f"    privileges of {where} still held: {state.privileges}"
            f"/{state.privileges_total}"
        )
        if state.lost:
            print(f"    lost: {labels.rights(state.lost)}")
        if state.gained:
            print(color_warn(f"    gained: {labels.rights(state.gained)}"))
    if state.feasibility != "sat":
        print(
            color_warn("    the feasibility of this state is unknown (solver timeout)")
        )

    print("Sequence:")
    lines = state.witness or state.sequence
    if not state.sequence:
        print("    (setUp state)")
    timeline = {t.step: t for t in state.timeline or []}
    for n, line in enumerate(lines, 1):
        if (
            n == state.setup_steps + 1
            and state.setup_steps
            and title != "Maximal setup"
        ):
            print("    -- from the maximal setup --")
        print(f"    {n}. {line}")
        if (t := timeline.get(n)) is not None:
            if t.lost:
                print(f"         loses  {labels.rights(t.lost)}")
            if t.gained:
                print(f"         gains  {labels.rights(t.gained)}")

    if with_actors:
        print_rights(state, report, labels)
        return

    print("Target functions:")
    functions = sorted(
        state.functions, key=lambda f: (not f.counted, f.contract, f.function)
    )
    for f in functions:
        mark = color_good("✓") if f.counted else "✗"
        print(
            f"    {mark} {f.contract}@{f.address}::{f.function}: {describe_function(f)}"
        )


def print_entropy_report(report: EntropyReport) -> None:
    print(
        f"Entropy search: {report.states} states measured"
        + (f", {report.infeasible} infeasible" if report.infeasible else "")
        + f" (depth <= {report.max_depth}, objective: {report.objective}, "
        + f"inputs: {','.join(report.inputs) or 'none'}, "
        + f"{report.queries} queries, time: {report.time:.2f}s)"
    )
    if report.excluded:
        print(f"Excluded (--entropy-exclude): {', '.join(report.excluded)}")

    with_actors = bool(report.actors)
    if with_actors:
        actors = ", ".join(
            a.name if a.address == "-" else f"{a.name} ({a.source}, {a.address})"
            for a in report.actors
        )
        print(f"Actors: {actors}")
        if report.privileged:
            where = "the maximal setup" if report.maxsetup is not None else "setUp"
            privileged = Labels(report).rights(report.privileged)
            print(f"Privileges of {where}: {privileged}")

    if report.maxsetup is not None:
        print_state("Maximal setup", report.maxsetup, report)
        if report.setup_values:
            print(f"    setUp values: {', '.join(report.setup_values)}")

    if not report.best and not report.per_depth:
        warn("entropy search: no feasible state found")
        return

    best = (
        report.best[0]
        if report.best
        else min(report.per_depth, key=lambda s: entropy_key(s, report.objective))
    )
    print_state("Lowest-entropy state", best, report)

    labels = Labels(report)
    if len(report.best) > 1:
        rows = [state_row(s, labels) for s in report.best]
        print_table("\nLowest-entropy states", rows, True, with_actors)

    if len(report.per_depth) > 1:
        rows = [state_row(s, labels) for s in report.per_depth]
        print_table("\nLowest entropy by depth", rows, False, with_actors)

    if report.escalations:
        where = "the maximal setup" if report.maxsetup is not None else "setUp"
        print(color_warn(f"\nRights gained since {where}:"))
        by_witness: dict[tuple, list[Escalation]] = {}
        for e in report.escalations:
            by_witness.setdefault(tuple(e.witness or ()), []).append(e)
        for witness, escalations in by_witness.items():
            rights = labels.rights([e.right for e in escalations])
            print(f"    {rights}, after:")
            for n, line in enumerate(witness, 1):
                print(f"        {n}. {line}")

    if report.unknown_queries:
        warn(
            f"entropy search: {report.unknown_queries} solver queries were undecided "
            "(counted as callable, or as free bits); see --entropy-solver-timeout"
        )

    incomplete = {
        f"{f.contract}.{f.function}"
        for state in report.best + report.per_depth
        for f in state.functions
        if f.incomplete
    }
    if incomplete:
        warn(
            "entropy search: some paths may be missing (loop unrolling bound, stuck "
            "paths) for: " + ", ".join(sorted(incomplete))
        )
