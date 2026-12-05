# SPDX-License-Identifier: AGPL-3.0

"""
Gas tracking (--gas-tracking) and call failure injection (--call-failure).

Both work with the default gas model, where gas is not measured: each GAS reads a
fresh symbol f_gas(n), and the gas argument of a call is otherwise ignored. A value
computed from gasleft() is a term that contains f_gas, and the gas argument of a call
says how the caller bounds the gas of the callee. See docs/gas-tracking.md and
docs/call-failure.md.
"""

from z3 import Z3_OP_UNINTERPRETED, ExprRef, is_app, is_bv_value

from dolmos.bitvec import DolmosBitVec as BV
from dolmos.logs import ErrorCode

# name of the uninterpreted function that GAS returns (see sevm.f_gas)
GAS_FUNCTION = "f_gas"

# what a term is computed from
GAS = "gas"  # a gasleft() reading
STIPEND = "stipend"  # the 2300 stipend of transfer and send
STORAGE = "storage"  # a storage read
INPUT = "input"  # the calldata of the test, or svm.create* values

STIPEND_AMOUNT = 2300

# prefixes of the symbols created for the calldata of a test and for svm.create*
INPUT_PREFIXES = ("p_", "dolmos_", "halmos_")

# kinds of gas arguments of a call, None when the call forwards gasleft() unchanged
GAS_KINDS = {
    "constant": "a constant gas amount",
    "stipend": "the 2300 stipend (transfer or send)",
    "storage": "a gas amount read from storage",
    "input": "a gas amount taken from the input",
    "derived": "a gas amount computed from gasleft()",
    "symbolic": "a symbolic gas amount",
}

#
# warning codes, documented in docs/warnings.md
#

GAS_DEPENDENT_CALL = ErrorCode("gas-dependent-call")
GAS_DEPENDENT_BRANCH = ErrorCode("gas-dependent-branch")
GAS_DELTA = ErrorCode("gas-delta")
GAS_DEPENDENT_VALUE = ErrorCode("gas-dependent-value")
GAS_DEPENDENT_STORE = ErrorCode("gas-dependent-store")
TOLERATED_CALL_FAILURE = ErrorCode("tolerated-call-failure")
WRITE_AFTER_FAILED_CALL = ErrorCode("write-after-failed-call")


class TermScanner:
    """
    Tells what a z3 term is computed from: gasleft() readings, the stipend, storage
    reads, the input. The answer is cached per subterm, so that the terms built on top
    of each other along a path are only walked once.
    """

    def __init__(self, max_cache: int = 200_000):
        # term id -> (term, tags); the term is kept so that its id is not reused
        self.cache: dict[int, tuple[ExprRef, frozenset]] = {}
        self.max_cache = max_cache

    def tags(self, term: ExprRef) -> frozenset:
        cache = self.cache
        hit = cache.get(term.get_id())
        if hit is not None:
            return hit[1]

        if len(cache) > self.max_cache:
            cache.clear()

        # post-order walk, iterative: terms can be deep
        todo: list[tuple[ExprRef, bool]] = [(term, False)]
        while todo:
            node, children_done = todo.pop()
            node_id = node.get_id()
            if node_id in cache:
                continue

            if not is_app(node):
                cache[node_id] = (node, frozenset())
                continue

            if not children_done:
                todo.append((node, True))
                for i in range(node.num_args()):
                    child = node.arg(i)
                    if child.get_id() not in cache:
                        todo.append((child, False))
                continue

            tags = set(own_tags(node))
            for i in range(node.num_args()):
                tags |= cache[node.arg(i).get_id()][1]
            cache[node_id] = (node, frozenset(tags))

        return cache[term.get_id()][1]

    def has_gas(self, value) -> bool:
        """whether the value is computed from a gasleft() reading"""
        if value.is_concrete:
            return False
        return GAS in self.tags(value.as_z3())


def own_tags(node: ExprRef) -> tuple[str, ...]:
    if is_bv_value(node):
        return (STIPEND,) if node.as_long() == STIPEND_AMOUNT else ()

    decl = node.decl()
    if decl.kind() != Z3_OP_UNINTERPRETED:
        return ()

    name = decl.name()
    if name == GAS_FUNCTION:
        return (GAS,)
    if name.startswith("storage_"):
        return (STORAGE,)
    if name.startswith(INPUT_PREFIXES):
        return (INPUT,)
    return ()


def is_gas_reading(value) -> bool:
    """whether the value is a gasleft() reading, unchanged"""
    if value.is_concrete:
        return False
    term = value.as_z3()
    return is_app(term) and term.decl().name() == GAS_FUNCTION


def gas_kind(gas: BV, value: BV, scanner: TermScanner) -> str | None:
    """
    How a call bounds the gas of its callee, from its gas argument and its value.
    None if the call forwards a gasleft() reading unchanged, as `addr.call(data)`.
    """
    if gas.is_concrete:
        amount = gas.value
        if amount == STIPEND_AMOUNT:
            return "stipend"
        # transfer and send pass 0 and rely on the stipend when the value is not zero
        if amount == 0 and not (value.is_concrete and value.value == 0):
            return "stipend"
        return "constant"

    if is_gas_reading(gas):
        return None

    tags = scanner.tags(gas.as_z3())
    if GAS in tags:
        return "derived"
    if STIPEND in tags:
        return "stipend"
    if STORAGE in tags:
        return "storage"
    if INPUT in tags:
        return "input"
    return "symbolic"


def describe_gas(gas: BV, kind: str) -> str:
    text = GAS_KINDS[kind]
    if kind == "constant":
        text = f"{text} ({gas.value})"
    return text


def site_of(ex) -> str:
    """where the current instruction of the path is, for the warnings"""
    from dolmos.utils import hexify

    pgm = ex.pgm
    name = getattr(pgm, "contract_name", None) if pgm is not None else None
    where = f"{name or hexify(ex.this())} pc {ex.pc}"

    insn = ex.insn
    if insn is not None and insn.source_file and insn.source_line:
        where += f" ({insn.source_file}:{insn.source_line})"

    return where
