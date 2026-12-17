# SPDX-License-Identifier: AGPL-3.0

import argparse
import os
import re
import shlex
import sys
from collections import OrderedDict
from collections.abc import Callable, Generator
from dataclasses import MISSING, dataclass, fields
from dataclasses import field as dataclass_field
from enum import Enum, IntEnum
from functools import cached_property, lru_cache
from typing import Any

import toml

from dolmos.logs import warn
from dolmos.solvers import SOLVERS, get_solver_command
from dolmos.utils import parse_time

# common strings
internal = "internal"

# groups
debugging, solver_group, build, entropy_group, experimental, deprecated = (
    "Debugging options",
    "Solver options",
    "Build options",
    "Entropy search options",
    "Experimental options",
    "Deprecated options",
)

# inputs of a transaction that can be counted in its input domain (--entropy-inputs)
ENTROPY_INPUTS = ("args", "sender", "value")


class TraceEvent(Enum):
    LOG = "LOG"
    SSTORE = "SSTORE"
    SLOAD = "SLOAD"


class ConfigSource(IntEnum):
    # no source, before defaults are applied
    void = 0

    # default value, lowest precedence
    default = 1

    # e.g. dolmos.toml
    config_file = 2

    # contract-level annotation (e.g. @custom:dolmos --some-option)
    contract_annotation = 3

    # function-level annotation (e.g. @custom:dolmos --some-option)
    function_annotation = 4

    # from command line, highest precedence
    command_line = 5


# helper to define config fields
def arg(
    help: str,
    global_default: Any,
    metavar: str | None = None,
    group: str | None = None,
    choices: list[str] | None = None,
    short: str | None = None,
    countable: bool = False,
    global_default_str: str | None = None,
    action: Callable = None,
    extra_names: list[str] | None = None,
):
    return dataclass_field(
        default=None,
        metadata={
            "help": help,
            "global_default": global_default,
            "metavar": metavar,
            "group": group,
            "choices": choices,
            "short": short,
            "extra_names": extra_names or [],
            "countable": countable,
            "global_default_str": global_default_str,
            "action": action,
        },
    )


def split_command(command: str, windows: bool = os.name == "nt") -> list[str]:
    """
    Split a command line into its arguments, like a POSIX shell.

    On Windows, backslashes are path separators rather than escape characters
    (`C:\\solvers\\yices-smt2.exe` must stay intact); quotes still group words.
    """
    if not windows:
        return shlex.split(command)
    lexer = shlex.shlex(command, posix=True)
    lexer.whitespace_split = True
    lexer.escape = ""
    return list(lexer)


def ensure_non_empty(values: list | set | dict) -> list:
    if not values:
        raise ValueError("required a non-empty list")
    return values


def parse_csv(values: str, sep: str = ",") -> Generator[Any, None, None]:
    """Parse a CSV string and return a generator of *non-empty* values."""
    return (x for _x in values.split(sep) if (x := _x.strip()))


class ParseTimeout(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        values = ParseTimeout.parse(values)
        setattr(namespace, self.dest, values)

    @staticmethod
    def parse(values: str) -> float:
        # keeping ms as the default unit for backward compatibility
        return parse_time(values, default_unit="ms")

    @staticmethod
    def unparse(value: float) -> str:
        # less than 1s, render as ms
        if value < 1:
            return f"{int(value * 1000)}ms"

        # otherwise, render as s
        return f"{int(value)}s"


class ParseCSVTraceEvent(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        values = ParseCSVTraceEvent.parse(values)
        setattr(namespace, self.dest, values)

    @staticmethod
    def parse(values: str) -> list[TraceEvent]:
        # empty list is ok
        try:
            return [TraceEvent(x) for x in parse_csv(values)]
        except ValueError as e:
            valid = ", ".join([e.value for e in TraceEvent])
            raise ValueError(f"the list of valid trace events is: {valid}") from e

    @staticmethod
    def unparse(values: list[TraceEvent]) -> str:
        return ",".join([x.value for x in values])


class ParseCSVInt(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        values = ParseCSVInt.parse(values)
        setattr(namespace, self.dest, values)

    @staticmethod
    def parse(values: str) -> list[int]:
        return ensure_non_empty([int(x) for x in parse_csv(values)])

    @staticmethod
    def unparse(values: list[int]) -> str:
        return ",".join([str(v) for v in values])


class ParseCSVEntropyInputs(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        values = ParseCSVEntropyInputs.parse(values)
        setattr(namespace, self.dest, values)

    @staticmethod
    def parse(values: str) -> tuple[str, ...]:
        # an empty list is ok: only the callable functions are counted
        names = list(dict.fromkeys(parse_csv(values)))
        if invalid := [x for x in names if x not in ENTROPY_INPUTS]:
            valid = ", ".join(ENTROPY_INPUTS)
            raise ValueError(
                f"invalid entropy inputs: {', '.join(invalid)} (valid: {valid})"
            )
        return tuple(names)

    @staticmethod
    def unparse(values: tuple[str, ...]) -> str:
        return ",".join(values)


class ParseEntropyExclude(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        values = ParseEntropyExclude.parse(values)
        setattr(namespace, self.dest, values)

    @staticmethod
    def split(text: str) -> list[str]:
        """Splits on the commas outside parentheses: f(uint256,address),g"""
        entries, depth, current = [], 0, []
        for char in text:
            if char == "," and depth == 0:
                entries.append("".join(current))
                current = []
                continue
            depth += {"(": 1, ")": -1}.get(char, 0)
            if depth < 0:
                raise ValueError(f"unbalanced parentheses: {text!r}")
            current.append(char)
        if depth != 0:
            raise ValueError(f"unbalanced parentheses: {text!r}")
        entries.append("".join(current))
        return entries

    @staticmethod
    def parse(values: str | list[str]) -> tuple[str, ...]:
        """
        Function patterns, without spaces (f(uint256, address) is f(uint256,address)),
        and selectors, as 0x<8 lowercase hex digits>; a list (dolmos.toml) is accepted.
        """
        if isinstance(values, list | tuple):
            texts = [str(v) for v in values]
        else:
            texts = [values]

        patterns = []
        for text in texts:
            for entry in ParseEntropyExclude.split(text):
                entry = "".join(entry.split())
                if not entry:
                    continue
                if entry.lower().startswith("0x"):
                    if not re.fullmatch(r"0x[0-9a-fA-F]{8}", entry):
                        raise ValueError(f"invalid selector: {entry!r} (4 bytes)")
                    entry = entry.lower()
                elif not re.fullmatch(r"[A-Za-z0-9_$.*?\[\]!(),]+", entry):
                    raise ValueError(f"invalid function pattern: {entry!r}")
                patterns.append(entry)
        return tuple(dict.fromkeys(patterns))

    @staticmethod
    def unparse(values: tuple[str, ...]) -> str:
        return ",".join(values)


class ParseCSVEntropyActors(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        values = ParseCSVEntropyActors.parse(values)
        setattr(namespace, self.dest, values)

    @staticmethod
    def parse(values: str) -> tuple[str, ...]:
        """NAME or NAME=ADDRESS entries, normalized as NAME or NAME=0x<hex>"""
        actors = []
        for entry in parse_csv(values):
            name, sep, address = (x.strip() for x in entry.partition("="))
            if not name or ":" in name or "=" in address:
                raise ValueError(f"invalid actor: {entry!r} (expected NAME[=ADDRESS])")
            if sep:
                try:
                    value = int(address, 16)
                except ValueError:
                    value = 0
                if not 0 < value < 2**160:
                    raise ValueError(f"invalid address for actor {name}: {address!r}")
                actors.append(f"{name}=0x{value:040x}")
            else:
                actors.append(name)
        names = [a.partition("=")[0] for a in actors]
        if len(set(names)) != len(names):
            raise ValueError(f"duplicate actor names: {values!r}")
        return tuple(actors)

    @staticmethod
    def unparse(values: tuple[str, ...]) -> str:
        return ",".join(values)


class ParseErrorCodes(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        values = ParseErrorCodes.parse(values)
        setattr(namespace, self.dest, values)

    @staticmethod
    def parse(values: str) -> set[int]:
        values = values.strip()
        # return empty set, which will be interpreted as matching any value in Exec.reverted_with_panic()
        if values == "*":
            return set()

        # support multiple bases: decimal, hex, etc.
        return ensure_non_empty(set(int(x, 0) for x in parse_csv(values)))

    @staticmethod
    def unparse(values: set[int]) -> str:
        if not values:
            return "*"
        return ",".join([f"0x{v:02x}" for v in values])


class ParseArrayLengths(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        values = ParseArrayLengths.parse(values)
        setattr(namespace, self.dest, values)

    @staticmethod
    def parse(values: str | None) -> dict[str, list[int]]:
        if not values:
            return {}

        # syntax: --array-lengths name1=sizes1,name2=sizes2,...
        # where sizes is either a comma-separated list of integers enclosed in curly braces, or a single integer

        # remove all white spaces to simplify the pattern matching
        values = "".join(values.split())

        # check if the format is correct
        # note that the findall pattern below is not sufficient for this check
        if not re.match(r"^([^=,\{\}]+=(\{[\d,]+\}|\d+)(,|$))*$", values):
            raise ValueError(f"invalid array lengths format: {values}")

        matches = re.findall(r"([^=,\{\}]+)=(?:\{([\d,]+)\}|(\d+))", values)
        return {
            name.strip(): ensure_non_empty(
                [int(x) for x in parse_csv(sizes_lst or single_size)]
            )
            for name, sizes_lst, single_size in matches
        }

    @staticmethod
    def unparse(values: dict[str, list[int]]) -> str:
        return ",".join(
            [f"{k}={{{','.join([str(v) for v in vs])}}}" for k, vs in values.items()]
        )


# TODO: add kw_only=True when we support Python>=3.10
@dataclass(frozen=True)
class Config:
    """Configuration object for dolmos.

    Don't instantiate this directly, since all fields have default value None. Instead, use:

     - `default_config()` to get the default configuration with the actual default values
     - `with_overrides()` to create a new configuration object with some fields overridden
    """

    ### Internal fields (not used to generate arg parsers)

    _parent: "Config" = dataclass_field(
        repr=False,
        metadata={
            internal: True,
        },
    )

    _source: ConfigSource = dataclass_field(
        metadata={
            internal: True,
        },
    )

    ### General options
    #
    # These are the fields that will be used to generate arg parsers
    # We don't want them to have an actual default value, new Config() objects
    # should only have None values for these fields.
    #
    # Constructing a Config object with the actual default values is the responsibility
    # of the `default_config()` function, and it uses the `global_default` metadata field
    # for that.
    #
    # The reason for this is that when you construct a Config object from some external
    # arguments, we only want the external arguments to be set, and not the default values.
    #
    # We can then layer these Config objects on top of the `default_config()`

    root: str = arg(
        help="project root directory",
        metavar="ROOT",
        global_default=os.getcwd,
        global_default_str="current working directory",
    )

    config: str = arg(
        help="path to the config file",
        metavar="FILE",
        global_default=lambda: os.path.join(os.getcwd(), "dolmos.toml"),
        global_default_str="ROOT/dolmos.toml",
    )

    contract: str = arg(
        help="run tests in the given contract. Shortcut for `--match-contract '^{NAME}$'`.",
        global_default="",
        metavar="CONTRACT_NAME",
    )

    match_contract: str = arg(
        help="run tests in contracts matching the given regex. Ignored if the --contract name is given.",
        global_default="",
        metavar="CONTRACT_NAME_REGEX",
        short="mc",
    )

    function: str = arg(
        help="run tests matching the given prefix. Shortcut for `--match-test '^{PREFIX}'`.",
        global_default="(check|invariant)_",
        metavar="FUNCTION_NAME_PREFIX",
    )

    match_test: str = arg(
        help="run tests matching the given regex. The --function prefix is automatically added, unless the regex starts with '^'.",
        global_default="",
        metavar="FUNCTION_NAME_REGEX",
        short="mt",
        extra_names=["-test"],
    )

    panic_error_codes: str = arg(
        help="specify Panic error codes to be treated as test failures; use '*' to include all error codes",
        global_default="0x01",
        metavar="ERROR_CODE1,ERROR_CODE2,...",
        action=ParseErrorCodes,
    )

    invalid_as_failure: bool = arg(
        help="treat the INVALID opcode (0xFE) as a test failure, like a Panic(0x01) revert. This is how Vyper compiles `assert ..., UNREACHABLE` (and how solc < 0.8 compiles `assert`). Enabled by default when the build output contains Vyper contracts.",
        global_default=False,
    )

    invariant_depth: int = arg(
        help="set depth for invariant testing (length of the stateful sequence of calls)",
        global_default=2,
        metavar="MAX_BOUND",
    )

    detect_proxies: bool = arg(
        help="in invariant testing, call the ERC-1967 proxies found after setUp with the ABI of their implementation; disable with --no-detect-proxies, or `detect-proxies = false` in dolmos.toml",
        global_default=True,
    )

    loop: int = arg(
        help="set loop unrolling bounds",
        global_default=2,
        metavar="MAX_BOUND",
    )

    dump_lassos: str = arg(
        help="when the loop unrolling bound is reached, export the loop as a lasso program (PaSTTeL JSON format) in the given directory",
        global_default=None,
        metavar="LASSO_DIR",
    )

    pasttel: str = arg(
        help="path to the PaSTTeL binary: run the termination analysis on each exported lasso (requires --dump-lassos)",
        global_default=None,
        metavar="PASTTEL_BINARY",
    )

    lasso_exact_constants: bool = arg(
        help="encode wrap-arounds exactly in exported lassos, with 2^256 constants (for termination tools with exact arithmetic; PaSTTeL needs the default small-constants encoding)",
        global_default=False,
    )

    pasttel_timeout: int = arg(
        help="time limit in seconds for each PaSTTeL run",
        global_default=30,
        metavar="SECONDS",
    )

    width: int = arg(
        help="set the max number of paths; 0 means unlimited",
        global_default=0,
        metavar="MAX_WIDTH",
    )

    depth: int = arg(
        help="set the maximum length in steps of a single path; 0 means unlimited",
        global_default=0,
        metavar="MAX_DEPTH",
    )

    array_lengths: str = arg(
        help="specify lengths for dynamic-sized arrays, bytes, and string types. Lengths can be specified as a comma-separated list of integers enclosed in curly braces, or as a single integer.",
        global_default=None,
        metavar="NAME1={LENGTH1,LENGTH2,...},NAME2=LENGTH3,...",
        action=ParseArrayLengths,
    )

    default_array_lengths: str = arg(
        help="set default lengths for dynamic-sized arrays (excluding bytes and string) not specified in --array-lengths",
        global_default="0,1,2",
        metavar="LENGTH1,LENGTH2,...",
        action=ParseCSVInt,
    )

    default_bytes_lengths: str = arg(
        help="set default lengths for bytes and string types not specified in --array-lengths",
        global_default="0,65,1024",  # 65 is ECDSA signature size
        metavar="LENGTH1,LENGTH2,...",
        action=ParseCSVInt,
    )

    storage_layout: str = arg(
        help="Select one of the available storage layout models. The generic model should only be necessary for vyper, huff, or unconventional storage patterns in yul. Defaults to generic when the build output contains Vyper contracts.",
        global_default="solidity",
        choices=["solidity", "generic"],
    )

    evm_version: str = arg(
        help="EVM version (hard fork) to execute against, e.g. shanghai, cancun, prague, osaka, amsterdam; "
        "determines the available opcodes, the semantics of SELFDESTRUCT and the ETH transfer logs. "
        "Defaults to the evmVersion the test contract was compiled for, or osaka",
        global_default="",
        metavar="VERSION",
    )

    gas_model: str = arg(
        help="how gas is modeled. symbolic: gas is not measured, gasleft() is a fresh symbolic value at each read and no call runs out of gas. "
        "metered: instructions are charged according to the gas schedule of the EVM version, and a frame that cannot pay halts",
        global_default="symbolic",
        choices=["symbolic", "metered"],
    )

    tx_gas_limit: int = arg(
        help="gas given to each test, as a transaction, with --gas-model metered (the default is foundry's "
        "gas_limit). From amsterdam, the gas above 2**24 goes to the state gas reservoir",
        global_default=2**30,
        metavar="GAS",
    )

    setup_gas_limit: int = arg(
        help="gas given to setUp() and to the deployment of the test contract with --gas-model metered, "
        "whatever --tx-gas-limit is: from amsterdam, deploying contracts takes a state gas reservoir",
        global_default=2**30,
        metavar="GAS",
    )

    concrete_precompiles: bool = arg(
        help="compute the result of a precompile when its input is concrete, in place of a symbolic "
        "value: ecrecover, the alt_bn128 and BLS12-381 curves, BLAKE2F, point evaluation, P256VERIFY, "
        "and the post-quantum verifiers of --chain-precompiles bsc-hooke. The curves need the py_ecc "
        "package, ML-DSA-65 the dilithium-py package and SLH-DSA-SHA2-128s the slh-dsa package",
        global_default=False,
    )

    chain_precompiles: str = arg(
        help="add the precompiles of another chain to those of the EVM version. bsc-hooke: the "
        "post-quantum signature verifiers of BSC from the Hooke hard fork (BEP-736), ML-DSA-65 at 0x71 "
        "and SLH-DSA-SHA2-128s at 0x72. Nothing else of the chain is modeled. Without it, as on "
        "Ethereum, a call to those addresses goes to an account without code: it succeeds and "
        "returns nothing",
        global_default="none",
        choices=["none", "bsc-hooke"],
    )

    code_size_limit: int = arg(
        help="the most bytes of code that a creation can store, and half the most bytes of initcode "
        "(default: the limit of the EVM version, 24576, or 65536 from amsterdam)",
        global_default=0,
        metavar="BYTES",
    )

    gas_params: str = arg(
        help="override parameters of the gas schedule with --gas-model metered, e.g. cost_per_state_byte=1174,cold_account_access=3000",
        global_default="",
        metavar="NAME=VALUE,...",
    )

    gas_tracking: bool = arg(
        help="report what depends on the gas in the contracts under test: calls whose gas argument is "
        "not gasleft() (a constant, the 2300 stipend, a value read from storage or taken from the input, "
        "a value computed from gasleft()), and branches, storage writes, call values and differences "
        "computed from gasleft(). Needs --gas-model symbolic",
        global_default=False,
    )

    call_failure: str = arg(
        help="also explore the failure of the calls made by the contracts under test, as if the callee ran "
        "out of gas: the call returns 0 and the callee has no effect. bounded: the calls whose gas argument "
        "is not gasleft() (transfer, send, call{gas: N}, ...); all: every call to an account with code. "
        "Reports the failures that the transaction tolerates, and the storage writes that follow them. "
        "Needs --gas-model symbolic",
        global_default="none",
        choices=["none", "bounded", "all"],
    )

    call_failure_limit: int = arg(
        help="the most calls made to fail on a path, with --call-failure",
        global_default=1,
        metavar="N",
    )

    ffi: bool = arg(
        help="allow the usage of FFI to call external functions",
        global_default=False,
    )

    version: bool = arg(
        help="print the version number",
        global_default=False,
    )

    coverage_output: str = arg(
        help="generate coverage report at the given file path (disabled by default)",
        global_default=None,
        metavar="COVERAGE_FILE_PATH",
    )

    ### Debugging options

    verbose: int = arg(
        help="increase verbosity levels: -v, -vv, -vvv, ...",
        global_default=0,
        group=debugging,
        short="v",
        countable=True,
    )

    statistics: bool = arg(
        help="print statistics",
        global_default=False,
        group=debugging,
        short="st",
    )

    no_status: bool = arg(
        help="disable progress display",
        global_default=False,
        group=debugging,
    )

    debug: bool = arg(
        help="run in debug mode",
        global_default=False,
        group=debugging,
    )

    debug_config: bool = arg(
        help="debug config parsing (show all config values and their sources)",
        global_default=False,
        group=debugging,
    )

    profile_instructions: bool = arg(
        help="profile instruction execution frequencies",
        global_default=False,
        group=debugging,
    )

    json_output: str = arg(
        help="output test results in JSON",
        global_default=None,
        metavar="JSON_FILE_PATH",
        group=debugging,
    )

    minimal_json_output: bool = arg(
        help="include minimal information in the JSON output",
        global_default=False,
        group=debugging,
    )

    print_steps: bool = arg(
        help="print every execution step",
        global_default=False,
        group=debugging,
    )

    print_mem: bool = arg(
        help="when --print-steps is enabled, also print memory contents",
        global_default=False,
        group=debugging,
    )

    print_states: bool = arg(
        help="print all final execution states",
        global_default=False,
        group=debugging,
    )

    print_success_states: bool = arg(
        help="print successful execution states",
        global_default=False,
        group=debugging,
    )

    print_failed_states: bool = arg(
        help="print failed execution states",
        global_default=False,
        group=debugging,
    )

    print_blocked_states: bool = arg(
        help="print blocked execution states",
        global_default=False,
        group=debugging,
    )

    print_setup_states: bool = arg(
        help="print setup execution states",
        global_default=False,
        group=debugging,
    )

    print_full_model: bool = arg(
        help="print full counterexample model",
        global_default=False,
        group=debugging,
    )

    early_exit: bool = arg(
        help="stop after a counterexample is found",
        global_default=False,
        group=debugging,
    )

    pretty_counterexamples: bool = arg(
        help=(
            "print exploitable counterexamples: arguments decoded with the ABI, calldata and "
            "selectors decoded, concrete call sequences, a forge test replaying each "
            "counterexample, duplicates hidden, and potentially invalid counterexamples "
            "checked against the real EXP semantics, with the reason when they remain invalid"
        ),
        global_default=False,
        group=debugging,
        short="pcex",
    )

    dump_smt_queries: bool = arg(
        help="dump SMT queries for assertion violations",
        global_default=False,
        group=debugging,
    )

    dump_smt_directory: str = arg(
        help="directory to dump SMT queries (defaults to temporary directory)",
        global_default="",
        metavar="DIRECTORY_PATH",
        group=debugging,
    )

    disable_gc: bool = arg(
        help="disable Python's automatic garbage collection for cyclic objects. This does not affect reference counting based garbage collection.",
        global_default=False,
        group=debugging,
    )

    trace_memory: bool = arg(
        help="trace memory allocations and deallocations",
        global_default=False,
        group=debugging,
    )

    trace_events: str = arg(
        help="include specific events in traces",
        global_default=",".join([e.value for e in TraceEvent]),
        metavar="EVENT1,EVENT2,...",
        action=ParseCSVTraceEvent,
        group=debugging,
    )

    ### Build options

    forge_build_out: str = arg(
        help="forge build artifacts directory name",
        metavar="DIRECTORY_NAME",
        global_default="out",
        group=build,
    )

    ### Solver options

    solver: str = arg(
        help="specify the SMT solver to use. If not specified, defaults to 'yices'. If --solver-command is used, this is ignored.",
        global_default="yices",
        # skip metavar, otherwise argparse does not show the choices
        # metavar="SOLVER_NAME",
        choices=list(SOLVERS.keys()),
        group=solver_group,
    )

    smt_exp_by_const: int = arg(
        help="interpret constant power up to N",
        global_default=2,
        metavar="N",
        group=solver_group,
    )

    solver_timeout_branching: str = arg(
        help=(
            "set timeout for solving branching conditions; 0 means no timeout. "
            "Can specify a unit, e.g. '200ms', '5s', '2m', '1h', etc."
        ),
        global_default="1ms",
        metavar="TIMEOUT",
        group=solver_group,
        action=ParseTimeout,
    )

    solver_retry_rlimit: int = arg(
        help=(
            "z3 resource limit for checking again a branching condition that already timed out "
            "on another path, instead of the full --solver-timeout-branching; "
            "0 means that every check gets the full timeout"
        ),
        global_default=100,
        metavar="N",
        group=solver_group,
    )

    solver_timeout_assertion: str = arg(
        help=(
            "set timeout for solving assertion violation conditions; 0 means no timeout. "
            "Can specify a unit, e.g. '200ms', '5s', '2m', '1h', etc."
        ),
        global_default="60s",
        metavar="TIMEOUT",
        group=solver_group,
        action=ParseTimeout,
    )

    solver_max_memory: int = arg(
        help="set memory limit (in megabytes) for the solver; 0 means no limit",
        global_default=0,
        metavar="SIZE",
        group=solver_group,
    )

    # this is the low-level option that overrides the `--solver` option
    # use `resolved_solver_command` to get the actual command as a list of strings
    solver_command: str = arg(
        help="use the given exact command when invoking the solver (overrides automatic solver detection/download triggered by --solver)",
        global_default="",
        metavar="COMMAND",
        group=solver_group,
    )

    solver_threads: int = arg(
        help="set the number of threads for parallel solvers",
        metavar="N",
        group=solver_group,
        global_default=(lambda: os.cpu_count() or 1),
        global_default_str="number of CPUs",
    )

    cache_solver: bool = arg(
        help="cache unsat queries using unsat cores",
        global_default=False,
        group=solver_group,
    )

    keccak_refinement_rounds: int = arg(
        help="when a counterexample relies on keccak values inconsistent with the real hash function, "
        "add the real hash values to the query and solve again, at most this many times; "
        "a counterexample that is still inconsistent is reported as potentially invalid (0 disables the check)",
        global_default=3,
        metavar="N",
        group=solver_group,
    )

    keccak_exhaustive_bits: int = arg(
        help="when the preimage of a symbolic keccak256 has at most this many free bits (e.g. a uint8, a bool, "
        "or a masked value), add the real hash of each of its 2^K possible values to the queries, "
        "which makes them exact on this hash: no spurious counterexample, and properties that depend "
        "on its value can be proved (0 disables it; see docs/keccak-sat.md)",
        global_default=0,
        metavar="K",
        group=solver_group,
    )

    ### Entropy search options

    entropy_search: bool = arg(
        help=(
            "instead of running tests, explore the states reachable from setUp with "
            "sequences of up to --entropy-depth transactions to the invariant targets, "
            "and report the state of minimal entropy: the fewest target functions that "
            "can still be called without reverting, and the most restricted input "
            "domains for the callable ones. No test or property is needed"
        ),
        global_default=False,
        group=entropy_group,
    )

    entropy_depth: int = arg(
        help="max number of transactions from setUp in the entropy search (default: --invariant-depth)",
        global_default=None,
        metavar="MAX_DEPTH",
        group=entropy_group,
    )

    entropy_objective: str = arg(
        help=(
            "order of the states: 'lex' minimizes the number of callable functions, then "
            "the sum of the free input bits of the callable functions; 'total' minimizes "
            "log2(sum over the callable functions of 2^free bits), the entropy of a "
            "uniform choice of the next non-reverting transaction; 'callable' only counts "
            "the callable functions (fastest, the input domains are not measured); "
            "'privileges' minimizes the privileged rights of setUp the actors still hold "
            "(rights of some actors only, like the admin's), then as 'lex'. With actors, "
            "the rights of each (actor, function) pair are counted"
        ),
        global_default="lex",
        choices=["lex", "total", "callable", "privileges"],
        group=entropy_group,
    )

    entropy_concrete: bool = arg(
        help=(
            "measure each symbolic state in one of its concrete states (values of the "
            "inputs of the previous transactions, symbolic setUp values, ...), chosen to "
            "minimize the entropy, like the cap of setCap(c) that leaves nothing callable; "
            "with --no-entropy-concrete, the union of its concrete states is measured "
            "(faster, but a function counts as callable if it is in any of them)"
        ),
        global_default=True,
        group=entropy_group,
    )

    entropy_actors: str = arg(
        help=(
            "actors whose rights are measured separately, as NAME=ADDRESS, or NAME for "
            "the address labeled NAME in setUp (vm.label, makeAddr); anyone stands for "
            "every other sender"
        ),
        global_default="",
        metavar="NAME[=ADDRESS],...",
        action=ParseCSVEntropyActors,
        group=entropy_group,
    )

    entropy_auto_actors: bool = arg(
        help=(
            "also take as actors the target senders, the labeled accounts of setUp "
            "(vm.label, makeAddr), and the senders that are the only ones (at most 4) "
            "allowed to call a target function after setUp, like an owner"
        ),
        global_default=False,
        group=entropy_group,
    )

    entropy_maxsetup: bool = arg(
        help=(
            "first look for the setup of maximal entropy, with the most degrees of "
            "freedom: the values of the symbols of setUp (svm.create*, vm.addr) that "
            "leave the most rights callable, then the widest input domains, and the "
            "search for the minimum starts from it, as the reference of the privileges"
        ),
        global_default=False,
        extra_names=["--maxsetup"],
        group=entropy_group,
    )

    entropy_maxsetup_depth: int = arg(
        help=(
            "the maximal setup can also be reached with up to this number of "
            "transactions from setUp (like granting roles), which start the sequences"
        ),
        global_default=0,
        metavar="DEPTH",
        group=entropy_group,
    )

    entropy_view: bool = arg(
        help="also measure the view and pure functions of the targets (they never extend the sequences)",
        global_default=False,
        group=entropy_group,
    )

    entropy_exclude: str = arg(
        help=(
            "functions never called in the entropy search after setUp, nor measured, "
            "like renounceOwnership: a name, a signature, Contract.name, a pattern "
            "(renounce*, Vault.set*), or a selector (0x715018a6). In dolmos.toml, "
            "a string or a list"
        ),
        global_default="",
        metavar="FUNCTION,...",
        action=ParseEntropyExclude,
        group=entropy_group,
    )

    entropy_inputs: str = arg(
        help=(
            "inputs measured in the input domain of a function: 'args' (the calldata "
            "arguments, by the value bits of their ABI type), 'sender' (msg.sender), "
            "'value' (msg.value)"
        ),
        global_default=",".join(ENTROPY_INPUTS),
        metavar="INPUT1,INPUT2,...",
        action=ParseCSVEntropyInputs,
        group=entropy_group,
    )

    entropy_beam: int = arg(
        help="only extend the given number of lowest-entropy states at each depth (beam search); 0 means exhaustive",
        global_default=0,
        metavar="WIDTH",
        group=entropy_group,
    )

    entropy_top: int = arg(
        help="number of lowest-entropy states to report",
        global_default=5,
        metavar="N",
        group=entropy_group,
    )

    entropy_solver_timeout: str = arg(
        help=(
            "timeout of each query of the entropy measure (callability, fixed input bits, "
            "concrete states; a fifth of it for the quantified queries); an unknown "
            "answer is counted as callable, or as a free bit, so the measure stays an "
            "upper bound. Can specify a unit, e.g. '200ms', '5s', '2m'"
        ),
        global_default="5s",
        metavar="TIMEOUT",
        action=ParseTimeout,
        group=entropy_group,
    )

    ### Experimental options

    symbolic_jump: bool = arg(
        help="support symbolic jump destination",
        global_default=False,
        group=experimental,
    )

    flamegraph: bool = arg(
        help="generate a flamegraph of the execution",
        global_default=False,
        group=experimental,
    )

    ### Deprecated

    test_parallel: bool = arg(
        help="(Deprecated; no-op) run tests in parallel",
        global_default=False,
        group=deprecated,
    )

    solver_parallel: bool = arg(
        help="(Deprecated; no-op; use --solver-threads instead) run assertion solvers in parallel",
        global_default=False,
        group=deprecated,
    )

    log: str = arg(
        help="(Deprecated; no-op) log every execution steps in JSON",
        global_default=None,
        metavar="LOG_FILE_PATH",
        group=deprecated,
    )

    # default set of selectors:
    # - IERC721.onERC721Received
    # - IERC1271.isValidSignature
    # - IERC1155.onERC1155Received
    # - IERC1155.onERC1155BatchReceived
    uninterpreted_unknown_calls: str = arg(
        help="(Deprecated; no-op) use uninterpreted abstractions for unknown external calls with the given function signatures",
        global_default="0x150b7a02,0x1626ba7e,0xf23a6e61,0xbc197c81",
        metavar="SELECTOR1,SELECTOR2,...",
        group=deprecated,
    )

    return_size_of_unknown_calls: int = arg(
        help="(Deprecated; no-op) set the byte size of return data from uninterpreted unknown external calls",
        global_default=32,
        metavar="BYTE_SIZE",
        group=deprecated,
    )

    ### Methods

    def __hash__(self):
        return id(self)

    # cachable because each layer is immutable
    @lru_cache(maxsize=64)  # noqa: B019
    def __getattribute__(self, name):
        """
        Look up values based on precedence, where higher ConfigSource values override lower ones.
        """
        # Handle internal attributes normally
        if name[0] == "_" or name in (
            "value_with_source",
            "values",
            "values_by_layer",
            "formatted_layers",
            "resolved_solver_command",
            "with_overrides",
        ):
            return object.__getattribute__(self, name)

        # For config fields, use precedence-based lookup
        try:
            value, _ = self.value_with_source(name)
            return value
        except AttributeError:
            # Fall back to normal attribute lookup for non-config fields
            return object.__getattribute__(self, name)

    def with_overrides(self, source: ConfigSource, **overrides):
        """Create a new configuration object with some fields overridden.

        Use vars(namespace) to pass in the arguments from an argparse parser or
        just a dictionary with the overrides (e.g. from a toml or json file)."""

        try:
            return Config(_parent=self, _source=source, **overrides)
        except TypeError as e:
            # follow argparse error message format and behavior
            warn(f"error: unrecognized argument: {str(e).split()[-1]}")
            sys.exit(2)

    def value_with_source(self, name: str) -> tuple[Any, ConfigSource]:
        best_value, best_source = None, ConfigSource.void

        current = self
        while current is not None:
            value = object.__getattribute__(current, name)
            if value is not None and (current_source := current._source) > best_source:
                best_value, best_source = value, current_source
            current = current._parent

        return (best_value, best_source)

    def values(self):
        skip_empty = self._parent is not None

        for field in fields(self):
            if field.metadata.get(internal):
                continue

            field_value = object.__getattribute__(self, field.name)
            if skip_empty and field_value is None:
                continue

            yield field.name, field_value

    def values_by_layer(self) -> dict[ConfigSource, dict[str, Any]]:
        # source -> {field, value}
        if self._parent is None:
            return OrderedDict([(self._source, dict(self.values()))])

        values = self._parent.values_by_layer()
        values[self._source] = dict(self.values())
        return values

    def formatted_layers(self) -> str:
        lines = []
        for layer, values in self.values_by_layer().items():
            lines.append(f"{layer.name}:")
            for field, value in values.items():
                lines.append(f"  {field}: {value}")
        return "\n".join(lines)

    @cached_property
    def resolved_solver_command(self) -> list[str]:
        """
        Dynamically resolve the solver command from the `--solver` and `--solver-command` options.
        """

        solver, solver_source = self.value_with_source("solver")
        solver_command, solver_command_source = self.value_with_source("solver_command")

        # `--solver-command` overrides `--solver` if it is at least as high precedence
        if (
            solver_command
            and solver_command_source
            and solver_command_source >= solver_source
        ):
            if solver_command_source == solver_source:
                warn(
                    f"--solver-command and --solver are both provided at the same "
                    f"precedence level ({solver_source.name}), "
                    f"--solver-command will be used and --solver will be ignored",
                    allow_duplicate=False,
                )
            return split_command(solver_command)

        # if no `--solver-command` is provided, or `--solver` has higher precedence,
        # we need to resolve `--solver <name>` to an actual command
        command = get_solver_command(solver)
        if not command:
            raise RuntimeError(f"Solver '{solver}' could not be found or installed.")

        return command


def resolve_config_files(args: list[str], include_missing: bool = False) -> list[str]:
    config_parser = argparse.ArgumentParser()
    config_parser.add_argument(
        "--root",
        metavar="DIRECTORY",
        default=os.getcwd(),
    )

    config_parser.add_argument("--config", metavar="FILE")

    # first, parse find the project root directory (containing foundry.toml)
    # beware: errors and help flags will cause a system exit
    args = config_parser.parse_known_args(args)[0]

    # if --config is passed explicitly, use that
    # no check for existence is done here, we don't want to silently ignore
    # missing config files when they are requested explicitly
    if args.config:
        return [args.config]

    # we expect to find dolmos.toml (or halmos.toml) in the project root directory
    candidates = [
        os.path.join(args.root, name) for name in ("dolmos.toml", "halmos.toml")
    ]
    for path in candidates:
        if os.path.exists(path):
            return [path]

    return candidates[:1] if include_missing else []


class TomlParser:
    def __init__(self):
        pass

    def parse_file(self, toml_file_path: str) -> dict:
        with open(toml_file_path) as f:
            return self.parse_str(f.read())

    # exposed for easier testing
    def parse_str(self, file_contents: str) -> dict:
        parsed = toml.loads(file_contents)
        return self.parse_dict(parsed)

    # exposed for easier testing
    def parse_dict(self, parsed: dict) -> dict:
        if len(parsed) != 1:
            warn(
                f"error: expected a single `[global]` section in the toml file, "
                f"got {len(parsed)}: {', '.join(parsed.keys())}"
            )
            sys.exit(2)

        data = parsed.get("global")
        if data is None:
            for key in parsed:
                warn(
                    f"error: expected a `[global]` section in the toml file, got '{key}'"
                )
                sys.exit(2)

        # gather custom actions
        actions = {
            field.name: field.metadata["action"]
            for field in fields(Config)
            if "action" in field.metadata
        }

        result = {}
        for key, value in data.items():
            key = key.replace("-", "_")
            action = actions.get(key)
            result[key] = action.parse(value) if action else value
        return result


def _create_default_config() -> "Config":
    values = {}

    for field in fields(Config):
        # we build the default config by looking at the global_default metadata field
        default = field.metadata.get("global_default", MISSING)
        if default == MISSING:
            continue

        # retrieve the default value
        raw_value = default() if callable(default) else default

        # parse the default value, if a custom parser is provided
        action = field.metadata.get("action", None)
        values[field.name] = action.parse(raw_value) if action else raw_value

    return Config(_parent=None, _source=ConfigSource.default, **values)


def _create_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        # use the name the command was invoked with
        prog=program_name(),
        epilog="For more information, see https://github.com/Dowsers/dolmos",
    )

    groups = {
        None: parser,
    }

    # add arguments from the Config dataclass
    for field_info in fields(Config):
        # skip internal fields
        if field_info.metadata.get(internal, False):
            continue

        long_name = f"--{field_info.name.replace('_', '-')}"
        names = [long_name]

        short_name = field_info.metadata.get("short", None)
        if short_name:
            names.append(f"-{short_name}")

        names.extend(field_info.metadata.get("extra_names", []))

        arg_help = field_info.metadata.get("help", "")
        metavar = field_info.metadata.get("metavar", None)
        group_name = field_info.metadata.get("group", None)
        if group_name not in groups:
            groups[group_name] = parser.add_argument_group(group_name)

        group = groups[group_name]

        if (
            field_info.type is bool
            and field_info.metadata.get("global_default") is True
        ):
            # enabled by default: --name and --no-name (and `name = false` in the toml)
            group.add_argument(
                *names,
                help=arg_help + " (default: enabled)",
                action=argparse.BooleanOptionalAction,
                default=None,
            )
        elif field_info.type is bool:
            group.add_argument(*names, help=arg_help, action="store_true", default=None)
        elif field_info.metadata.get("countable", False):
            group.add_argument(*names, help=arg_help, action="count")
        else:
            # add the default value to the help text
            default = field_info.metadata.get("global_default", None)
            if default is not None:
                default_str = field_info.metadata.get("global_default_str", None)
                default_str = repr(default) if default_str is None else default_str
                arg_help += f" (default: {default_str})"

            kwargs = {
                "help": arg_help,
                "metavar": metavar,
                "type": field_info.type,
            }
            if choices := field_info.metadata.get("choices", None):
                kwargs["choices"] = choices
            if action := field_info.metadata.get("action", None):
                kwargs["action"] = action
            group.add_argument(*names, **kwargs)

    return parser


def _create_toml_parser() -> TomlParser:
    return TomlParser()


# public singleton accessors
def default_config() -> "Config":
    return _default_config


def program_name() -> str:
    """The name the command was invoked with (`dolmos` for `python -m dolmos`)."""
    name = os.path.basename(sys.argv[0])
    return "dolmos" if not name or name.endswith(".py") else name


def arg_parser() -> argparse.ArgumentParser:
    return _arg_parser


def toml_parser():
    return _toml_parser


# init module-level singletons
_arg_parser = _create_arg_parser()
_default_config = _create_default_config()
_toml_parser = _create_toml_parser()


# can generate a sample config file using:
# python -m dolmos.config ARGS > dolmos.toml
def main():
    def _to_toml_str(value: Any, type) -> str:
        assert value is not None
        if type is str:
            return f'"{value}"'
        if type is bool:
            return str(value).lower()
        return str(value)

    args = arg_parser().parse_args()
    config = default_config().with_overrides(
        source=ConfigSource.command_line, **vars(args)
    )

    lines = ["# dolmos configuration, generated by `python -m dolmos.config`"]

    lines.append("\n[global]")
    current_group_name = None

    for field_info in fields(config):
        if field_info.metadata.get(internal, False):
            # skip internal fields
            continue

        name = field_info.name.replace("_", "-")
        if name in ["config", "root", "version", "trace_memory"]:
            # skip fields that don't make sense in a config file
            continue

        group_name = field_info.metadata.get("group", None)
        if group_name == deprecated:
            # skip deprecated options
            continue

        if group_name != current_group_name:
            separator = "#" * 80
            lines.append(f"\n{separator}")
            lines.append(f"# {group_name: ^76} #")
            lines.append(separator)
            current_group_name = group_name

        arg_help = field_info.metadata.get("help", "")
        arg_help_tokens = arg_help.split(". ")  # split on sentences
        arg_help_str = "\n# ".join(arg_help_tokens)
        lines.append(f"\n# {arg_help_str}")

        (value, source) = config.value_with_source(field_info.name)
        default = field_info.metadata.get("global_default", None)

        # unparse value if action is provided
        # note: this is a workaround because not all types can be represented in toml syntax, e.g., sets.
        if action := field_info.metadata.get("action", None):
            value = action.unparse(value)

        # callable defaults mean that the default value is not a hardcoded constant
        # it depends on the context, so don't emit it in the config file unless it
        # is explicitly set by the user on the command line
        if value is None or (callable(default) and source != ConfigSource.command_line):
            metavar = field_info.metadata.get("metavar", None)
            lines.append(f"# {name} = {metavar}")
        else:
            value_str = _to_toml_str(value, field_info.type)
            lines.append(f"{name} = {value_str}")

    print("\n".join(lines))


if __name__ == "__main__":
    main()
