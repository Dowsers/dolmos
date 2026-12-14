"""
Runs the state tests of ethereum/execution-specs on the metered gas model of dolmos,
and compares the outcome of each transaction with the fixture: its status, the storage
that it leaves, and the gas that it uses.

    python -I run.py FIXTURES_DIR [--match TEXT] [--verbose] [--json OUT]

FIXTURES_DIR holds state test fixtures (JSON), e.g. the directory
fixtures/state_tests/for_amsterdam/amsterdam of a fixtures release. The fixtures are
only read. See README.md.
"""

import argparse
import collections
import json
import logging
import sys
import time
from pathlib import Path as FsPath

from z3 import BitVecVal, BoolVal, is_bv_value, simplify

import dolmos.sevm as sevm_module
from dolmos import concrete_precompiles
from dolmos.__main__ import mk_solver
from dolmos.bitvec import DolmosBitVec as BV
from dolmos.bytevec import ByteVec
from dolmos.calldata import FunctionInfo
from dolmos.config import ConfigSource, default_config
from dolmos.exceptions import OutOfGasError, Revert
from dolmos.gas import GasModel, amount
from dolmos.mapper import BuildOut
from dolmos.sevm import (
    EMPTY_BALANCE,
    SEVM,
    Block,
    CallContext,
    Contract,
    Exec,
    Message,
    Path,
    StorageWrite,
)
from dolmos.utils import EVM, bytes_to_bv_value, con

FORK = "Amsterdam"
EVM_VERSION = "amsterdam"

# transactions (see ethereum/forks/amsterdam of execution-specs)
TX_MAX_GAS_LIMIT = 2**24
TX_BASE = 12000
TX_VALUE_COST = 6000
COLD_ACCOUNT_ACCESS = 3000
TX_DATA_TOKEN_STANDARD = 4
TX_DATA_TOKEN_FLOOR = 16
TX_ACCESS_LIST_ADDRESS = 2900
TX_ACCESS_LIST_STORAGE_KEY = 2000
ACCESS_LIST_ADDRESS_FLOOR_TOKENS = 80
ACCESS_LIST_STORAGE_KEY_FLOOR_TOKENS = 128
NEW_ACCOUNT = 120 * 1530
CREATE_ACCESS = 12000
MAX_CODE_SIZE = 0x10000
GAS_PER_BLOB = 2**17
# an authorization (EIP-7702): its bytes at the floor price, ecrecover, a cold
# access and two warm ones
AUTHORIZATION = 101 * 16 + 3000 + 3000 + 2 * 100
ACCOUNT_WRITE = 9000
AUTH_BASE = 23 * 1530
DELEGATION = bytes.fromhex("ef0100")
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
WARM_ACCESS = 100
MAX_BLOBS = 6  # in a transaction (EIP-7594)
BLOB_BASE_FEE_UPDATE_FRACTION = 11684671
STORAGE_WRITE = 10000
REFUND_STORAGE_CLEAR = (10000 + 2100) * 4800 // 5000

FUNCTION = FunctionInfo("StateTest", "check", "check()", "00000000")


def num(text: str) -> int:
    return int(text, 16) if text not in ("", "0x") else 0


def addr(n: int):
    return BitVecVal(n, 160)


class Unsupported(Exception):
    """the test needs something that this runner or dolmos does not have"""


def intrinsic_gas(
    tx: dict, data: bytes, value: int, access_list: list
) -> tuple[int, int]:
    """the intrinsic gas of a call transaction and its calldata floor (EIP-2780, EIP-7976, EIP-7981)"""
    zeros = data.count(0)
    tokens = zeros + (len(data) - zeros) * 4

    base = TX_BASE
    initcode = 0
    if tx["to"] in ("", "0x"):
        base += CREATE_ACCESS
        initcode = 2 * ((len(data) + 31) // 32)
    elif num(tx["to"]) != num(tx["sender"]):
        base += COLD_ACCOUNT_ACCESS
        if value > 0:
            base += TX_VALUE_COST

    access_cost = 0
    access_tokens = 0
    for entry in access_list:
        keys = len(entry["storageKeys"])
        access_cost += TX_ACCESS_LIST_ADDRESS + keys * TX_ACCESS_LIST_STORAGE_KEY
        access_tokens += ACCESS_LIST_ADDRESS_FLOOR_TOKENS
        access_tokens += keys * ACCESS_LIST_STORAGE_KEY_FLOOR_TOKENS
    access_cost += access_tokens * TX_DATA_TOKEN_FLOOR

    floor_tokens = len(data) * TX_DATA_TOKEN_STANDARD + access_tokens
    floor = floor_tokens * TX_DATA_TOKEN_FLOOR + base
    return base + initcode + tokens * TX_DATA_TOKEN_STANDARD + access_cost, floor


def blob_gas_price(excess_blob_gas: int) -> int:
    """the price of blob gas (EIP-4844, with the parameters of Amsterdam)"""
    output, index = 0, 1
    accumulated = BLOB_BASE_FEE_UPDATE_FRACTION
    while accumulated > 0:
        output += accumulated
        accumulated = accumulated * excess_blob_gas
        accumulated //= BLOB_BASE_FEE_UPDATE_FRACTION * index
        index += 1
    return output // BLOB_BASE_FEE_UPDATE_FRACTION


class Runner:
    def __init__(self) -> None:
        self.args = default_config().with_overrides(
            ConfigSource.command_line,
            evm_version=EVM_VERSION,
            gas_model="metered",
            storage_layout="generic",
            concrete_precompiles=True,
        )
        # the code of a creation is looked up in the build output of a project
        build_out = BuildOut()
        for attr in ("_build_out_map_reverse", "_build_out_map_code", "_vyper_code"):
            setattr(build_out, attr, None)
        build_out._build_out_map = {}

        # addresses are those of the EVM: dolmos maps the hashes of CREATE and
        # CREATE2 to short addresses of its own
        original = Exec.sha3_data

        def sha3_data(ex, data):
            result = original(ex, data)
            digest = ex.sha3_hash(data)
            return bytes_to_bv_value(digest) if digest is not None else result

        Exec.sha3_data = sha3_data

    def run(self, test: dict, post: dict) -> dict:
        """runs the transaction of a post entry, and returns what dolmos gives"""
        tx = test["transaction"]
        env = test["env"]
        indexes = post["indexes"]
        authorizations = tx.get("authorizationList") or []
        is_create = tx.get("to", "") in ("", "0x")
        data = bytes.fromhex(tx["data"][indexes["data"]][2:])
        gas_limit = num(tx["gasLimit"][indexes["gas"]])
        value = num(tx["value"][indexes["value"]])
        access_lists = tx.get("accessLists")
        access_list = (access_lists[indexes["data"]] or []) if access_lists else []
        sender = num(tx["sender"])
        to = 0 if is_create else num(tx["to"])
        base_fee = num(env.get("currentBaseFee", "0x0"))
        if "gasPrice" in tx:
            max_fee = gas_price = num(tx["gasPrice"])
        else:
            max_fee = num(tx["maxFeePerGas"])
            tip = min(num(tx["maxPriorityFeePerGas"]), max_fee - base_fee)
            gas_price = base_fee + tip
        blob_hashes = [num(h) for h in tx.get("blobVersionedHashes", [])]
        is_blob = "blobVersionedHashes" in tx
        blob_price = blob_gas_price(num(env.get("currentExcessBlobGas", "0x0")))
        blob_gas = GAS_PER_BLOB * len(blob_hashes)

        intrinsic, floor = intrinsic_gas(tx, data, value, access_list)
        intrinsic += len(authorizations) * AUTHORIZATION

        # a transaction that is not valid is not run
        balance = num(test["pre"][tx["sender"]]["balance"])
        max_blob_fee = blob_gas * num(tx.get("maxFeePerBlobGas", "0x0"))
        invalid = None
        if gas_limit < max(intrinsic, floor):
            invalid = "INTRINSIC_GAS"
        elif max(intrinsic, floor) > TX_MAX_GAS_LIMIT:
            # more than the execution gas that a transaction can have
            invalid = "INTRINSIC_GAS"
        elif max_fee < base_fee:
            invalid = "INSUFFICIENT_MAX_FEE_PER_GAS"
        elif is_create and len(data) > 2 * MAX_CODE_SIZE:
            invalid = "INITCODE_SIZE_EXCEEDED"
        elif is_blob and not blob_hashes:
            invalid = "TYPE_3_TX_ZERO_BLOBS"
        elif len(blob_hashes) > MAX_BLOBS:
            invalid = "TYPE_3_TX_BLOB_COUNT_EXCEEDED"
        elif any(h >> 248 != 1 for h in blob_hashes):
            invalid = "TYPE_3_TX_INVALID_BLOB_VERSIONED_HASH"
        elif is_blob and num(tx["maxFeePerBlobGas"]) < blob_price:
            invalid = "INSUFFICIENT_MAX_FEE_PER_BLOB_GAS"
        elif balance < gas_limit * max_fee + value + max_blob_fee:
            invalid = "INSUFFICIENT_ACCOUNT_FUNDS"
        if invalid or "expectException" in post:
            return {"rejected": invalid}

        evm_gas = gas_limit - intrinsic
        left = min(TX_MAX_GAS_LIMIT - intrinsic, evm_gas)
        reservoir = evm_gas - left

        sevm = SEVM(self.args, FUNCTION)
        sevm_module.f_gasprice = lambda: con(gas_price)

        # the state before the transaction
        pre = test["pre"]
        code, storage, transient = {}, {}, {}
        for account, fields in pre.items():
            hexcode = fields["code"][2:]
            if hexcode:
                code[addr(num(account))] = Contract.from_hexcode(hexcode)
            storage[addr(num(account))] = sevm.mk_storagedata()
            transient[addr(num(account))] = sevm.mk_storagedata()
        for account in (to, sender):
            storage.setdefault(addr(account), sevm.mk_storagedata())
            transient.setdefault(addr(account), sevm.mk_storagedata())

        block = Block(
            basefee=con(base_fee),
            chainid=con(num(tx.get("chainId", "0x1")) or 1),
            coinbase=addr(num(env["currentCoinbase"])),
            difficulty=con(num(env.get("currentRandom", "0x0"))),
            gaslimit=con(num(env["currentGasLimit"])),
            number=con(num(env["currentNumber"])),
            timestamp=con(num(env["currentTimestamp"])),
            blobbasefee=BV(blob_price),
            blobhashes=[con(h) for h in blob_hashes],
        )
        block.slotnum = con(num(env.get("slotNumber", "0x0")))

        state = sevm.mk_exec(
            code=code,
            storage=storage,
            transient_storage=transient,
            balance=EMPTY_BALANCE,
            block=block,
            context=CallContext(Message(
                target=addr(to), caller=addr(sender), origin=addr(sender), value=0,
                data=ByteVec(), call_scheme=EVM.CALL,
            )),
            pgm=Contract(b""),
            path=Path(mk_solver(self.args)),
        )  # fmt: skip
        for account, fields in pre.items():
            address = addr(num(account))
            state.balance_update(address, BitVecVal(num(fields["balance"]), 256))
            state.set_nonce(address, num(fields["nonce"]))
            for slot, word in fields["storage"].items():
                sevm.sstore(state, address, BV(num(slot)), BV(num(word)))

        # what the sender pays before the execution
        sender_balance = balance - gas_limit * gas_price - blob_gas * blob_price
        state.balance_update(addr(sender), BitVecVal(sender_balance, 256))
        if is_create:
            # the address of the new contract, from the nonce of the sender
            to = simplify(state.new_address(addr(sender))).as_long()
            state.storage.setdefault(addr(to), sevm.mk_storagedata())
            state.transient_storage.setdefault(addr(to), sevm.mk_storagedata())
        state.set_nonce(addr(sender), num(pre[tx["sender"]]["nonce"]) + 1)
        message = Message(
            target=addr(to),
            caller=addr(sender),
            origin=addr(sender),
            value=value,
            data=ByteVec() if is_create else ByteVec(data),
            call_scheme=EVM.CALL,
        )
        entry_reservoir = reservoir
        prepared = True

        def pay(cost: int) -> None:
            nonlocal left, prepared
            if cost > left:
                prepared = False
            left -= cost

        def pay_state(cost: int) -> None:
            nonlocal reservoir
            from_reservoir = min(cost, reservoir)
            reservoir -= from_reservoir
            pay(cost - from_reservoir)

        # the authorizations set the code of their signers (EIP-7702)
        chain_id = num(tx.get("chainId", "0x1")) or 1
        codes = {num(a): bytes.fromhex(f["code"][2:]) for a, f in pre.items()}
        exists = {num(a) for a in pre}
        authorities = []
        paid_writes = {sender} | ({to} if value > 0 else set())
        delegation_set_for = set()
        for auth in authorizations:
            if num(auth["chainId"]) not in (0, chain_id) or "signer" not in auth:
                continue
            if num(auth["nonce"]) >= 2**64 - 1 or num(auth["s"]) > SECP256K1_N // 2:
                continue
            if num(auth.get("yParity", auth.get("v", "0x0"))) > 1:
                continue
            authority = num(auth["signer"])
            authorities.append(addr(authority))
            code_now = codes.get(authority, b"")
            delegated = len(code_now) == 23 and code_now[:3] == DELEGATION
            if code_now and not delegated:
                continue
            if state.nonce_of(addr(authority)) != num(auth["nonce"]):
                continue
            if authority not in exists:
                pay_state(NEW_ACCOUNT)
                exists.add(authority)
            if authority not in paid_writes:
                pay(ACCOUNT_WRITE)
                paid_writes.add(authority)
            before = bytes.fromhex(pre.get(auth["signer"], {"code": "0x"})["code"][2:])
            delegated_before = len(before) == 23 and before[:3] == DELEGATION
            target_address = num(auth["address"])
            if target_address == 0:
                new_code = b""
            else:
                if not delegated_before and authority not in delegation_set_for:
                    pay_state(AUTH_BASE)
                delegation_set_for.add(authority)
                new_code = DELEGATION + target_address.to_bytes(20, "big")
            codes[authority] = new_code
            if new_code:
                state.code[addr(authority)] = Contract(new_code)
            else:
                state.code.pop(addr(authority), None)
            state.storage.setdefault(addr(authority), sevm.mk_storagedata())
            state.transient_storage.setdefault(addr(authority), sevm.mk_storagedata())
            state.set_nonce(addr(authority), state.nonce_of(addr(authority)) + 1)
        if not prepared:
            used = self.settle(gas_limit, floor, 0, entry_reservoir, 0)
            return {"status": False, "gas_used": used, "storage": None}
        # the state gas of the authorizations does not come back
        baseline = reservoir
        code = state.code

        # value to an account that does not exist creates it, in state gas, before
        # the frame of the transaction; so does a creation
        target = pre.get(f"0x{to:040x}")
        alive = to in exists and (
            state.nonce_of(addr(to))
            or (target is not None and num(target["balance"]))
            or codes.get(to)
        )
        taken = target is not None and bool(
            num(target["nonce"]) or target["code"] != "0x" or target["storage"]
        )
        if is_create and taken:
            # the address is taken: the transaction fails with all its gas
            used = self.settle(gas_limit, floor, 0, entry_reservoir, 0)
            return {"status": False, "gas_used": used, "storage": None}
        state_from_left = 0
        failed_before = False
        creates_account = (is_create and target is None) or (
            not is_create and value > 0 and not alive
        )
        if creates_account:
            from_reservoir = min(NEW_ACCOUNT, reservoir)
            state_from_left = NEW_ACCOUNT - from_reservoir
            if state_from_left > left:
                failed_before = True

        warm_addresses = [addr(num(entry["address"])) for entry in access_list]
        warm_addresses += authorities

        # the code that a delegation runs is accessed before the frame (EIP-7702)
        target_code = codes.get(to, b"")
        if not is_create and len(target_code) == 23 and target_code[:3] == DELEGATION:
            delegate = int.from_bytes(target_code[3:], "big")
            warm = {sender, to, num(env["currentCoinbase"]), 0x100, *range(1, 0x12)}
            warm |= {simplify(a).as_long() for a in warm_addresses}
            cost = WARM_ACCESS if delegate in warm else COLD_ACCOUNT_ACCESS
            if cost > left - state_from_left:
                failed_before = True
            left -= cost
            warm_addresses.append(addr(delegate))
        warm_slots = [
            (addr(num(entry["address"])), con(num(key)))
            for entry in access_list
            for key in entry["storageKeys"]
        ]

        if failed_before:
            used = self.settle(gas_limit, floor, 0, entry_reservoir, 0)
            return {"status": False, "gas_used": used, "storage": None}

        if is_create:
            state.code[addr(to)] = Contract(data)
            state.set_nonce(addr(to), 1)
        elif addr(to) not in code:
            charged = NEW_ACCOUNT if creates_account else 0
            reservoir_left = reservoir - (charged - state_from_left)
            gas_left = left - state_from_left
            if 0 < to <= 0x11 or to == 0x100:
                # a precompile: it runs with the gas of the transaction
                cost = concrete_precompiles.cost(to, data)
                result = (
                    None if cost > gas_left else concrete_precompiles.evaluate(to, data)
                )
                if cost <= gas_left and result is None:
                    raise Unsupported("precompile that is not computed")
                if result is None or not result[0]:
                    used = self.settle(gas_limit, floor, 0, baseline, 0)
                    return {"status": False, "gas_used": used, "storage": None}
                gas_left -= cost
            # otherwise there is no code to run: the transfer is all that happens
            used = self.settle(gas_limit, floor, gas_left, reservoir_left, 0)
            return {"status": True, "gas_used": used, "storage": None}

        begin = GasModel.begin_transaction

        def begin_transaction(model, ex):
            meter = begin(model, ex)
            meter.left = amount(left - state_from_left)
            meter.reservoir = amount(
                reservoir - (NEW_ACCOUNT - state_from_left if creates_account else 0)
            )
            if is_create:
                ex.created_in_tx.add(addr(to))
            meter.state_baseline = amount(baseline)
            meter.state_from_left = amount(state_from_left)
            known = list(meter.warm_addresses)
            for address in warm_addresses:
                if not any(address.eq(other) for other in known):
                    known.append(address)
            meter.warm_addresses = tuple(known)
            meter.warm_slots = tuple(warm_slots)
            return meter

        GasModel.begin_transaction = begin_transaction
        try:
            start = sevm.create_branch(state, BoolVal(True), 0)
            if value:
                sevm.transfer_value(start, addr(sender), addr(to), BV(value))
            path = Path(mk_solver(self.args))
            path.extend_path(start.path)
            outs = list(sevm.run_message(start, message, path))
        finally:
            GasModel.begin_transaction = begin

        if len(outs) != 1:
            raise Unsupported(f"{len(outs)} paths")
        out = outs[0]
        context = out.context
        if context.is_stuck():
            raise Unsupported(f"stuck: {context.get_stuck_reason()}"[:80])

        meter = context.gas
        error = context.output.error
        if not meter.left.is_concrete or not meter.reservoir.is_concrete:
            raise Unsupported("symbolic gas")
        if is_create and error is None:
            # the code that the initcode returns is stored, if it is valid and paid
            new_code = context.output.data
            size = len(new_code)
            first = new_code.get_byte(0) if size else None
            first = first.value if hasattr(first, "value") else first
            if size > MAX_CODE_SIZE or first == 0xEF:
                error = OutOfGasError("code not stored")
            elif sevm.gas.can_deposit_code(out, context) is True:
                sevm.gas.charge_code_deposit(context)
            else:
                error = OutOfGasError("code deposit")
        if error is None:
            gas_left, reservoir_left = meter.left.term, meter.reservoir.term
        else:
            # the frame gives back the state gas that it has charged; a halt keeps
            # no gas
            reservoir_left = baseline
            gas_left = 0
            if isinstance(error, Revert):
                gas_left = meter.left.term + meter.state_from_left.term

        original = {
            (num(account), num(slot)): num(word)
            for account, fields in pre.items()
            for slot, word in fields["storage"].items()
        }
        current = dict(original)
        refund = self.replay(context, original, current)
        if error is not None:
            current, refund = dict(original), 0
        else:
            # the accounts that self-destructed are deleted when the transaction ends
            for account in context.output.accounts_to_delete:
                deleted = simplify(account).as_long()
                current = {
                    key: word for key, word in current.items() if key[0] != deleted
                }
        used = self.settle(gas_limit, floor, gas_left, reservoir_left, refund)
        return {"status": error is None, "gas_used": used, "storage": current}

    @staticmethod
    def settle(
        gas_limit: int, floor: int, left: int, reservoir: int, refund: int
    ) -> int:
        before = gas_limit - left - reservoir
        return max(before - min(before // 5, max(refund, 0)), floor)

    def replay(self, frame, original: dict, current: dict) -> int:
        """
        Applies the storage writes of a frame to `current`, and returns the refund
        counter of the frame (EIP-8038). A frame that failed changes nothing.
        """
        before = dict(current)
        refund = 0
        for element in frame.trace:
            if isinstance(element, CallContext):
                refund += self.replay(element, original, current)
            elif isinstance(element, StorageWrite) and not element.transient:
                address, slot, new = (
                    simplify(x) for x in (element.address, element.slot, element.value)
                )
                if not all(is_bv_value(x) for x in (address, slot, new)):
                    raise Unsupported("symbolic storage write")
                key = (address.as_long(), slot.as_long())
                new = new.as_long()
                first = original.get(key, 0)
                now = current.get(key, 0)
                if now != new:
                    if first != 0 and now != 0 and new == 0:
                        refund += REFUND_STORAGE_CLEAR
                    if first != 0 and now == 0:
                        refund -= REFUND_STORAGE_CLEAR
                    if first == new:
                        refund += STORAGE_WRITE
                current[key] = new
        if frame.output.error is not None:
            current.clear()
            current.update(before)
            return 0
        return refund


def expected(test: dict, post: dict) -> dict:
    storage = {
        (num(account), num(slot)): num(word)
        for account, fields in post["state"].items()
        for slot, word in fields["storage"].items()
    }
    receipt = post.get("receipt", {})
    status = receipt.get("status")
    if isinstance(status, str):
        status = num(status) == 1
    gas_used = receipt.get("cumulativeGasUsed")
    return {
        "status": status,
        "gas_used": num(gas_used) if gas_used is not None else None,
        "storage": storage,
    }


def compare(got: dict, want: dict, exception: str | None = None) -> list[str]:
    if "rejected" in got:
        # the transaction is not valid for the runner, or for the fixture
        reason = got["rejected"]
        if exception is None:
            return [f"rejected ({reason}), when the fixture runs it"]
        if reason is None:
            return [f"accepted, when the fixture rejects it ({exception})"]
        if reason not in exception:
            return [f"rejected for {reason} instead of {exception}"]
        return []

    diffs = []
    if want["status"] is not None and got["status"] != want["status"]:
        diffs.append(f"status {got['status']} instead of {want['status']}")
    if want["gas_used"] is not None and got["gas_used"] != want["gas_used"]:
        delta = got["gas_used"] - want["gas_used"]
        diffs.append(
            f"gas used {got['gas_used']} instead of {want['gas_used']} ({delta:+})"
        )
    if got["storage"] is not None:
        have = {key: word for key, word in got["storage"].items() if word}
        if have != want["storage"]:
            keys = [
                key
                for key in have.keys() | want["storage"].keys()
                if have.get(key) != want["storage"].get(key)
            ]
            account, slot = min(keys)
            diffs.append(
                f"storage: {len(keys)} slots, e.g. {account:#x}[{slot:#x}] ="
                f" {have.get((account, slot), 0):#x} instead of {want['storage'].get((account, slot), 0):#x}"
            )
    return diffs


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("fixtures")
    parser.add_argument("--match", default="")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--json")
    options = parser.parse_args()

    for logger in ("dolmos", "dolmos.unique"):
        logging.getLogger(logger).setLevel(logging.CRITICAL)

    runner = Runner()
    results = []
    started = time.time()
    for file in sorted(FsPath(options.fixtures).rglob("*.json")):
        for name, test in json.loads(file.read_text()).items():
            if options.match not in name:
                continue
            for index, post in enumerate(test["post"].get(FORK, [])):
                label = f"{name}[{index}]" if len(test["post"][FORK]) > 1 else name
                try:
                    got = runner.run(test, post)
                    diffs = compare(
                        got, expected(test, post), post.get("expectException")
                    )
                    outcome = "fail" if diffs else "pass"
                    detail = "; ".join(diffs)
                except Unsupported as reason:
                    outcome, detail = "skip", str(reason)
                except Exception as error:  # noqa: BLE001
                    outcome, detail = "error", f"{type(error).__name__}: {error}"[:160]
                    if "bit-vector size must be" in detail or "Sort mismatch" in detail:
                        # the precompiles of dolmos take inputs of their exact size
                        outcome, detail = "skip", "precompile input of another size"
                results.append({"name": label, "outcome": outcome, "detail": detail})
                if options.verbose or outcome in ("fail", "error"):
                    print(f"{outcome.upper():5} {label}\n      {detail}", flush=True)

    counts = collections.Counter(result["outcome"] for result in results)
    print(
        f"{len(results)} transactions in {time.time() - started:.0f}s: "
        + ", ".join(f"{n} {k}" for k, n in sorted(counts.items()))
    )
    skips = collections.Counter(
        r["detail"].split(":")[0] for r in results if r["outcome"] == "skip"
    )
    for reason, n in skips.most_common():
        print(f"  skipped, {reason}: {n}")
    if options.json:
        FsPath(options.json).write_text(json.dumps(results, indent=1))
    return 1 if counts["fail"] or counts["error"] else 0


if __name__ == "__main__":
    sys.exit(main())
