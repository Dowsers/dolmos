// SPDX-License-Identifier: AGPL-3.0
pragma solidity >=0.8.0 <0.9.0;

import {Test} from "forge-std/Test.sol";

// Harnesses for the actors of `dolmos --entropy-search` (tests/test_entropy.py): the
// actors are the labeled addresses (makeAddr), the target senders, the --entropy-actors
// and the senders detected as the only ones allowed to call a function after setUp.

/// the admin can pause, set the fee, hand over or renounce the admin role
contract Vault {
    address public admin;
    bool public paused;
    uint256 public fee;
    uint256 public total;

    constructor(address _admin) {
        admin = _admin;
    }

    modifier onlyAdmin() {
        require(msg.sender == admin, "not admin");
        _;
    }

    function pause() external onlyAdmin {
        paused = true;
    }

    function unpause() external onlyAdmin {
        paused = false;
    }

    function setFee(uint8 newFee) external onlyAdmin {
        fee = newFee;
    }

    function transferAdmin(address to) external onlyAdmin {
        admin = to;
    }

    function renounceAdmin() external onlyAdmin {
        admin = address(0);
    }

    function deposit(uint64 amount) external {
        require(!paused, "paused");
        total += amount;
    }
}

contract VaultActorsTest is Test {
    Vault vault;
    address admin;
    address alice;

    function setUp() public {
        admin = makeAddr("admin");
        alice = makeAddr("alice");
        vault = new Vault(admin);
        targetContract(address(vault));
    }
}

/// the admin manages the operators, who set the price: the operator alice loses her
/// right when revoked, then the admin loses his when he renounces
contract Desk {
    address public admin;
    mapping(address => bool) public operator;
    uint256 public price;

    constructor(address _admin, address _operator) {
        admin = _admin;
        operator[_operator] = true;
    }

    function setPrice(uint256 newPrice) external {
        require(operator[msg.sender], "not operator");
        price = newPrice;
    }

    function revokeOperator(address account) external {
        require(msg.sender == admin, "not admin");
        operator[account] = false;
    }

    function renounceAdmin() external {
        require(msg.sender == admin, "not admin");
        admin = address(0);
    }
}

contract DeskActorsTest is Test {
    Desk desk;

    function setUp() public {
        address admin = makeAddr("admin");
        address alice = makeAddr("alice");
        desk = new Desk(admin, alice);
        targetContract(address(desk));
        targetSender(admin);
        targetSender(alice);
    }
}

/// the owner is the deployer (the test contract), without any label: detected as the
/// only sender allowed to call setStep()
contract Stepper {
    address public owner;
    uint256 public step = 1;
    uint256 public count;

    constructor() {
        owner = msg.sender;
    }

    function setStep(uint256 newStep) external {
        require(msg.sender == owner, "not owner");
        step = newStep;
    }

    function renounceOwnership() external {
        require(msg.sender == owner, "not owner");
        owner = address(0);
    }

    function bump() external {
        count += step;
    }
}

contract StepperActorsTest is Test {
    Stepper stepper;

    function setUp() public {
        stepper = new Stepper();
        targetContract(address(stepper));
    }
}

/// openMint() by the admin makes mint() public: anyone gains a right of the admin
contract Minter {
    address public admin;
    bool public open;
    uint256 public supply;

    constructor(address _admin) {
        admin = _admin;
    }

    function openMint() external {
        require(msg.sender == admin, "not admin");
        open = true;
    }

    function mint(uint64 amount) external {
        require(open || msg.sender == admin, "closed");
        supply += amount;
    }
}

contract MinterActorsTest is Test {
    Minter minter;

    function setUp() public {
        minter = new Minter(makeAddr("admin"));
        targetContract(address(minter));
    }
}

/// alice delegates her account to a wallet (EIP-7702): from Prague she stays an
/// externally owned account, which sends transactions, and can renounce
contract Wallet {
    function execute() external {}
}

contract Owned {
    address public owner;

    constructor(address _owner) {
        owner = _owner;
    }

    function renounceOwnership() external {
        require(msg.sender == owner, "not owner");
        owner = address(0);
    }
}

contract DelegatedOwnerTest is Test {
    Owned owned;

    function setUp() public {
        address alice = address(0xA11CE);
        vm.label(alice, "alice");
        vm.etch(alice, abi.encodePacked(hex"ef0100", address(new Wallet())));
        owned = new Owned(alice);
        targetContract(address(owned));
    }
}

/// renounceOwnership() is excluded by the annotation: never called after setUp, so the
/// owner keeps setStep()
/// @custom:dolmos --entropy-exclude renounceOwnership
contract StepperNoRenounceTest is StepperActorsTest {}
