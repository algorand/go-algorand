# AGENTS.md

This file provides guidance to coding agents when working with code in this repository.

## Common Development Commands

### Build
```bash
make build          # Build all binaries
make install        # Build and install binaries to $GOPATH/bin
make buildsrc       # Build main source (faster than full build)
```

### Testing
```bash
make test           # Run unit tests
make fulltest       # Run unit tests with race detection
make shorttest      # Run short tests with race detection
make integration    # Run integration tests
make testall        # Run all tests (unit + integration)
```

### Code Quality
```bash
make sanity         # Run all checks (fmt, lint, fix, tidy)
make fmt            # Format code and check licenses
make lint           # Run linter (requires deps)
make fix            # Run algofix tool
make vet            # Run go vet
make tidy           # Clean up go.mod files
```

### Code Generation

Some code must be re-generated after changes. Run the following to regenerate auto-generated code if changes are made to relevant files.

```
make rebuild_kmd_swagger                       # Rebuild swagger.json files
make generate                                  # Regenerate for stringer et al.
make expectlint                                # Run expect linter
touch data/transactions/logic/fields_string.go # Ensure rebuild of teal specs
make -C data/transactions/logic                # Update TEAL Specs
touch daemon/algod/api/algod.rest.oas3.yml     # Ensure rebuild of API spec
make -C daemon/algod/api generate              # Regenerate protocol/combined OAS3, OAS2, and REST server
make msgp                                      # Regenerate msgp files
```

To verify that this wasn't missed, we run verification steps, which can be found in `scripts/travis/codegen_verification.sh`. If code is not clean, it will fail CI checks.

### Development Setup
```bash
./scripts/configure_dev.sh                    # Initial environment setup
```

### Single Test Execution
```bash
go test -v -run TestName ./path/to/package    # Run specific test
go test -v ./agreement/...                    # Run tests in package tree rooted at agreement
go test -v ./agreement/                       # Run tests for just the agreement package
```

### Running E2E tests
E2E tests run one or more algod processes, each with their own data directory containing logs and configuration (created in a subdirectory of TESTDIR). If an E2E test fails, useful information can often be found in the node.log files produced by algod while running the test. For example:
```bash
export NODEBINDIR=~/go/bin # path to algod, goal, etc. Code changes to goal or algod require rebuilding with "make" to place new binaries here before running E2E tests.
export TESTDATADIR=`pwd`/test/testdata # path to go-algorand/test/testdata
export TESTDIR=/tmp
# network and node data will be created in /tmp/TestAssetSend/, logs in /tmp/TestAssetSend/Primary/node.log and /tmp/TestAssetSend/Node/node.log
go test ./test/e2e-go/features/transactions -run TestAssetSend -v -timeout=0
```

## Architecture Overview

### Main Binaries
- **`algod`**: Core blockchain node daemon (consensus, networking, REST API)
- **`kmd`**: Key Management Daemon (secure wallet operations, isolated process)
- **`goal`**: Primary CLI tool for node interaction and account management
- **`algokey`**: Standalone key generation and management utility

### Core Components

#### Node Layer (`node/`)
Central orchestrator that integrates all subsystems. The `AlgorandFullNode` struct manages:
- Ledger state and transaction pool
- Network communication and message routing
- Agreement service for consensus participation
- Catchup service for blockchain synchronization

#### Agreement Layer (`agreement/`)
Implements Algorand's Byzantine Agreement protocol:
- **Service**: Main consensus coordinator
- **State Machine**: Manages consensus rounds, periods, and steps
- **Vote/Proposal Managers**: Handle consensus message flow
- **CryptoVerifier**: Asynchronous signature verification

#### Ledger Layer (`ledger/`)
Manages blockchain state using tracker-based architecture:
- **Blockchain Storage**: Sequential block storage with certificates
- **Trackers**: Independent state machines consuming blockchain events
  - `accountUpdates`: Account balances and application state
  - `acctsOnline`: Online account tracking for consensus
  - `catchpointTracker`: Catchpoint generation for fast sync
  - `txTail`: Recent transaction tracking
- **Atomic Updates**: Coordinated state transitions across trackers

#### Network Layer (`network/`)
Supports multiple networking implementations through `GossipNode` interface:
- **WebSocket Network**: Traditional relay-based topology
- **P2P Network**: LibP2P-based peer-to-peer networking
- **Hybrid Network**: Combines both approaches

#### Data Layer (`data/`)
- **Transaction Pool**: Manages pending transactions
- **Transaction Handler**: Processes incoming network transactions
- **Account Manager**: Handles participation key lifecycle
- **Core Types**: Transactions, blocks, accounts, and protocol structures

#### Cryptography (`crypto/`)
- Ed25519 signatures, multisig, LogicSig (smart signatures)
- VRF (Verifiable Random Functions) for consensus leader selection
- State proof cryptography for light client verification
- Merkle tree implementations for data integrity

### Key Architectural Patterns

#### Interface-Based Design
System boundaries defined by Go interfaces:
- `GossipNode`: Network abstraction
- `BlockValidator`/`BlockFactory`: Consensus integration
- `Ledger`: Storage abstraction
- `KeyManager`: Cryptographic operations

#### Tracker Pattern
Ledger uses independent state machines that can rebuild from blockchain events, enabling:
- Stateless tracker logic with optional persistent caching
- Atomic coordinated updates across different state types
- Efficient state rebuilding and validation

#### Concurrent Architecture
- Agreement service separates concurrent I/O from serialized protocol logic
- Crypto verification runs in dedicated thread pools
- Network and disk operations use separate goroutines

#### Security Isolation
- KMD runs as separate process to isolate key material
- Transaction verification separated from consensus participation
- Clear boundaries between trusted and untrusted operations

## Development Guidelines

### Testing Strategy
- Unit tests focus on individual component logic
- Integration tests verify cross-component interactions
- Race detection enabled for concurrent code validation
- Benchmark tests for performance-critical paths

### Paginated Resource Lookups (`ledger/acctupdates.go`)
The `lookupAssetResources`, `lookupApplicationResources`, and `lookupBoxResources` functions follow the same pattern: walk in-memory deltas backwards, query the DB, then merge the two result sets. These functions must stay closely aligned — a bug fix or structural change in one almost certainly requires the same change in the others. They are candidates for future consolidation into shared generic logic.

Their corresponding `Ledger`-level wrappers in `ledger/ledger.go` (`LookupAssets`, `LookupApplications`, `LookupBoxes`) must each hold `trackerMu.RLock()`, matching every other method that accesses tracker state.

### Code Organization
- Interface-first design for testability and modularity
- Dependency injection for component assembly
- Clear separation between protocol logic and implementation details
- Consistent error handling patterns throughout

### Comments
Reviewers and future maintainers read comments without any of the context of the session that produced them. Keep them succinct, clear, and precise: make each point once, in plain sentences, without preamble, hedging, or rephrasing.
- Explain why, or what is non-obvious, rather than restating what the code does or what the surrounding code already makes evident.
- Describe the code the comment is attached to. Reasoning about a callee, another code path, or a later round belongs next to that code.
- Be concrete: name the functions, fields, or locks involved. For a race, name both operations.
- Use identifiers from the code rather than coined labels and avoid inventing terms that may already mean something else in this project.
- Do not rewrite accurate existing comments as part of an unrelated change. It adds review noise and can drop details.
- Do not refer to the current task, conversation, review feedback, or earlier versions of the code under development ("now uses X instead of Y", "fixed per review").
- Tests may use more narrative comments that summarize what the next few lines set up or check, since test code is often harder to follow.
- Use plain wording and plain ASCII: no emojis, em dashes, or vague labels like "load-bearing".

### Mutexes
Use `deadlock.Mutex` and `deadlock.RWMutex` from `github.com/algorand/go-deadlock` instead of `sync.Mutex` and `sync.RWMutex`. They behave the same, but builds with deadlock detection enabled report lock-order inversions and locks held too long. CI fails on any `sync` mutex (`algofix -error` in `scripts/travis/codegen_verification.sh`). `make fix` rewrites them, but it does not remove a `sync` import that is no longer used, so write `deadlock` from the start. A struct field that really needs a `sync` mutex can opt out with the tag `algofix:"allow sync.Mutex"`, which covers `sync.RWMutex` as well.

### Performance Considerations
- Tracker pattern enables efficient state caching
- Asynchronous block writing with in-memory queues
- Parallel transaction verification
- Catchpoint mechanism for fast node synchronization

### Protocol Evolution
- Consensus parameters support versioning for upgrades
- Backward compatibility maintained through careful interface design
- Feature flags and gradual rollout mechanisms

### Sibling repositories
- ../specs contains the Algorand Specification. When directed, make
  spec updates to describe protocol changes there. As a rule, new
  consensus parameters, or changes to existing parameters will require
  an update to the specification. Changes for new opcodes can usually
  be handled by running `make logic`.
- ../go-algorand-sdk contains the Go language SDK to access `algod`
  and `indexer`, as well as utilities such as transaction creation and
  signing. New REST endpoints and new transaction fields and types
  will often require updates here. ./scripts/export_sdk_types.py is
  useful for preparing changes to accommodate changes to go-algorand
  types.
