# Plan: Building a Smart Contract Fuzzer in JavaScript (Inspired by ItyFuzz)

## Context

The user wants to build a tool similar to ItyFuzz — a smart contract fuzzer for the EVM — from scratch using JavaScript. ItyFuzz is a Rust-based hybrid fuzzer that combines coverage-guided fuzzing with symbolic execution to find vulnerabilities in Ethereum smart contracts. This plan provides a step-by-step guide to building a JS equivalent, mapping each ItyFuzz component to its JavaScript counterpart.

**Key trade-offs vs Rust/ItyFuzz:**
- **Performance**: JS is ~10-50x slower for CPU-bound fuzzing. Mitigate with native EVM libs and worker threads.
- **EVM fidelity**: `@ethereumjs/evm` provides a production-grade EVM in JS with opcode-level hooks.
- **Ecosystem**: Rich npm ecosystem for ABI encoding, RPC, and Solidity tooling.

---

## Step 1: Project Setup & Dependencies

### 1.1 Initialize TypeScript project
```bash
mkdir sol-fuzzer && cd sol-fuzzer
npm init -y
npm install typescript @types/node ts-node --save-dev
npx tsc --init  # target: ES2022, module: Node16
```

### 1.2 Core dependencies
| Package | Purpose | ItyFuzz Equivalent |
|---|---|---|
| `@ethereumjs/evm` | EVM execution engine | `revm` |
| `@ethereumjs/vm` | Full VM with state management | `revm` + `FuzzHost` |
| `@ethereumjs/statemanager` | Account/storage state | `EVMState` (HashMap-based) |
| `@ethereumjs/common` | Chain config | Chain constants |
| `ethers` (v6) | ABI encoding/decoding, RPC | `ethers-rs` |
| `solc` (solcjs) | Solidity compilation | External `solc` binary |

### 1.3 Project structure
```
sol-fuzzer/
├── src/
│   ├── index.ts              # CLI entry point
│   ├── config.ts             # CLI arg parsing (commander)
│   ├── evm/
│   │   ├── executor.ts       # EVM execution wrapper
│   │   ├── host.ts           # Custom state manager + hooks
│   │   ├── input.ts          # Fuzzing input representation
│   │   ├── state.ts          # VM state snapshots
│   │   └── middleware/
│   │       ├── coverage.ts   # Coverage tracking middleware
│   │       └── reentrancy.ts # Reentrancy detection
│   ├── fuzzer/
│   │   ├── loop.ts           # Main fuzzing loop
│   │   ├── scheduler.ts      # Input scheduling / power scheduling
│   │   ├── corpus.ts         # Input corpus management
│   │   └── mutator.ts        # ABI-aware mutation engine
│   ├── abi/
│   │   ├── loader.ts         # Load ABI + bytecode from compiler output
│   │   ├── encoder.ts        # ABI encode/decode helpers
│   │   └── types.ts          # ABI type definitions
│   ├── oracles/
│   │   ├── oracle.ts         # Oracle base interface
│   │   ├── reentrancy.ts     # Reentrancy oracle
│   │   ├── erc20.ts          # ERC20 balance manipulation
│   │   ├── selfdestruct.ts   # Selfdestruct detection
│   │   └── invariant.ts      # User-defined invariant checks
│   ├── feedback/
│   │   ├── coverage.ts       # Coverage feedback
│   │   └── comparison.ts     # CMP feedback for guided mutation
│   └── reporter/
│       └── index.ts          # Vulnerability report output
├── tests/
├── package.json
└── tsconfig.json
```

---

## Step 2: EVM Execution Engine

**ItyFuzz equivalent**: `src/evm/vm.rs` (EVMExecutor wrapping REVM)

### 2.1 Wrap `@ethereumjs/evm` with opcode hooks

```typescript
// src/evm/executor.ts
import { EVM } from '@ethereumjs/evm'
import { DefaultStateManager } from '@ethereumjs/statemanager'
import { Address } from '@ethereumjs/util'

interface ExecutionResult {
  success: boolean
  returnValue: Buffer
  gasUsed: bigint
  logs: Log[]
  stateChanges: StateSnapshot
  controlLeaks: ControlLeakContext[]  // for reentrancy
}

class EVMExecutor {
  private evm: EVM
  private stateManager: DefaultStateManager
  private middlewares: Middleware[]

  // Execute a single transaction input
  async execute(input: FuzzInput): Promise<ExecutionResult> { ... }

  // Snapshot/restore state for corpus management
  async snapshot(): Promise<StateSnapshot> { ... }
  async restore(snapshot: StateSnapshot): Promise<void> { ... }
}
```

### 2.2 Opcode-level instrumentation via EVM events

`@ethereumjs/evm` emits events on each opcode step. Use these for coverage + middleware:

```typescript
evm.events.on('step', (data: InterpreterStep, next: () => void) => {
  const pc = data.pc
  const opcode = data.opcode.name

  // Run middleware pipeline
  for (const mw of this.middlewares) {
    mw.onStep(data)
  }
  next()
})
```

This is the JS equivalent of ItyFuzz's `Middleware` trait that hooks into every REVM opcode.

### 2.3 State management

Use `@ethereumjs/statemanager` with checkpoint/commit/revert for fast state snapshots:
```typescript
await stateManager.checkpoint()   // save state
// ... execute transaction ...
await stateManager.revert()       // rollback
// OR
await stateManager.commit()       // keep changes
```

---

## Step 3: Contract Loading

**ItyFuzz equivalent**: `src/evm/contract_utils.rs` (ContractLoader)

### 3.1 Load from Solidity compiler output

```typescript
// src/abi/loader.ts
import { ethers } from 'ethers'
import solc from 'solc'

interface ContractInfo {
  name: string
  abi: ethers.InterfaceAbi
  bytecode: string
  deployedBytecode: string
  functions: FunctionInfo[]  // parsed function signatures
}

// Load from solc JSON output or Hardhat/Foundry artifacts
function loadFromArtifact(artifactPath: string): ContractInfo { ... }

// Compile .sol files directly
function compileAndLoad(solPath: string): ContractInfo[] { ... }
```

### 3.2 Extract function signatures and parameter types

Parse the ABI to build a catalog of callable functions with their parameter types. This is essential for ABI-aware mutation:

```typescript
interface FunctionInfo {
  name: string
  selector: string          // 4-byte selector
  inputs: ParamType[]       // typed parameters
  stateMutability: string   // view, pure, payable, nonpayable
}
```

### 3.3 Extract constants from bytecode

Scan deployed bytecode for PUSH instructions to extract embedded constants (addresses, uint values). ItyFuzz does this in `bytecode_analyzer.rs` to seed the initial corpus:

```typescript
function extractConstants(bytecode: string): {
  addresses: string[]
  uint256s: bigint[]
  bytes32s: string[]
}
```

---

## Step 4: Input Representation & ABI-Aware Mutation

**ItyFuzz equivalent**: `src/evm/input.rs` (EVMInput) + `src/evm/mutator.rs`

### 4.1 Define the fuzzing input

```typescript
// src/evm/input.ts
interface FuzzInput {
  caller: Address           // tx.origin / msg.sender
  target: Address           // target contract
  functionSelector: string  // 4-byte function selector
  args: ABIValue[]          // typed arguments (for ABI-aware mutation)
  value: bigint             // msg.value (ETH sent)
  stateRef: string          // reference to a VM state snapshot in corpus
  blockContext: BlockContext // block.number, block.timestamp, etc.
}

type ABIValue =
  | { type: 'uint256'; value: bigint }
  | { type: 'address'; value: string }
  | { type: 'bytes';   value: Buffer }
  | { type: 'bool';    value: boolean }
  | { type: 'tuple';   value: ABIValue[] }
  | { type: 'array';   value: ABIValue[] }
  // ... other Solidity types
```

### 4.2 ABI-aware mutators

```typescript
// src/fuzzer/mutator.ts
class ABIMutator {
  // Mutate a single argument based on its type
  mutateValue(val: ABIValue): ABIValue { ... }

  // Strategy list (mirrors ItyFuzz's mutator):
  // - Bit flip (for integers)
  // - Boundary values (0, 1, MAX_UINT256, type(uint).max)
  // - Dictionary values (constants extracted from bytecode)
  // - Random bytes (for bytes/string types)
  // - Address swap (use known contract addresses)
  // - Cross-input splicing (combine args from different corpus entries)

  mutateInput(input: FuzzInput, corpus: Corpus): FuzzInput { ... }
}
```

### 4.3 Seed corpus generation

For each loaded contract, generate initial inputs by:
1. Creating one input per public/external function
2. Using default/zero values for arguments
3. Adding extracted bytecode constants to the value dictionary

---

## Step 5: Coverage Collection & Feedback

**ItyFuzz equivalent**: `src/feedback.rs` + coverage middleware in `src/evm/middlewares/coverage.rs`

### 5.1 Branch coverage map

```typescript
// src/feedback/coverage.ts
const MAP_SIZE = 65536
const coverageMap = new Uint8Array(MAP_SIZE)  // branch hit counts

// On each JUMP/JUMPI opcode:
function trackBranch(fromPC: number, toPC: number): void {
  const hash = ((fromPC >> 1) ^ toPC) % MAP_SIZE
  coverageMap[hash]++
}
```

This mirrors ItyFuzz's `JMP_MAP` — a shared-memory bitmap tracking edge coverage.

### 5.2 Comparison feedback

```typescript
// src/feedback/comparison.ts
// Track CMP-like opcodes (EQ, LT, GT, SLT, SGT) to guide mutation
const cmpMap = new Map<number, { left: bigint; right: bigint }>()

function trackComparison(pc: number, left: bigint, right: bigint): void {
  cmpMap.set(pc, { left, right })
  // Use the compared values as mutation hints
}
```

### 5.3 Determining "interesting" inputs

An input is interesting if it:
- Discovers new coverage edges (new bits set in coverageMap)
- Reveals new comparison values (new entries in cmpMap)
- Reaches new code paths (new PCs visited)

```typescript
function isInteresting(prevMap: Uint8Array, newMap: Uint8Array): boolean {
  for (let i = 0; i < MAP_SIZE; i++) {
    if (newMap[i] > 0 && prevMap[i] === 0) return true  // new edge
  }
  return false
}
```

---

## Step 6: Fuzzing Loop & Scheduling

**ItyFuzz equivalent**: `src/fuzzers/evm_fuzzer.rs` + `src/scheduler.rs`

### 6.1 Core fuzzing loop

```typescript
// src/fuzzer/loop.ts
async function fuzzLoop(config: FuzzConfig): Promise<void> {
  const executor = new EVMExecutor(config)
  const corpus = new Corpus()
  const scheduler = new PowerScheduler(corpus)
  const mutator = new ABIMutator(config.dictionary)
  const oracles = loadOracles(config)

  // 1. Seed corpus
  for (const contract of config.contracts) {
    corpus.addSeeds(generateSeeds(contract))
  }

  // 2. Main loop
  let iterations = 0
  while (!config.shouldStop(iterations)) {
    // a. Select input from corpus (power scheduling)
    const baseInput = scheduler.select()

    // b. Mutate
    const mutatedInput = mutator.mutateInput(baseInput, corpus)

    // c. Execute
    const prevCoverage = coverageMap.slice()
    const result = await executor.execute(mutatedInput)

    // d. Check feedback
    if (isInteresting(prevCoverage, coverageMap)) {
      corpus.add(mutatedInput, result)
      scheduler.notifyNewCoverage(mutatedInput)
    }

    // e. Run oracles (vulnerability detection)
    for (const oracle of oracles) {
      const bugs = oracle.check(mutatedInput, result)
      if (bugs.length > 0) reportBugs(bugs)
    }

    // f. Handle control leaks (reentrancy)
    for (const leak of result.controlLeaks) {
      corpus.addInfantState(leak)
    }

    iterations++
  }
}
```

### 6.2 Power scheduling

Allocate more fuzzing energy to inputs that discover new coverage:

```typescript
// src/fuzzer/scheduler.ts
class PowerScheduler {
  private energyMap = new Map<string, number>()  // input ID → energy

  select(): FuzzInput {
    // Weighted random selection based on energy scores
    // Inputs that found new coverage get higher energy
  }

  notifyNewCoverage(input: FuzzInput): void {
    // Boost energy for this input and similar inputs
  }
}
```

### 6.3 Infant state corpus (for reentrancy)

Maintain a secondary corpus of intermediate VM states (captured at external call points). When fuzzing, sometimes start from an infant state instead of the initial state:

```typescript
class Corpus {
  inputs: FuzzInput[]           // transaction corpus
  infantStates: StateSnapshot[] // mid-execution states

  selectState(): StateSnapshot {
    // Weighted selection favoring states that led to new coverage
  }
}
```

---

## Step 7: Middleware Pipeline

**ItyFuzz equivalent**: `src/evm/middlewares/`

### 7.1 Middleware interface

```typescript
// src/evm/middleware/types.ts
interface Middleware {
  name: string
  onStep(step: InterpreterStep): void      // called per opcode
  onCall(call: CallContext): void           // called on CALL/DELEGATECALL
  onReturn(result: ReturnContext): void     // called on RETURN/REVERT
}
```

### 7.2 Coverage middleware

Track `JUMP`, `JUMPI` destinations for edge coverage:
```typescript
class CoverageMiddleware implements Middleware {
  onStep(step: InterpreterStep) {
    if (step.opcode.name === 'JUMP' || step.opcode.name === 'JUMPI') {
      trackBranch(step.pc, /* target from stack */)
    }
  }
}
```

### 7.3 Reentrancy detection middleware

Detect when execution makes an external `CALL` and save the context:
```typescript
class ReentrancyMiddleware implements Middleware {
  private callStack: CallContext[] = []

  onCall(call: CallContext) {
    this.callStack.push(call)
    // Save current execution context as "control leak"
    if (this.callStack.length > 1) {
      // Re-entrant call detected — save as infant state
    }
  }
}
```

---

## Step 8: Vulnerability Detection (Oracles)

**ItyFuzz equivalent**: `src/evm/oracles/` + `src/oracle.rs`

### 8.1 Oracle interface

```typescript
// src/oracles/oracle.ts
interface Oracle {
  name: string
  // Called after each execution to check for vulnerabilities
  check(input: FuzzInput, result: ExecutionResult): Bug[]
}

interface Bug {
  oracle: string        // which oracle found it
  severity: string      // critical, high, medium, low
  description: string
  input: FuzzInput      // the triggering input
  trace: string[]       // execution trace
}
```

### 8.2 Implement key oracles

| Oracle | What it detects | How |
|---|---|---|
| **Reentrancy** | Re-entrant calls that modify state | Track SSTORE after re-entrant CALL |
| **ERC20 Balance** | Token balance manipulation / theft | Compare attacker's token balance before/after |
| **Selfdestruct** | Contracts that can be destroyed | Monitor SELFDESTRUCT opcode |
| **Invariant** | User-defined invariant violations | Call `invariant_*()` functions after each tx |
| **ArbitraryCall** | Unchecked external calls | Detect CALL to attacker-controlled address |

### 8.3 Example: Reentrancy oracle

```typescript
class ReentrancyOracle implements Oracle {
  check(input: FuzzInput, result: ExecutionResult): Bug[] {
    // If execution had a re-entrant call AND state was modified
    // between the two calls, flag as reentrancy
    const bugs: Bug[] = []
    for (const leak of result.controlLeaks) {
      if (leak.stateModified && leak.reEntrant) {
        bugs.push({
          oracle: 'reentrancy',
          severity: 'critical',
          description: `Reentrancy in ${leak.targetFunction}`,
          input,
          trace: leak.callTrace
        })
      }
    }
    return bugs
  }
}
```

---

## Step 9: On-Chain Forking (Optional)

**ItyFuzz equivalent**: `src/evm/onchain/`

### 9.1 Fork state from a live chain

```typescript
import { ethers } from 'ethers'

class OnChainStateManager {
  private provider: ethers.JsonRpcProvider
  private cache = new Map<string, string>()  // slot → value cache

  // Fetch storage on-demand (lazy loading)
  async getStorageAt(address: Address, slot: bigint): Promise<bigint> {
    const key = `${address}:${slot}`
    if (!this.cache.has(key)) {
      const value = await this.provider.getStorage(address.toString(), slot)
      this.cache.set(key, value)
    }
    return BigInt(this.cache.get(key)!)
  }

  // Fetch contract bytecode on-demand
  async getCode(address: Address): Promise<Buffer> { ... }
}
```

### 9.2 Integrate with executor

Override the stateManager's storage access to fall back to RPC when a slot is not in the local state.

---

## Step 10: CLI & Reporting

### 10.1 CLI interface

```bash
# Fuzz local contracts
npx sol-fuzzer --target ./artifacts/MyContract.json --timeout 60

# Fuzz on-chain
npx sol-fuzzer --target 0x1234... --rpc https://eth.llamarpc.com --block 18000000

# With specific oracles
npx sol-fuzzer --target ./out/ --oracles reentrancy,erc20,invariant
```

Use `commander` or `yargs` for CLI argument parsing.

### 10.2 Reporting

Output found vulnerabilities as JSON and human-readable reports:
```
[CRITICAL] Reentrancy in Contract.withdraw()
  Trigger: caller=0xAttacker, value=1 ETH
  Sequence:
    1. deposit(1 ETH)
    2. withdraw() → re-enters withdraw() before balance update
  Coverage: 45/120 branches (37.5%)
```

---

## Step 11: Performance Optimizations

### 11.1 Worker threads for parallel fuzzing
```typescript
import { Worker } from 'worker_threads'
// Run N fuzzing workers sharing a coverage map via SharedArrayBuffer
const sharedCoverage = new SharedArrayBuffer(MAP_SIZE)
```

### 11.2 State snapshot optimization
- Use structural sharing (immutable data structures) for VM state
- Cache commonly-accessed storage slots
- Use `@ethereumjs/statemanager` checkpoint/revert (cheap copy-on-write)

### 11.3 Minimize RPC calls for on-chain mode
- Aggressive caching of storage slots and bytecode
- Batch RPC requests with `eth_call` multicall

---

## Step 12: Testing & Verification

### 12.1 Unit tests
- Test each mutator strategy produces valid ABI-encoded inputs
- Test coverage tracking correctly identifies new edges
- Test each oracle detects its target vulnerability

### 12.2 Integration tests with known-vulnerable contracts
Create test contracts with known bugs (similar to ItyFuzz's `tests/evm/` directory):
```
tests/
├── contracts/
│   ├── Reentrancy.sol       # known reentrancy bug
│   ├── ERC20Drain.sol       # token balance manipulation
│   ├── SelfdestructMe.sol   # selfdestruct vulnerability
│   └── InvariantBreak.sol   # invariant violation
├── integration.test.ts
```

### 12.3 Verification steps
1. `npm run build` — compile TypeScript
2. `npm test` — run unit tests
3. `npx sol-fuzzer --target tests/contracts/Reentrancy.sol --timeout 30` — verify it finds the reentrancy bug
4. Compare coverage % against a known baseline

---

## Implementation Order (Recommended)

| Phase | Steps | What you get |
|---|---|---|
| **Phase A: Foundation** | Steps 1-3 | Project skeleton, EVM execution, contract loading |
| **Phase B: Basic Fuzzing** | Steps 4-6 | Random + coverage-guided fuzzing with ABI-aware mutation |
| **Phase C: Bug Detection** | Steps 7-8 | Middleware pipeline + oracle-based vulnerability detection |
| **Phase D: Advanced** | Steps 9-11 | On-chain forking, CLI, performance optimizations |
| **Phase E: Validation** | Step 12 | Testing against known-vulnerable contracts |

Start with Phase A+B to get a working coverage-guided fuzzer, then layer on oracle-based detection in Phase C.

---

## ItyFuzz Source Files to Reference

These are the most important files to study when mapping ItyFuzz concepts to your JS code:

| JS Component | ItyFuzz Reference File | Key Lines/Concepts |
|---|---|---|
| EVM executor + state | `src/evm/vm.rs` | EVMState struct (lines 230-269), execute flow, control leak handling |
| ABI types + mutation | `src/evm/abi.rs` | BoxedABI, ABI trait, type hierarchy (T256, TArray, TDynamic) |
| Fuzzing loop | `src/fuzzer.rs` | ItyFuzzer, dual-corpus select-mutate-execute-feedback loop |
| Mutation strategy | `src/evm/mutator.rs` | AccessPattern (lines 52-102), 87%/13% ABI vs env mutation split |
| Oracle/Producer pattern | `src/oracle.rs` | OracleCtx, Producer trait, Oracle trait |
| Contract loading | `src/evm/contract_utils.rs` | ContractLoader, ABIConfig struct |
| Bytecode analysis | `src/evm/bytecode_analyzer.rs` | PUSH constant extraction for seed dictionary |
| Power scheduling | `src/evm/scheduler.rs` | PowerABIScheduler with uncovered-branch weighting |
| State corpus | `src/scheduler.rs` | SortedDroppingScheduler with voting + garbage collection |
| Middleware hooks | `src/evm/middlewares/middleware.rs` | Middleware trait, invoke_middlewares! macro |

---

## Detailed Trade-offs: JavaScript vs Rust

| Aspect | Rust (ItyFuzz) | JavaScript/TypeScript |
|---|---|---|
| EVM speed | ~10M opcodes/sec (revm) | ~100K-1M opcodes/sec (EthereumJS) |
| Memory | Fine-grained, no GC pauses | GC pauses, higher overhead |
| Coverage maps | Static mut arrays, zero-cost | Uint8Array — still fast |
| Concurrency | Single-threaded (LibAFL) | Worker threads + SharedArrayBuffer |
| Control leak | Deep interpreter access | Needs EVM fork or approximation via `message` events |
| Development speed | Slower (Rust complexity) | Faster iteration, easier debugging |
| Ecosystem | Smaller but precise | Huge npm ecosystem |

**Recommendation**: Accept the 10-50x perf hit for v1. Focus on correct ABI-aware mutation and oracle coverage. Optimize later with WASM-compiled revm or native addons if needed.
