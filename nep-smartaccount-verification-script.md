```text
NEP: <to be assigned>
Title: SmartAccount Verification Script
Author: Jimmy Liao
Discussions-To: https://github.com/neo-project/proposals/issues/256
Status: Draft
Type: Standard
Created: 2026-12-12
```

## Abstract

This proposal defines the two-script verification model and native `SmartAccount` protocol for Neo N3. Every SmartAccount derives a permanent 20-byte `accountId = Hash160(initialVerificationScript)` from its initial controller verification script, maps `accountId` to a fixed 62-byte proxy `VerificationScript` and permanent receiving address, and stores a replaceable controller verification script on-chain. Transaction witnesses supply canonical `PUSHDATA` argument pushes against the 62-byte proxy script, which packs them via `DEPTH; PACK` and delegates to the native `SmartAccount` contract activated at `HF_Iara`.

## Motivation

A wallet must be able to derive a receiving address offline, and an indexer must be able to recognize a SmartAccount proxy without guessing from a method name. A user who rotates keys or changes signing policies (single-key ECDSA, post-quantum schemes such as Falcon-padded-1024, UOV-Is-pkc, or SQIsign-I, multisig/threshold, or custom NeoVM logic) needs the same receiving address after the change. Separating the fixed 62-byte proxy script in the witness from the replaceable controller verification script in native storage keeps address derivation deterministic while allowing large post-quantum public keys (such as 66,576-byte UOV-Is-pkc keys) to live on-chain within standard `HF_Iara` limits without a separate key registry or SmartAccount-specific witness size exception.

### One proxy script for classical, post-quantum, and programmable accounts (informative)

A wallet can use one uniform creation flow for ECDSA, Falcon-padded-1024, UOV-Is-pkc, SQIsign-I, threshold, and custom NeoVM accounts. The same 62-byte proxy script and receiving address persist from initial funding and account opening through any number of controller rotations.

## Specification

The terms MUST, MUST NOT, SHOULD, and MAY have the meanings in RFC 2119.

### 1. Native contract and activation (`HF_Iara`)

The native contract `SmartAccount` is registered with:

- Contract ID: `-13`
- Pinned script hash (display `UInt160`): `0x398dc3f0227d7efac5533ed5ce9937390c158084`
- Wire-order hash (`core20`): `8480150c393799ced53e53c5fa7e7d22f0c38d39`
- Activation hardfork: `HF_Iara` (`Activations = [Hardfork.HF_Iara]`)

`SmartAccount` is deployed during `OnPersist` at the `HF_Iara` activation height. If `H_Iara > 0`, application scripts in block `H_Iara` can call `SmartAccount` after `OnPersist`. Proxy witnesses for that block are verified against the committed state of block `H_Iara - 1`, so they cannot use `SmartAccount` until block `H_Iara + 1`. If `H_Iara = 0`, the contract is available in the genesis state.

`SmartAccount` uses the standard `HF_Iara` protocol limits with no SmartAccount-specific witness ceiling exception:

- `Witness.MaxInvocationScript = 2,048` bytes (pre-Iara legacy: `1,024` bytes)
- `Witness.MaxVerificationScript = 2,048` bytes (pre-Iara legacy: `1,024` bytes)
- `Transaction.MaxTransactionSize = 102,400` bytes (`100 KiB`, also bounding `Transaction.Script`)
- Controller verification script / storage value ceiling: `98,304` bytes (`96 KiB`, `MaxStorageValueSizeFromIara`)
- Controller verification nesting limit: `MaxControllerVerifyDepth = 1`
- Proxy witness argument count ceiling: `MaxProxyArgs = 255`
- Verification gas cap: standard `Helper.MaxVerificationGas` (`1.5 GAS`)

### 2. Two-script identity model

A SmartAccount uses two verification scripts:

1. **Controller verification script**: NeoVM bytecode implementing the account's authorization policy. A valid controller script MUST be non-empty, at most `98,304` bytes, and pass strict NeoVM bytecode verification.
2. **Proxy verification script**: The fixed 62-byte script carried in transaction witnesses.

Account identity is derived once from the exact bytes of `initialVerificationScript` (excluding any serialized length prefix):

```text
accountId        = Hash160(initialVerificationScript)
proxyScript      = CreateProxyScript(accountId)
receivingAddress = Hash160(proxyScript)
address          = Base58Check(addressVersion || receivingAddress)
```

Here `Hash160(data) = RIPEMD160(SHA256(data))`. Use the 20 wire-order bytes of `accountId`; a display-form `UInt160` reverses these bytes at the display boundary. Reject a zero `accountId` or a length other than 20. For Neo N3 address examples, `addressVersion` is `0x35`.

Replacing the controller verification script via `updateVerificationScript` NEVER changes `accountId`, `proxyScript`, or `receivingAddress`. Wallets MUST retain the original `accountId` after rotation rather than rederiving it from the replacement controller script.

### 3. Proxy `VerificationScript`

Concatenate the following 62 bytes without an outer length prefix. The symbol `||` denotes byte concatenation.

```text
43 C0 || 0C 14 || accountId(20 B) || 12 C0 15 || 0C 06 || UTF8("verify") || 0C 14 || core20(20 B) || 41 62 7D 5B 52
```

| Offset | Bytes | Instruction | Effect |
|---:|---:|---|---|
| 0 | 1 | `DEPTH` | Push the current evaluation stack depth (`k`). |
| 1 | 1 | `PACK` | Pop `k` stack items (top-first) into `args`. |
| 2 | 22 | `PUSHDATA1 14` and `accountId` | Push the 20-byte account identifier. |
| 24 | 1 | `PUSH2` | Specify two arguments. |
| 25 | 1 | `PACK` | Construct `[accountId, args]`. |
| 26 | 1 | `PUSH5` | Select `CallFlags.ReadOnly`. |
| 27 | 8 | `PUSHDATA1 06` and `verify` | Push the six ASCII method bytes. |
| 35 | 22 | `PUSHDATA1 14` and `core20` | Push the `SmartAccount` native hash. |
| 57 | 5 | `SYSCALL 62 7D 5B 52` | Invoke `System.Contract.Call`. |

A recognizer MUST match the exact 62-byte length, all fixed bytes, and a non-zero `accountId` at offsets 4 through 23 inclusive. Use `receivingAddress = Hash160(VerificationScript)` as `tx.Signers[k].Account`. Neither the arguments nor network magic is an input to `receivingAddress`.

A serialized witness has two `VarBytes` fields: the invocation script with its length prefix, followed by the one-byte verification length `0x3E` and the 62 proxy script bytes. Neither length prefix enters `receivingAddress`.

### 4. `InvocationScript` and argument encoding

The proxy witness `InvocationScript` MUST fit within `Witness.MaxInvocationScript` (`2,048` bytes at `HF_Iara`) and MUST consist solely of `1` to `255` (`MaxProxyArgs`) minimal canonical `PUSHDATA` pushes:

- `0C U8(L)` (`PUSHDATA1`) for `0 <= L <= 255` (empty `0C 00` is allowed as an omitted slot marker in multi-argument controllers)
- `0D LE16(L)` (`PUSHDATA2`) for `256 <= L <= 65,535` (at most `2,045` payload bytes in a transaction witness at `HF_Iara`)
- `0E LE32(L)` (`PUSHDATA4`) for `L >= 65,536` (canonical data push encoding; used for large `Transaction.Script` pushes such as `createAccount`, while witness invocations remain bounded by `Witness.MaxInvocationScript`)

Empty invocation scripts (`0` pushes), more than `255` pushes, non-minimal push encodings (such as `PUSHDATA2` for `L <= 255`), non-`PUSHDATA` instructions (such as `PUSH0`–`PUSH16`), or leading/trailing opcodes MUST be rejected.

Because the proxy's `DEPTH; PACK` pops items from the top of the evaluation stack first, bytecode push order and `args` array order are reversed:

- If `InvocationScript` executes `PUSH(p_0); PUSH(p_1); ...; PUSH(p_{k-1})`, then `args[0] = p_{k-1}` (top of stack) and `args[k - 1] = p_0` (bottom of stack).
- To pass controller arguments `[a_0, a_1, ..., a_{k-1}]` (matching `LDARG0 = a_0`, `LDARG1 = a_1`, ... under `INITSLOT`, and matching `ContractParametersContext.GetWitnesses()`), encode `a_{k-1}` first and `a_0` last in `InvocationScript`.
- Before invoking the controller, `SmartAccount.verify` pushes `args[k - 1]` down to `args[0]` onto the controller evaluation stack so the controller observes the exact original stack layout produced by `InvocationScript`.

Execution of `InvocationScript` pushes each argument onto the stack before the proxy executes `DEPTH; PACK`, pushes `accountId`, and invokes `SmartAccount.verify(accountId, args)`.

### 5. Canonical opening transaction (`createAccount`)

To initialize a SmartAccount on-chain, the opening transaction places `initialVerificationScript` in `Transaction.Script` rather than in the witness:

```text
Transaction.Script
    EncodeDataPush(initialVerificationScript)
    || 11 C0 1F
    || 0C 0D || UTF8("createAccount")
    || 0C 14 || core20(20 B)
    || 41 62 7D 5B 52
    [|| optional trailing instructions]

SmartAccount witness
    InvocationScript      1 to 255 minimal PUSHDATA pushes (top-first args order)
    VerificationScript    The fixed 62-byte proxy script for accountId
```

Here `11 C0 1F` encodes `PUSH1; PACK; PUSH15` (`CallFlags.All = 0x0F`). Trailing instructions after the canonical 45-byte call tail are permitted, enabling atomic open-and-pay transactions.

Because `initialVerificationScript` travels in `Transaction.Script` (within `Transaction.MaxTransactionSize = 102,400` bytes) and is stored in a single native storage entry (within `98,304` bytes), large post-quantum controller scripts such as a 66,576-byte UOV-Is-pkc public key open cleanly while every witness remains within the `2,048`-byte ceiling.

During `TriggerType.Verification`, when `accountId` has not yet been initialized (no stored script exists and no contract is deployed at `receivingAddress`), `SmartAccount.verify` extracts `initialVerificationScript` from the canonical `Transaction.Script` prefix without executing `Transaction.Script`, verifies `Hash160(initialVerificationScript) == accountId`, and runs `initialVerificationScript` in the current verification engine via read-only dynamic script loading.

During `TriggerType.Application`, `createAccount(verificationScript)` MUST enforce:

1. `Trigger == TriggerType.Application`, `ScriptContainer` is a `Transaction` without an `OracleResponse` attribute, and `CallingScriptHash == EntryScriptHash` (called from the transaction entry frame).
2. `verificationScript` is a valid controller script and equals the bytes extracted from the canonical `Transaction.Script` prefix.
3. `accountId` has not been initialized, and no contract is deployed at `receivingAddress`.
4. Standard `CheckWitness(receivingAddress)` returns `true`.

On success, `createAccount` stores `verificationScript` and emits `AccountCreated(accountId, receivingAddress)`.

### 6. Verification, controller execution, and authorization semantics

`Helper.VerifyWitness` and `ApplicationEngine.CheckWitness` remain generic and unchanged, preserving Neo's standard witness scopes, witness rules, and `OracleResponse` callback semantics. Both `createAccount` and `updateVerificationScript` authorize via standard `CheckWitness(receivingAddress)`.

When invoked during `TriggerType.Verification`, `SmartAccount.verify(accountId, args)` MUST enforce:

1. `Trigger == TriggerType.Verification`, `ScriptContainer` is a `Transaction`, `accountId` is non-zero, `args` is a non-null `Array` with `1 <= args.Count <= 255`, and controller nesting depth is less than `MaxControllerVerifyDepth` (`1`).
2. Direct invocation from the proxy verification script: `CallingScriptHash == receivingAddress` and `EntryScriptHash == receivingAddress`.
3. The transaction signer/witness entry for `receivingAddress` carries the exact 62-byte proxy `VerificationScript` for `accountId` and an `InvocationScript` consisting solely of `1` to `255` minimal `PUSHDATA` pushes whose reversed (top-first) byte arrays equal `args`.
4. The active controller script is resolved as the stored script for an initialized account, or the canonical `createAccount` prefix script for an uninitialized account.

`SmartAccount` executes the controller verification script in the same verification `ApplicationEngine` via read-only dynamic script loading (`LoadScriptFromNativeContractAsync`, `CallFlags.ReadOnly`, `rvcount = 1`), sharing the verification GAS budget, VM execution limits, read-only snapshot, and invocation stack:

- Before parsing or loading the controller script, `SmartAccount` charges `LoadScriptPricePerByte * script.Length * execFeeFactor` against the verification GAS budget (matching `System.Runtime.LoadScript`'s per-byte load price), so insufficient GAS faults verification before parsing.
- Uninitialized opening scripts are parsed in strict mode (`new Script(script, true)`); if bytecode parsing fails, verification returns `false`. Stored controller scripts were already strictly validated when saved by `createAccount` or `updateVerificationScript`, so they are loaded with `strictMode: false` (matching `NefFile` loading for deployed contracts).
- The controller frame is loaded with `CallFlags.ReadOnly` (intersected with the caller's flags) and `rvcount = 1`, with `args[k - 1]` down to `args[0]` pushed as `ByteString` items onto the controller script's evaluation stack (so `args[0]` is on top and maps to `LDARG0`).
- Inside the controller frame, runtime script-hash queries observe:
  - `EntryScriptHash`: `receivingAddress` (the proxy script hash)
  - `CallingScriptHash`: `SmartAccount.Hash`
  - `ExecutingScriptHash`: `Hash160(controllerScript)` (the active controller script hash)
- A per-engine `ControllerVerifyStack` recording the active `accountId` is pushed while the controller executes and popped on exit, scoping `SmartAccount.getSigningDigest()` to active controller verification and enforcing `MaxControllerVerifyDepth = 1`.
- Controller uncaught `THROW`, `ABORT`, out-of-gas, VM limit violations, or leaving any number of items other than `1` on the evaluation stack (`rvcount = 1` mismatch) faults the verification engine and rejects witness verification.
- When the controller returns cleanly with one stack item, `SmartAccount.verify` returns `true` if and only if that item has type `Boolean` and value `true`; returning `false` or any non-`Boolean` stack item returns `false`.

### 7. Signing digest (`getSigningDigest`)

Controller scripts that verify signatures against the transaction SHOULD call `SmartAccount.getSigningDigest()` (see [Security Considerations](#security-considerations) for opening transactions), which returns a canonical 32-byte digest bound to the active verification context:

```text
digest = SHA256("NeoSA/Tx" || 0x01 || LE32(network) || core20 || accountId20 || txHash32)
```

| Field | Bytes | Encoding |
|---|---:|---|
| Domain prefix | 8 | ASCII `"NeoSA/Tx"` |
| Domain version | 1 | `0x01` |
| `network` | 4 | Little-endian `UInt32` network magic |
| `core20` | 20 | Wire-order `SmartAccount` contract hash |
| `accountId20` | 20 | Wire-order `accountId` |
| `txHash32` | 32 | Wire-order `Transaction.Hash` |

Calling `getSigningDigest()` outside an active `SmartAccount` controller verification frame (when the engine's `ControllerVerifyStack` is empty or `ScriptContainer` is not a `Transaction`) MUST fault with `SA_SIGNING_CONTEXT_INVALID`.

### 8. Native contract ABI

Methods:

| Method | Parameters | Return | Required CallFlags |
|---|---|---|---|
| `createAccount` | `verificationScript: ByteArray` | `Void` | `All` |
| `updateVerificationScript` | `accountId: Hash160, newVerificationScript: ByteArray` | `Void` | `All` |
| `getVerificationScript` | `accountId: Hash160` | `ByteArray?` | `ReadStates` |
| `getAccountAddress` | `accountId: Hash160` | `Hash160` | `None` |
| `getSigningDigest` | *(none)* | `ByteArray` | `ReadStates` |
| `verify` | `accountId: Hash160, args: Array` | `Boolean` | `ReadOnly` |

Events:

- `AccountCreated(accountId: Hash160, receivingAddress: Hash160)`
- `VerificationScriptUpdated(accountId: Hash160, scriptHash: Hash160)`

`updateVerificationScript(accountId, newVerificationScript)` requires `TriggerType.Application`, a non-zero `accountId`, an existing initialized account, a valid `newVerificationScript` differing from the currently stored script, and standard `CheckWitness(receivingAddress)`. It replaces the stored controller script and emits `VerificationScriptUpdated(accountId, Hash160(newVerificationScript))`.

### Address continuity example (informative)

Let `I = Hash160(controllerV1)` be the account ID of a SmartAccount initially controlled by Falcon-padded-1024 key `K1`. The wallet stores `I` and derives `receivingAddress` from the 62-byte proxy script offline before funding. The user opens the account with `createAccount(controllerV1)` and later rotates to `controllerV2` for key `K2` via `updateVerificationScript(I, controllerV2)` (signing with `K1`). After rotation, `I`, the 62-byte proxy script, and `receivingAddress` are unchanged, while subsequent transactions must satisfy `controllerV2`.

## Rationale

A constant native target and method let clients recognize SmartAccount proxy witnesses unambiguously without inspecting contract storage, distinguishing this template from the [general contract-call pattern](https://github.com/neo-project/proposals/pull/218) and [NEP-30](https://github.com/neo-project/proposals/blob/master/nep-30.mediawiki). Deriving `accountId` directly from `Hash160(initialVerificationScript)` unifies single-signature, multisignature, post-quantum, and arbitrary NeoVM controllers without requiring a separate algorithm registry or key-management ABI per scheme. Carrying `initialVerificationScript` in `Transaction.Script` during account creation allows large post-quantum public keys (such as UOV-Is-pkc) to fit within the `HF_Iara` 96 KiB storage and 100 KiB transaction ceilings while keeping all witnesses within the common 2 KiB limits.

## Backwards Compatibility

Existing traditional accounts retain their original scripts and witness behavior. `Helper.VerifyWitness` and `ApplicationEngine.CheckWitness` remain generic.

Future implementations MUST preserve the 62-byte proxy script format, native target, method name, argument order, `CallFlags.ReadOnly`, single Boolean return, and `accountId` derivation for existing addresses. Upgrades MUST NOT rederive `accountId` from a replacement controller script.

## Security Considerations

An initial controller verification script MUST bind its authorization proof to the transaction (for example via `SmartAccount.getSigningDigest()` or `System.Crypto.CheckSig`).

Because `createAccount` permits trailing instructions (enabling atomic open-and-pay transactions), a transaction-independent proof (such as a hash-lock, `PUSHT`, or state-only check) lets an observer who sees the pending opening transaction in the mempool front-run it with the same `createAccount(initialVerificationScript)` prefix followed by an asset transfer or `updateVerificationScript`. The victim's original transaction can still pass witness verification against the stored script and then fault during execution with `SA_ACCOUNT_ALREADY_EXISTS`, wasting its fees.

Pre-funding `receivingAddress` before `createAccount` is confirmed on-chain is only safe when the initial controller's proof is bound to the transaction.

## Test Cases

Both examples use secp256r1 controllers that call `getSigningDigest` and `verifyWithECDsa`. Decode the hexadecimal `initialVerificationScript` below, ignoring line breaks. Hash the decoded bytes without a length prefix to obtain `accountId`. The address version is `0x35`.

### TC-1. Single-key controller

The initial controller script is 133 bytes long.

```text
0017500c2103b209fd4f53a7170ea4444e0cb0a6bb6a53c2bd016926989cf85f9b0fba17a70c10c0
150c106765745369676e696e674469676573740c148480150c393799ced53e53c5fa7e7d22f0c38d
3941627d5b5214c0150c0f7665726966795769746845434473610c141bf575ab1189688413610a35
a12886cde0b66c7241627d5b52
```

- `accountId` in wire order is `cf28274d86cfdd0b9557132623b58edebbc7f396`.
- The proxy script is `43c00c14cf28274d86cfdd0b9557132623b58edebbc7f39612c0150c067665726966790c148480150c393799ced53e53c5fa7e7d22f0c38d3941627d5b52`.
- The proxy script hash in wire order is `1818b74befc3e82db4866c9e6f30293b7d108139`.
- The receiving address is `NN7P1f7DXNGLMaNJ4yYAJGwoa4PkYhaC1w`.

### TC-2. Direct 2-of-3 controller

The initial controller script is 367 bytes long. It expects three separate signature pushes (`args[0..2]`, using empty `0C 00` for omitted signers).

```text
4313973957020310c0150c106765745369676e696e674469676573740c148480150c393799ced53e
53c5fa7e7d22f0c38d3941627d5b5270107178ca27630000000017780c2103b209fd4f53a7170ea4
444e0cb0a6bb6a53c2bd016926989cf85f9b0fba17a70c6814c0150c0f7665726966795769746845
434473610c141bf575ab1189688413610a35a12886cde0b66c7241627d5b5227d6000000699c7179
ca27630000000017790c2102df48f60e8f3e01c48ff40b9b7f1310d7a8b2a193188befe1c2e3df74
0e8950936814c0150c0f7665726966795769746845434473610c141bf575ab1189688413610a35a1
2886cde0b66c7241627d5b522771000000699c717aca276300000000177a0c2103b8d9d5771d8f51
3aa0869b9cc8d50986403b78c6da36890638c3d46a5adce04a6814c0150c0f766572696679576974
6845434473610c141bf575ab1189688413610a35a12886cde0b66c7241627d5b52270c000000699c
716912b8400940
```

- `accountId` in wire order is `f8b68c30b57ce70e0d80cfc0e0e8ba76978be8e0`.
- The proxy script is `43c00c14f8b68c30b57ce70e0d80cfc0e0e8ba76978be8e012c0150c067665726966790c148480150c393799ced53e53c5fa7e7d22f0c38d3941627d5b52`.
- The proxy script hash in wire order is `0580335dbde72f647dbef1875a9b8f65d5dacb7f`.
- The receiving address is `NLR49FbCuS17SiHyPKKSdfRgDWMDRSxbi3`.

### TC-3. Encoding and lengths

- A 65-byte argument uses a two-byte `PUSHDATA1` header (`0C 41`), a 67-byte `InvocationScript`, and a 131-byte serialized witness.
- A 96-byte UOV-Is-pkc signature argument uses a two-byte `PUSHDATA1` header (`0C 60`), a 98-byte `InvocationScript`, and a 162-byte serialized witness.
- A 1,280-byte Falcon-padded-1024 signature argument uses a three-byte `PUSHDATA2` header (`0D 00 05`), a 1,283-byte `InvocationScript`, and a 1,349-byte serialized witness.
- Two separate 64-byte signature pushes encode to a 132-byte `InvocationScript` and a 196-byte serialized witness.
- For reference on `PUSHDATA2` sizing above the `HF_Iara` witness ceiling, a 3,310-byte payload encodes with a three-byte `PUSHDATA2` header to 3,313 invocation bytes (3,379 serialized witness bytes), which exceeds `Witness.MaxInvocationScript` (`2,048` bytes) and is rejected as a transaction witness at `HF_Iara`.
- A zero `accountId`, an extra script byte, a mutated `DEPTH`/`PACK` prefix, or a different method does not match the proxy template. An empty invocation script, more than `255` pushes, a non-minimal push, or a non-`PUSHDATA` instruction is invalid.

## Implementations

The reference C# implementation is in `neo-project/neo` (`src/Neo/SmartContract/Native/SmartAccount.cs`), providing `SmartAccount.CreateProxyScript`, `IsProxyVerificationScript`, `GetAccountAddress`, `TryReadDataPushes`, `TryReadCreateAccountPrefix`, and `ComputeSigningDigest`.
