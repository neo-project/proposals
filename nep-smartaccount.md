```text
NEP: <to be assigned>
Title: SmartAccount Native Account Protocol
Author: Jimmy Liao
Discussions-To: https://github.com/neo-project/proposals/issues/247
Status: Draft
Type: Standard
Created: 2026-12-11
```

## Abstract

This proposal specifies the native `SmartAccount` protocol lifecycle, standard NeoVM controller verification script templates, threshold composition patterns, fee accounting, and security considerations built on the two-script verification model in [SmartAccount Verification Script](https://github.com/neo-project/proposals/pull/269) and the post-quantum `CryptoLib` primitives in [Post-Quantum Signature Algorithms for Neo N3](https://github.com/neo-project/proposals/issues/246).

A `SmartAccount` derives a permanent `accountId = Hash160(initialVerificationScript)` from its initial controller verification script and exposes a fixed 60-byte proxy `VerificationScript` as its receiving address. Replacing the controller script changes signing policy or cryptographic algorithm—single-key ECDSA, Falcon-padded-1024, UOV-Is-pkc, SQIsign-I, heterogeneous thresholds, or custom contract-backed guards—without changing the receiving address.

## Motivation

Keeping native Layer-1 `SmartAccount` minimal avoids locking consensus state into a fixed set of signing schemes, threshold limits, recovery delays, or session schemas:

1. **Algorithm agility without a scheme registry:** Every signing algorithm available in `CryptoLib` (`verifyWithECDsa`, `verifyWithEd25519`, `verifyWithFalconPadded1024`, `verifyWithUovIsPkc`, `verifyWithSQIsignI`) works immediately inside a NeoVM controller script without changing proxy bytes or native storage layout.
2. **Large post-quantum keys inside standard `HF_Iara` limits:** Putting `initialVerificationScript` in `Transaction.Script` during `createAccount` allows a `66,576`-byte `uov-is-pkc` public key to fit inside `Transaction.MaxTransactionSize` (`102,400` B) and `MaxStorageValueSizeFromIara` (`98,304` B) while keeping every transaction witness within `Witness.MaxInvocationScript` (`2,048` B).
3. **Native fee sponsorship and scopes:** `Signers[0]` with `WitnessScope.None` sponsors fees natively, `WitnessScope` constrains call targets without wrapper hooks, and `Nonce` / `ValidUntilBlock` prevent replay without on-chain nonce tables.
4. **Clean separation of Layer-2 policies:** Time-delayed rotation, social recovery, and scoped session keys can be implemented as external contracts called read-only by a compact controller script, keeping consensus verification small and auditable.

## Specification

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in RFC 2119.

The proxy bytecode, `accountId` derivation, `proof` validation rules, canonical `createAccount` prefix, transaction signing message, and native ABI are normatively specified in [SmartAccount Verification Script](https://github.com/neo-project/proposals/pull/269).

### 1. Native Contract Summary (`HF_Iara`)

- **Contract ID:** `-13`
- **Activation:** `Hardfork.HF_Iara` (`Activations = [Hardfork.HF_Iara]`). Application calls work at `H_Iara` after `OnPersist`; proxy witnesses work starting at `H_Iara + 1` (or genesis when `H_Iara = 0`).
- **Deterministic `core20` derivation** (`ABORT || PUSH(00*20) || PUSH0 || PUSH("SmartAccount")`):
  ```text
  coreScript = 380c140000000000000000000000000000000000000000100c0c536d6172744163636f756e74
  core20     = RIPEMD160(SHA256(coreScript))
             = 8480150c393799ced53e53c5fa7e7d22f0c38d39    (wire order)
             = 0x398dc3f0227d7efac5533ed5ce9937390c158084  (display order)
  ```
- **Storage layout:** Single prefix `0x52 || accountId(20 B)` -> raw `controllerVerificationScript` bytes (`keySize = 21` B). There is no reverse `receivingAddress -> accountId` index in native storage.
- **Methods (5):** `createAccount(verificationScript)`, `updateVerificationScript(accountId, newVerificationScript)`, `getVerificationScript(accountId)`, `getAccountAddress(accountId)`, `verify(accountId, proof)`.
- **Events (2):** `AccountCreated(accountId, receivingAddress)` and `VerificationScriptUpdated(accountId, scriptHash)`.
- **Diagnostic error codes (6):** `SA_ACCOUNT_ID_INVALID`, `SA_ACCOUNT_NOT_FOUND`, `SA_ACCOUNT_ALREADY_EXISTS`, `SA_VERIFICATION_SCRIPT_INVALID`, `SA_VERIFICATION_SCRIPT_UNCHANGED`, `SA_UNAUTHORIZED`.

### 2. Standard Controller Verification Script Templates

All templates below are compatible with `SmartAccount.verify`, which runs the controller under `CallFlags.ReadOnly` with `rvcount = 1`, no nested verification, and extracted `ByteString` proof arguments placed on the evaluation stack so `args[0]` maps to `LDARG0`.

In the pseudocode below, `SIGNDATA` expands to the 20-byte instruction sequence in [SmartAccount Verification Script, Section 7](https://github.com/neo-project/proposals/pull/269). It pushes `LE32(network) || txHash32`, the same 36 bytes returned by `tx.GetSignData(network)`. All signers using these templates sign the same message. A custom policy that requires separate authorization per account must define how to bind the account to the message.

#### 2.1 Single-Key ECDSA Controller

For a 33-byte compressed ECDSA key and `NamedCurveHash` (`secp256r1SHA256 = 23` / `0x17`, or `secp256k1SHA256 = 22` / `0x16`):

```text
PUSHINT8(curveHash)
SWAP
PUSHDATA1(compressedPubkey33)
SIGNDATA
PUSH4; PACK
PUSH5; PUSHDATA1("verifyWithECDsa"); PUSHDATA1(cryptoLib20); SYSCALL System.Contract.Call
```

This produces a `105`-byte controller script (matching TC-1 of SmartAccount Verification Script). The witness supplies one `ByteString` containing the 64-byte signature (`66`-byte `InvocationScript`).

#### 2.2 Single-Key Post-Quantum Controller

For `verifyWithFalconPadded1024`, `verifyWithUovIsPkc`, or `verifyWithSQIsignI`:

```text
EncodeDataPush(publicKey)
SIGNDATA
PUSH3; PACK
PUSH5; PUSHDATA1(cryptoLibMethod); PUSHDATA1(cryptoLib20); SYSCALL System.Contract.Call
```

Because `SmartAccount.verify` pushes the single `ByteString` signature onto the evaluation stack before entering the controller, `EncodeDataPush(publicKey)` and `SIGNDATA` assemble `[message, pubkey, signature]` directly for `CryptoLib`:

| Algorithm | `publicKey` (B) | Controller (B) | `createAccount` Script (B) | Sig Push (B) | Serialized Witness (B) |
|---|---:|---:|---:|---:|---:|
| `sqisign-i` | `83` | `155` | `202` | `202` | `264` |
| `falcon-padded-1024` | `1,793` | `1,874` | `1,922` | `1,283` | `1,347` |
| `uov-is-pkc` | `66,576` | `66,651` | `66,701` | `98` | `160` |

#### 2.3 Heterogeneous M-of-N Threshold Controller

For an `M`-of-`N` threshold policy across arbitrary combinations of classical and post-quantum keys (`1 <= M <= N <= 16` recommended):

- The witness `InvocationScript` pushes `N` `ByteString` slots in reverse order (`slot_{N-1}` first, `slot_0` last), using empty `0C 00` for omitted signers, followed by `PUSH(N); PACK`.
- `SmartAccount.verify` unpacks `[slot_0, ..., slot_{N-1}]` so `LDARG0 = slot_0`, `LDARG1 = slot_1`, etc.
- Controller bytecode structure:

```text
DEPTH; PUSH(N); EQUAL; ASSERT
INITSLOT 2, N                        // local 0 = sign data, local 1 = validCount
SIGNDATA
STLOC0
PUSH0; STLOC1
for i in 0 .. N-1:
    LDARG(i); SIZE; JMPIFNOT_L skip_i
    [PUSHINT8(curveHash)]            // ECDSA members only
    LDARG(i); EncodeDataPush(pk_i); LDLOC0
    PUSH(argc); PACK                 // 4 for ECDSA, 3 for PQ
    PUSH5; PUSHDATA1(method_i); PUSHDATA1(cryptoLib20); SYSCALL System.Contract.Call
    JMPIFNOT_L fail
    LDLOC1; INC; STLOC1
skip_i:
LDLOC1; PUSH(M); GE; RET
fail:
PUSHF; RET
```

Any provided non-empty signature that fails verification jumps immediately to `PUSHF; RET` (failing closed rather than silently skipping an invalid signature).

**`HF_Iara` single-controller feasibility bounds (at default `execFeeFactor = 30`):**

| Constraint | `HF_Iara` Limit | Implication for Threshold Controllers |
|---|---:|---|
| Controller script size | `98,304` B | At most `1` `uov-is-pkc` public key (`66,576` B) per controller script |
| `InvocationScript` size | `2,048` B | At most `1` `falcon-padded-1024` signature (`1,283` B push) per witness |
| Verification gas cap | `1.5 GAS` | At most `2` `verifyWithSQIsignI` calls (`~0.629 GAS` each) per transaction |

A hybrid **`2-of-3` `[falcon-padded-1024, uov-is-pkc, sqisign-i]`** threshold controller fits all three limits. The controller is `68,707` bytes. With minimal pushes, the largest two-signature invocation is `1,489` bytes. Supplying all three signatures takes `1,585` bytes.

#### 2.4 Drop-In Standard Scripts and Layer-2 Contract Controllers

- **Standard `CheckSig` / `CheckMultisig`:** Standard scripts can serve as controllers directly. Both syscalls use the same transaction message as the templates above. `CheckMultisig` expects signatures in descending public-key index order.
- **Contract-backed policies (optional Layer-2):** Accounts needing time-delayed rotation, social recovery guardians, scoped session keys, or multi-UOV rosters (exceeding `98,304` B in one script) SHOULD keep the `SmartAccount` controller script small and call an external deployed policy contract via `CallFlags.ReadOnly`. The policy contract MUST NOT re-enter `SmartAccount.verify`.

### 3. Account Lifecycle

1. **Offline address derivation:** Choose `initialVerificationScript`, compute `accountId = Hash160(initialVerificationScript)`, construct the 60-byte proxy script, and compute `receivingAddress = Hash160(proxyScript)` (`Base58Check(0x35 || receivingAddress)`).
2. **Pre-funding:** Pre-funding `receivingAddress` before opening is safe only when `initialVerificationScript` binds its proof to the transaction (see Security Considerations).
3. **Opening (`createAccount`):** Submit a transaction signed by `receivingAddress` with the 60-byte proxy script whose `Transaction.Script` begins with the canonical `createAccount(initialVerificationScript)` prefix. Optional trailing instructions allow atomic open-and-pay (for example transferring tokens or registering metadata in the same transaction).
4. **Regular transactions:** Subsequent transactions use the same 60-byte proxy script and supply only the `proof` against the stored controller script.
5. **Controller rotation (`updateVerificationScript`):** Call `updateVerificationScript(accountId, newVerificationScript)` authorized by the current controller via `CheckWitness(receivingAddress)`. Wallets SHOULD validate and dry-run `newVerificationScript` locally before committing, since storing an unsatisfiable script permanently locks the account.
6. **Fee sponsorship:** Place a fee payer as `Signers[0]` with `WitnessScope.None` and the `SmartAccount` proxy as `Signers[1]` with the minimum required scope (for example `CalledByEntry` or `WitnessRules`).

### 4. Storage and Execution Gas Accounting

`SmartAccount` uses Neo N3's standard storage fee (`ApplicationEngine.CalculateChargableSize` × `Policy.GetStoragePrice()`, default `100,000` datoshi/byte) and `LoadScriptPricePerByte` (`187` per script byte × `execFeePicoFactor` femtoGAS, or `ceil(187 * len * 30 / 1000)` datoshi at default `execFeeFactor = 30`), plus `BaseCpuFee = 32,768` per native method call.

- **Initial `createAccount` storage bytes:** `21 + len(script)` (`1`-byte prefix `0x52` + `20`-byte `accountId` + script).
- **Update `updateVerificationScript` storage bytes:** `ceil(newLen / 4)` when `newLen <= oldLen`, or `ceil(oldLen / 4) + (newLen - oldLen)` when `newLen > oldLen`.

| Controller Template | Initial Storage (B) | Initial Storage Fee (@ `100,000`) | Controller Load Fee (@ `F=30`) |
|---|---:|---:|---:|
| `secp256r1` (`105` B) | `126` | `0.126 GAS` | `590` datoshi |
| `sqisign-i` (`155` B) | `176` | `0.176 GAS` | `870` datoshi |
| `falcon-padded-1024` (`1,874` B) | `1,895` | `1.895 GAS` | `10,514` datoshi |
| `uov-is-pkc` (`66,651` B) | `66,672` | `66.672 GAS` | `373,913` datoshi |
| Hybrid `2-of-3` PQ (`68,707` B) | `68,728` | `68.728 GAS` | `385,447` datoshi |

At `100,000` datoshi per byte, controller rotation incurs the following storage fees.

- `105 B -> 1,874 B` charges `1,796` bytes (`1.796 GAS`).
- `1,874 B -> 155 B` charges `39` bytes (`0.039 GAS`).
- `1,874 B -> 66,651 B` charges `65,246` bytes (`65.246 GAS`).

## Rationale

Replacing the earlier monolithic multi-method native account design with a 5-method two-script `SmartAccount` removes protocol duplication, eliminates SmartAccount-only witness exceptions, avoids storing redundant key registries, and puts algorithm agility and policy extensibility into standard NeoVM bytecode and optional Layer-2 contracts.

## Backwards Compatibility

Existing traditional Neo N3 accounts (`CheckSig`, `CheckMultisig`) and deployed contracts are unchanged. `Helper.VerifyWitness` and `ApplicationEngine.CheckWitness` remain generic with no `SmartAccount`-specific branching.

## Security Considerations

- **Opening front-running:** Because `createAccount` allows trailing instructions, an initial controller MUST bind its proof to the transaction (for example via `System.Crypto.CheckSig`). A transaction-independent initial controller allows a mempool observer to front-run account creation with arbitrary trailing calls.
- **Unrecoverable rotation:** `updateVerificationScript` checks strict NeoVM bytecode validity but cannot prove liveness of a custom script. Rotating to an unsatisfiable script or losing the sole private key without a Layer-2 recovery controller permanently locks the account.
- **SQIsign-I malleability:** Never use raw `sqisign-i` signature bytes as a nonce or deduplication key inside a custom controller; 16 encodings verify identically.
- **Controller gas limits:** Verification runs under `Helper.MaxVerificationGas` (`1.5 GAS`) shared across all witnesses in the transaction.

## Test Cases

### TC-1: Single-Key Controller Vectors

All scripts use `SIGNDATA` + `CryptoLib.verifyWith*` with public keys from `post-quantum.json` (and TC-1 of SmartAccount Verification Script for `secp256r1`):

| Template | Script (B) | `accountId` (display `UInt160`) | Receiving Address (`0x35`) |
|---|---:|---|---|
| `secp256r1` | `105` | `0xdcc05c99cb07b30da1ad3ac9621a0943c2225301` | `NNpWz5uVRAjH8E4Cfoi641RetsFYuvWwuc` |
| `sqisign-i` | `155` | `0xc45e93f8c0f0f7010824310b05da59bd8e8f888b` | `NiswneAFPGMztXgfUtEmYLjWMXA7VoTswd` |
| `falcon-padded-1024` | `1,874` | `0xea88c61306402c70aef1cce92edcf88ff7009d55` | `NhPBwXN9eKM9f8Z1qWQUEQE2C6QFvohxgb` |
| `uov-is-pkc` | `66,651` | `0x13e8176289648bd7c8c5ba49eb2221a1f1335136` | `NLjfCr4vxSG3fFdrVNZHT1mY9cPYK2msjs` |

### TC-2: Hybrid `2-of-3` Post-Quantum Threshold Controller

Constructed using Section 2.3 with `[falcon-padded-1024, uov-is-pkc, sqisign-i]` public keys from `post-quantum.json`:

- Controller script length: `68,707` bytes (`<= 98,304` B)
- `createAccount` script length: `68,757` bytes (`<= 102,400` B)
- `accountId` (wire): `d5887054e56b2230eb95b3b7f21182ef2e0cbd0e`
- `accountId` (display): `0x0ebd0c2eef8211f2b7b395eb30226be5547088d5`
- Proxy script hash (wire): `f5d6d7d80e6526cec79c2ae19d744f93639359d3`
- Receiving address: `NiKr7KNLMP9aYiCZYWcZusfURFE66Xd7PF`
- Largest `InvocationScript` with exactly two signatures (Falcon, an empty UOV slot, SQIsign, and `PUSH3; PACK`) uses `1,283 + 2 + 202 + 2 = 1,489` bytes. The serialized witness is `1,553` bytes.
- With all three signatures, the UOV push replaces the empty slot. The invocation uses `1,283 + 98 + 202 + 2 = 1,585` bytes. The serialized witness is `1,649` bytes.

### TC-3: Lifecycle and Error Code Matrix

| Scenario | Expected Outcome |
|---|---|
| `createAccount` with matching prefix, valid proof, and `CheckWitness(proxy)` | Stores script in `0x52 \|\| accountId`, emits `AccountCreated(accountId, proxy)` |
| Duplicate `createAccount` for initialized `accountId` or deployed contract address | Faults with `SA_ACCOUNT_ALREADY_EXISTS` |
| `updateVerificationScript` with identical bytes | Faults with `SA_VERIFICATION_SCRIPT_UNCHANGED` |
| `updateVerificationScript` for unknown `accountId` | Faults with `SA_ACCOUNT_NOT_FOUND` |
| `updateVerificationScript` with invalid or oversized (`> 98,304` B) script | Faults with `SA_VERIFICATION_SCRIPT_INVALID` |
| `createAccount` or `updateVerificationScript` without valid proxy witness (or via `OracleResponse` for `createAccount`) | Faults with `SA_UNAUTHORIZED` |
| Zero `accountId` passed to native methods | Faults with `SA_ACCOUNT_ID_INVALID` |

## Implementations

Reference implementation and unit tests (covering single-key ECDSA, Falcon-padded-1024, UOV-Is-pkc, SQIsign-I, threshold controllers, atomic open-and-pay, rotation, and gas accounting): [neo-project/neo#5000](https://github.com/neo-project/neo/pull/5000) (`SmartAccount.cs`, `UT_SmartAccount.cs`).
