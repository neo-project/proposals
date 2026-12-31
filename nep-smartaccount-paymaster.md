```text
NEP: <to be assigned>
Title: SmartAccount Fee Sponsorship (Paymaster)
Author: Jimmy Liao
Discussions-To: https://github.com/neo-project/proposals/issues/262
Status: Draft
Type: Standard
Created: 2026-12-13
```

## Abstract

A `SmartAccount` owner can authorize a limited number of account openings and pay their fees without signing each opening transaction. The new account may start with zero GAS, sign its opening with any valid `HF_Iara` controller script, and optionally move tokens from another authorized account in the same transaction.

This proposal adds a fee witness (`InvocationScript = 0C 00`) and a block validity rule as a separately activated consensus extension on top of two-script `SmartAccount` (`#269`, `#265`). A block containing a sponsored transaction is valid only if the opening and any requested transfer succeed; a failed migration consumes neither GAS nor quota.

## Motivation

On Neo N3 the first signer pays both `SystemFee` and `NetworkFee`. A sponsor using `WitnessScope.None` avoids granting application authority, yet still has to sign each transaction individually. Additionally, Neo N3 charges fees before application execution, so a failed transfer still burns the sponsor's GAS. A standing fee plan combined with a block validity rule removes both barriers for onboarding programs.

## Specification

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** follow RFC 2119. This proposal extends the native two-script `SmartAccount` service ([SmartAccount Native Account Protocol](https://github.com/neo-project/proposals/issues/247)) and its [Verification Script](https://github.com/neo-project/proposals/issues/256) using `HF_Iara` `CryptoLib` algorithms ([Post-Quantum Signature Algorithms for Neo N3](https://github.com/neo-project/proposals/issues/246)).

### 1. Activation

A network MAY configure an activation height `H_fee >= H_Iara` (separate from base `HF_Iara` activation). Without this setting, or below `H_fee`, the plan methods are unavailable and base `SmartAccount.verify` continues rejecting empty single-`ByteString` proofs (`0C 00`). At candidate height `H >= H_fee`, the methods and fee witness require the extension in the committed parent state. Installation during block `H_fee` therefore enables the first management transaction in block `H_fee + 1`, and a plan must be committed before use.

### 2. Fee Plans

Each sponsor `SmartAccount` has at most one current plan. All account IDs are non-zero, 20-byte `SmartAccount` identifiers (`accountId = Hash160(initialVerificationScript)`). An empty byte string denotes absence where specified.

| Method | Result | Required CallFlags | Effect |
|---|---|---|---|
| `setFeePlan(sponsorId, expectedId, terms)` | `ByteArray` | `All` | Install or replace the plan and return its 32-byte `planId`. |
| `revokeFeePlan(sponsorId, expectedId)` | `Void` | `All` | Remove the matching current plan. |
| `getFeePlan(sponsorId)` | `Array` | `ReadStates` | Return `[planId, terms, sponsorScriptHash, remainingFee, remainingCount]` or an empty array. |
| `hasUsedFeePlan(sponsorId, planId, accountId)` | `Boolean` | `ReadStates` | Return `true` if the current plan has paid for `accountId`. |

- Management transactions MUST use version `0`, no attributes, and exactly one direct call to `setFeePlan` or `revokeFeePlan` with `CallFlags.All`. The sponsor's proxy signs with scope `CalledByEntry`, authorized by its live controller script via normal `CheckWitness(sponsorProxy)`. The fee witness cannot manage a plan.
- `expectedId` MUST match the current `planId` (empty only when creating with no current plan).
- `sponsorScriptHash` is `Hash160(getVerificationScript(sponsorId))` (20 wire-order bytes) recorded when the plan is installed. A plan becomes absent when `height > end` OR when `Hash160(getVerificationScript(sponsorId)) != sponsorScriptHash` (so any `updateVerificationScript` rotation by the sponsor automatically invalidates prior plans).
- An exhausted plan remains queryable until expiry, revocation, rotation, or replacement.

Wire encoding of `terms` (unsigned little-endian integers; `1 GAS = 100,000,000` datoshi; hashes in wire order):

| Offset | Bytes | Field | Constraint |
|---:|---:|---|---|
| `0` | `1` | `mode` | `0` for opening only; `1` to allow an optional NEP-17 transfer |
| `1` | `4` | `start` | First eligible height, inclusive |
| `5` | `4` | `end` | Last eligible height, `>= start` and greater than management block height |
| `9` | `8` | `cap` | Maximum total fee per transaction (`1 <= cap <= 2^63 - 1`) |
| `17` | `8` | `budget` | Maximum total fees for the plan (`1 <= budget <= 2^63 - 1`) |
| `25` | `4` | `count` | Maximum number of sponsored openings (`>= 1`) |
| `29` | `20` | `token` | Non-zero NEP-17 contract hash (mode `1` only) |
| `49` | `32` | `minimum` | Minimum transfer amount (mode `1` only, `>= 1`) |
| `81` | `32` | `maximum` | Maximum transfer amount (mode `1` only, `minimum <= maximum <= 2^255 - 1`) |

Mode `0` is `29` bytes and mode `1` is `113` bytes. Installing sets `remainingFee = budget` and `remainingCount = count` without locking GAS.

The `110`-byte `planId` preimage is:

```text
planId = SHA256(
    ASCII("NeoSA/FeePlan") || 0x01 || LE32(networkMagic) ||
    core20 || sponsorId20 || sponsorScriptHash20 || adminTxHash32
)
```

where `adminTxHash32` is the wire-order N3 hash of the management transaction installing the plan.

### 3. Transaction and Fee Witness

A sponsored transaction MUST use version `0`, have no attributes, and carry these exact distinct signers in order (the third signer is present iff the script includes a transfer):

| Index | Account | Scope | Witness |
|---:|---|---|---|
| `0` | Sponsor's `SmartAccount` proxy script hash | `None` | Empty-proof fee witness (`0C 00`) |
| `1` | New `SmartAccount` proxy script hash | `CalledByEntry` | Valid opening proof against `initialVerificationScript` |
| `2` | Token source | `CalledByEntry` | Valid N3 authorization for the source |

The sponsor uses its existing 60-byte proxy script (`#269`). Its fee witness `InvocationScript` is exact `0C 00` (a minimal push of an empty `ByteString`). The serialized fee witness is `02 0C 00 3C` followed by the 60-byte proxy script (`64` bytes total).

Because base `HF_Iara` `SmartAccount.verify` strictly rejects an empty single `ByteString` (`TryExtractProofArgs`), `0C 00` never collides with any valid controller proof. The verifier MUST reject `0C 00` in every other signer position or context; it conveys zero application authority.

`Transaction.Script` MUST consist of the exact bytes below (offsets relative to the end of the canonical `createAccount` prefix):

```text
[0]                  EncodeDataPush(initialVerificationScript)
                     || 11 C0 1F
                     || 0C 0D "createAccount"
                     || 0C 14 <core20>
                     || 41 62 7D 5B 52
[after prefix]       0C 20 <planId32> 45
[optional mode 1]    0B <amount> 0C 14 <newProxy20> 0C 14 <source20> 14 C0 1F
                     0C 08 "transfer" 0C 14 <token20> 41 62 7D 5B 52 39
```

The `35`-byte sequence `0C 20 <planId32> 45` (`PUSHDATA1 32 <planId>; DROP`) binds the plan selection into the transaction hash without altering stack behavior. Any valid `HF_Iara` controller script (`falcon-padded-1024`, `uov-is-pkc`, `sqisign-i`, threshold, or ECDSA) may be sponsored, subject to standard `Transaction.MaxTransactionSize` (`102,400` B), `MaxStorageValueSizeFromIara` (`98,304` B), and `Witness.MaxInvocationScript` (`2,048` B) limits. No trailing instructions beyond the optional `transfer(...); ASSERT` are allowed.

### 4. Admission and Settlement

For each candidate block at height `H`, evaluate against the committed parent state (management calls in the candidate cannot authorize or cancel sponsorship for that same block):

1. Check sponsor, `planId`, live `sponsorScriptHash`, exact script template, and `start <= H <= ValidUntilBlock <= end`. Compute `fee = SystemFee + NetworkFee` with non-negative operands and require `1 <= fee <= cap` (reject overflow).
2. Reject any `accountId` already used or duplicated in the same block. Verify aggregate fees and count fit `remainingFee` and `remainingCount`, and verify each sponsor's parent GAS balance covers all fees payable from that balance in the candidate (including ordinary transactions).
3. Proposer and validators execute the candidate on an isolated copy of parent state in block order, debiting plan budget/count and marking `accountId` used during fee processing in trial state.
4. Every sponsored transaction MUST finish in `HALT` and emit `AccountCreated(accountId, newProxy)`. For mode `1` migrations, the NEP-17 `transfer` call MUST return Boolean `true` (passing `ASSERT`) and emit at least one matching `Transfer(source, newProxy, amount)` notification from `token20`.
5. Any failed check invalidates the entire candidate block; discard its trial state and notifications. Removing a transaction requires re-validating the rebuilt candidate from parent state.
6. Commit only accepted blocks without double-debiting GAS or plan counters. Block import and replay enforce the same rules.

Mempool reservations are local and SHOULD be released on eviction or parent change. Wallets MUST display sponsor, fee, and any token transfer before signing.

## Rationale

Binding `planId` inside `Transaction.Script` prevents witness malleability from redirecting which plan pays. Using `0C 00` as the fee witness reuses a payload shape explicitly forbidden by base `HF_Iara` `SmartAccount.verify`, avoiding any new proof-tag byte or conflict with arbitrary controller scripts. Keying plan validity on `sponsorScriptHash` keeps rotation invalidation aligned with two-script `SmartAccount` without reintroducing an epoch counter.

## Backwards Compatibility

Activation changes block validity and requires a coordinated hardfork. Existing transactions, `SmartAccount` proxy scripts, `accountId` derivations, and ordinary faulted-transaction fee rules remain unchanged.

## Test Cases

Wire-order hex. Mode `0` terms for heights `1,000,001..1,100,000`, `cap = 6 GAS`, `budget = 600 GAS`, `count = 100`:

```text
terms = 0041420f00e0c810000046c32300000000005847f80d00000064000000
```

Independent `planId` and fee witness vector (using `TC-1` `105`-byte `secp256r1` controller from `#269` for the opened account):

```text
networkMagic      = 860833102
core20            = 8480150c393799ced53e53c5fa7e7d22f0c38d39
sponsorId20       = 53 repeated 20 times
sponsorScriptHash = 42 repeated 20 times
adminTxHash32     = 67 repeated 32 times
planId (110 B)    = 9019cc40501e7667a3d2d599e1d6cfcdfd1aa178122e8bcb078c10f2b055e548
feeWitness (64 B) = 5aef0cf7a913fc68837eb1dd2fc94f6a74d1a64152e4cadb573b4dd6ea0a6c86 (SHA-256)
scriptNoTransfer  = 187 B, SHA256 = 0b17e280b67c85aefc3080198cdec12c7c59aabce78e427b328a80f83b01f8f9
```

Mode `1` script appending a `1`-datoshi GAS transfer (`source20 = 11b7272a59582d7ef17124d67e55b6b6e9e4a01b`, `newProxy20 = 1fe06d05b2a3d3c4a0ec3b629b20e96769ae3245`, `token20 = cf76e28bd0062c4a478ee35561011319f3cfa4d2`):

```text
scriptWithTransfer = 274 B, SHA256 = 257abd2fa0ff3bea039aaf91eaa2a528d809160482a1d831eabce64aa8746d93
```

| Case | Expected Result |
|---|---|
| Extension absent from parent at `H_fee` | Reject `0C 00` fee witness |
| Plan created and used in the same block | Reject use of the new plan |
| Sponsor rotates controller via `updateVerificationScript` | Prior plan becomes absent in subsequent blocks |
| Extra byte in fee witness, mismatched `planId`, or unexpected trailing instruction | Reject |
| Two fees of `6 GAS` against `10 GAS` remaining | Reject candidate (`6` and `4` GAS fit) |
| Duplicate `accountId` in block or reuse after committed success | Reject |
| Opening faults, transfer returns `false`, or matching `Transfer` event absent | Reject candidate; zero GAS or quota consumed |
| Ordinary transaction faults alongside valid sponsored opening | Charge ordinary fault fee; charge plan for the opening only |

## Implementations

Specification only; no consensus implementation exists yet. Before activation, teams should measure trial-execution cost during consensus and define bounded retention for plan usage records and fee-method pricing.
