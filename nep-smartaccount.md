```text
NEP: <to be assigned>
Title: SmartAccount Witness-First Native Account
Author: Jimmy Liao
Discussions-To: https://github.com/neo-project/proposals/issues/247
Status: Draft
Type: Standard
Created: 2026-12-11
```

## Abstract

SmartAccount lets users change custody keys, establish a signing threshold, delegate limited session authority and recover control without changing their Neo N3 receiving address. A fixed 60-byte verification script calls `SmartAccount.verify(accountId, proof)` on a shared native contract. The hash of this script is the account that signs transactions and receives assets.

The proposal defines creation, authorization, state transitions, fees and a native interface with 23 methods and 13 events. The transaction remains a standard Neo N3 transaction. SmartAccount uses the shared signature registry and has its own activation height.

## Motivation

Porting EVM-style account abstraction (`EntryPoint`, packed operation bundles, `Paymaster`, on-chain nonce tables) onto Neo N3 duplicates primitives that Neo N3 already implements natively at the consensus layer:

1. **Native fee sponsorship via `Signers[0]`:** `tx.Sender` (`Signers[0]`) pays `SystemFee` and `NetworkFee` natively. Sponsoring a SmartAccount transaction requires only `tx.Signers = [payer(Scope=None), accountProxy(Scope=...)]`.
2. **Native scope isolation via `WitnessScope`:** `Signers[i].Scopes` (`CalledByEntry`, `CustomContracts`, `CustomGroups`, `WitnessRules`) enforces call boundaries in the VM without custom proxy wrappers or reentrant core hooks.
3. **Witness-first authentication via `TriggerType.Verification`:** Running `SmartAccount.verify` during `Verification` authorizes standard `Transaction (Version = 0)` payloads directly, avoiding outer-operation decode CPU surcharges and wrapper locks.
4. **Transaction replay rules (`REQ-SA-TX-003`):** `Transaction.Nonce`, `Transaction.ValidUntilBlock`, and single-block dBFT finality eliminate on-chain nonce storage without sequential per-account nonce dependencies (transaction concurrency remains bounded by mempool per-account policy quotas).
5. **Threshold signatures, delegation and recovery:** Compact bitmask encoding (`0x02`) omits repeated 32-byte key hashes so `10-of-10` ML-DSA-65 fits in `33,096` B (`<= 67,072` B), while dual-mode session keys (`0x59` + `getTxSessionKey`) and native time-delayed social recovery (`0x5A`/`0x5B`) deliver modern programmable account security inside one non-reentrant singleton.

## Specification

Related drafts pending NEP numbering: [Post-Quantum Signature Algorithms for Neo N3](https://github.com/neo-project/proposals/issues/246), [SmartAccount Verification Script](https://github.com/neo-project/proposals/issues/256).

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in RFC 2119. This NEP builds on `nep-pq-native-witness`, inheriting its notation (`||`, `U8`, `LE16`, `LE32`, `SHA256`, `ScriptHash`, minimal `PUSHDATA` `P(b)`, wire-vs-display order `REQ-SA-ENC-001`..`002`), scheme registry `01`–`07` (`REQ-SA-SCHEME-001`..`004`), byte ceilings, `MaxVerificationGas` budget checks (`REQ-SA-FEE-002`). SmartAccount uses its own signing domains in Section 3. Additionally, `BE32(x)`, `BE64(x)`, and `LE64(x)` denote 32-bit big-endian, 64-bit big-endian, and 64-bit little-endian unsigned integer encodings, `U16(0)` denotes two reserved `0x00` bytes, `PUSH2 = 0x12`, `PUSH5 = 0x15` (`CallFlags.ReadOnly`), `PUSH15 = 0x1F` (`CallFlags.All`), `PACK = 0xC0`, `ABORT = 0x38`, and `System.Contract.Call` interop ID `627d5b52`.

### 1. Core Contract Derivation, Profile Digest, and Identities

#### 1.1 Deterministic 38-Byte `core20` Derivation (`REQ-SA-ENC-003`, `REQ-SA-ENC-004`)

The native `SmartAccount` contract script hash `core20` MUST match the exact 38-byte Neo N3 native deployment script (`ABORT || PUSH(sender=00*20) || PUSH0(nefChecksum=0) || PUSH("SmartAccount")`):

```text
coreScript = 38 || 0C 14 || 00*20 || 10 || 0C 0C || UTF8("SmartAccount")
           = 380c140000000000000000000000000000000000000000100c0c536d6172744163636f756e74

core20     = RIPEMD160(SHA256(coreScript))
           = 8480150c393799ced53e53c5fa7e7d22f0c38d39      (wire order)
           = 0x398dc3f0227d7efac5533ed5ce9937390c158084    (display order)
```

Nodes MUST verify `core20` against `8480150c393799ced53e53c5fa7e7d22f0c38d39` at startup. Protocol parameters (`protocolVersion = 1`, `recordSchemaVersion = 1`, `preferredPqcSchemeId = 4`, `thresholdRosterMax = 10`, `guardianRosterMax = 10`, `builtinThresholdChangeDelayBlocks = 40320`, `builtinThresholdChangeWindowBlocks = 40320`, `recoveryMinDelayBlocks = 40320`, `recoveryWindowBlocks = 40320`, `baseCpuUnits = 32768`) are bound by `profileDigest = 66d442ce4b7a4ed554b69515413a15adbdc30da6840215094b4bc864777e36d6` (`1,627` B RFC 8785 JCS).

#### 1.2 Identity Model (`REQ-SA-IDENT-001` .. `003`)

The 32-byte `keyHash` commits to the scheme and public key. Only at opening does it determine the single-key account ID. Keep the original ID separate from the current key and the receiving script hash.

1. **`keyHash` (32 B, `REQ-SA-IDENT-001`):** `SHA256(U8(schemeId) || publicKey)`. Uniquely identifies a key under `schemeId`. Inserting an entry into `0x60 || keyHash` grants **zero** authority over any account.
2. **`accountId` (20 B, `REQ-SA-IDENT-002`):** First 20 raw wire-order bytes (`keyHash[0:20]`) of the initial key on single-key bootstrap (`0x01`), OR `SHA256(0x02 || U8(M) || U8(N) || memberKeyHash_0 || ... || memberKeyHash_{N-1})[0:20]` on direct threshold genesis (`0x04`). Derivation and `bootstrapAccount` MUST reject `00*20`; `accountId` is immutable across rotations and threshold updates.
3. **`proxyAddress` / SmartAccount receiving `address` (20 B, `REQ-SA-IDENT-003`):** `ScriptHash(proxyScript(core20, accountId))`. Serves as the sole asset-holding address and `tx.Signers[k].Account`; invariant across custody rotations, threshold transitions, delegation grants, and guardian recovery.

#### 1.3 Per-Scheme Storage & Threshold Metrics (`REQ-SA-THRESH-002`, `REQ-SA-STORE-002`)

The [signature registry](https://github.com/neo-project/proposals/issues/246) defines key and signature sizes and verification CPU units. Storage fees below assume 100,000 datoshi per byte. The single-key figures apply after registration.

| ID | Scheme | DB row (B) / storage fee | `0x00` proof / invocation (B) | Baseline status (`HF_PostQuantum`) |
|---:|---|---:|---:|---|
| `01` | `secp256r1` | 71 B / 7,100,000 datoshi (0.071 GAS) | 65 / 67 | **Active (1)** |
| `02` | `secp256k1` | 71 B / 7,100,000 datoshi (0.071 GAS) | 65 / 67 | **Active (1)** |
| `03` | `UOV-Is-pkc` | 66,614 B / 66.614 GAS | 97 / 99 | **Reserved (0)** |
| `04` | `ML-DSA-65-pure` | 1,990 B / 1.990 GAS | 3,310 / 3,313 | **Active (1)** |
| `05` | `FN-DSA-512-reserved` | — | — | **Reserved (0)** (Permanent) |
| `06` | `Falcon-padded-512` | 935 B / 0.935 GAS | 667 / 670 | **Reserved (0)** |
| `07` | `SLH-DSA-SHA2-128s-pure` | 70 B / 0.070 GAS | 7,857 / 7,860 | **Reserved (0)** |

**Payment and opening sizes (informative).** Each row uses one scheme for all ten members. M is the largest quorum for a registered `0x02` payment within the invocation limit and verification budget at `F=300,000` under Huyao, assuming one proxy witness. The `0x04` opening column uses the same M and N. Reserved schemes are sizing examples only. Scheme 05 has no assigned encoding.

| ID | M/N | `0x02` payment proof / invocation (B) | `0x04` opening proof / invocation (B) | Payment verification (datoshi) |
|---:|---:|---:|---:|---:|
| `01` | 10/10 | 643 / 646 | 985 / 988 | 11,797,002 |
| `02` | 10/10 | 643 / 646 | 985 / 988 | 11,797,002 |
| `03` | 9/10 | 867 / 870 | 666,639 / 666,644 (over limit) | 143,524,362 |
| `04` | 10/10 | 33,093 / 33,096 | 52,625 / 52,628 | 80,609,802 |
| `06` | 9/10 | 5,997 / 6,000 | 14,979 / 14,982 | 143,524,362 |
| `07` | 8/10 | 62,851 / 62,854 | 63,183 / 63,186 | 127,795,722 |

For signature length `S` and public-key length `K`, the payment proof has `3 + M*S` bytes. The opening proof has `5 + N*(1 + K) + M*S` bytes because it includes every tagged public key, even for members already registered. Add the minimal data-push prefix to get each invocation size. The UOV opening shown above exceeds both the 67,072 B invocation limit and the 102,400 B transaction limit.

Check the complete transaction and the shared verification budget separately. Opening also incurs Application costs for proof rechecking, execution and storage of missing keys and account records. A payment that fits does not establish that direct opening is possible.

### 2. Fixed 60-Byte `proxyScript` and Tagged `proofBlob` Format

SmartAccount authenticates its proxy signer and manages that account. Verification is read-only. During Application, `bootstrapAccount` rechecks the opening proof and stores the tagged public key in `0x60`. Registration alone grants no authority. Subsequent proofs MUST omit both scheme identifiers and public keys. Resolve the current custody key (`0x00`), committed members selected by the mask (`0x02`) or authorized session key (`0x03`) against the registry and the applicable scheme status. Rotation preserves the original ID and proxy. Other signers retain their own verification paths.

#### 2.1 Proxy interface

The normative [SmartAccount Verification Script](https://github.com/neo-project/proposals/issues/256) defines the complete 60-byte script, address derivation and the single canonical push of `proofBlob` (`REQ-SA-SA-001`, `REQ-SA-SA-002`). Its entry and calling script hash MUST equal the proxy address when the native service executes `verify(accountId, proof)`. The following section defines the payload inside the push. A correctly encoded proxy does not by itself establish authority.

#### 2.2 Binary `proofBlob` Framing (`REQ-SA-SA-003`, `REQ-SA-SESSION-001`, `REQ-SA-SESSION-002`)

`proofBlob[0]` selects the proof variant; decoders MUST consume the exact buffer length with **zero trailing bytes**:

- **`tag = 0x00` (Single-Key Payment):** `0x00 || rawSig`
  - Legal only when `mode == 0`; `len(rawSig)` MUST match `custodySchemeId`; `custodyKeyHash` MUST be `Active` or `Retiring` in `0x60`; verifies `rawSig` over `DsaTx(epoch, rosterGen)`.
- **`tag = 0x01` (Zero-Prereq Bootstrap):** `0x01 || U8(schemeId) || pk || rawSig`
  - Legal only when account absent (`0x51 || accountId` and `0x11 || proxyAddress` both missing) AND `tx.Script` begins with `P(accountId) || PUSH1(0x11) || PACK(0xC0) || PUSH15(0x1F) || P("bootstrapAccount") || P(core20) || SYSCALL(627d5b52)` (arbitrary NeoVM instructions MAY follow).
  - Requires `schemeId` `Active`, exact `pk`/`sig` lengths, `SHA256(U8(schemeId) || pk)[0:20] == accountId != 00*20`, and signature valid over `DsaTx(0, 0)`.
- **`tag = 0x02` (Compact Bitmask M-of-N Threshold):** `0x02 || LE16(signerMask) || rawSig_0 || ... || rawSig_{M-1}`
  - Legal only when `mode == 1`. `signerMask` MUST be non-zero, have zero bits `>= N` (roster size in `0x57`), and have `PopCount(signerMask) == thresholdM`.
  - `rawSig` slices MUST correspond in strictly ascending bit-index order to selected members in `0x57`; each member MUST be `Active` or `Retiring` in `0x60` and pass verification over `DsaTx(epoch, rosterGen)` in sequence (fail immediately on first error).
- **`tag = 0x03` (Dual-Mode Scoped Delegation Key):** `0x03 || sessionKeyHash32 || rawSig`
  - Requires `0x59 || accountId || sessionKeyHash32` present, key `Active` or `Retiring` in `0x60`, and `(session.Epoch, session.RosterGen, session.SessionEpoch) == (control.Epoch, control.RosterGen, control.SessionEpoch)` (giving O(1) invalidation on rotation, threshold change, or `revokeAllSessions`). Supports AI agents, DeFi automation, recurring subscriptions, gaming sessions, and bounded organizational operators cleanly.
  - During `verify` (`TriggerType.Verification`): `verifyHeight <= session.ValidUntilBlock`, `tx.ValidUntilBlock <= session.ValidUntilBlock`, and `tx.NetworkFee + tx.SystemFee <= session.MaxFeePerTx` (`allowedContract != 00*20 && allowedContract != core20 && allowedContract != proxyAddress`).
  - When quoting the network fee, use the complete calculated fee in place of the draft's network fee. Apply each session limit to the full transaction. For an Oracle callback, the request is already included. Resolve the original transaction, recheck its scope and fees and compare the current height to the session deadline. The callback does not resubmit the request.
  - During `TriggerType.Application` (`Runtime.CheckWitness(proxy)`), nodes MUST enforce live snapshot liveness across **all five** proxy proof tags (`0x00`, `0x01`, `0x02`, `0x03`, `0x04`)—both on direct transactions and on `OracleResponse` callbacks resolving `OriginalTxid`—and reject missing proxy witnesses on registered accounts, so any `rotateCustody`, `applyThreshold`, `cancelThreshold`, `proposeThreshold` overwrite, `finalizeRecovery`, `revokeSessionKey`, or `revokeAllSessions` in the same tx, same block, or intervening blocks immediately invalidates stale authority (`System.Runtime.CheckWitness` does not add extra `Application` CPU surcharges).
  - Dual native scope enforcement on the proxy `Signer` entry (with recursive `WitnessCondition` AST evaluation strictly bounded by `< WitnessCondition.MaxNestingDepth`): `scopeMode = 1` (`DirectContract`) accepts `Scopes == WitnessScope.CustomContracts` with `AllowedContracts == [session.AllowedContract]`, OR `Scopes == WitnessScope.WitnessRules` whose bounded boolean rule tree has at least one `Allow` rule, well-formed `Deny` rules, and every `Allow` rule inductively implying `ScriptHash == session.AllowedContract` (`And(l, r)` requires at least one sound branch, `Or(l, r)` requires **both** branches to enforce the contract boundary, and standalone `Not`/`Group`/`CalledByGroup`/`CalledByEntry` never establish boundary soundness, e.g., `Allow(And(ScriptHash(target), CalledByEntry))` blocks reentrant intermediate callers); `scopeMode = 2` (`CalledByGuard`) requires `Scopes == WitnessScope.WitnessRules` with at least one `Allow` rule, well-formed `Deny` rules, and every `Allow` rule's recursive `And`/`Or` AST guaranteeing `CalledByContract == session.AllowedContract` (same `And`/`Or` soundness rule, permitting least-privilege boolean narrowing such as `[Deny(ScriptHash(NEO)), Allow(And(CalledByContract(guard), ScriptHash(GAS)))]` or `Group(...)` restrictions while rejecting `Not`, standalone `Boolean(true)`, unguarded `Group`/`CalledByGroup`, or weakened `Or`), enabling external Layer-2 `PolicyGuard` (e.g., `AgentPolicyGuard`) contracts to read `getTxSessionKey(accountId)` cleanly with zero reentrancy in `SmartAccount`. Verifies `rawSig` over `DsaTx(epoch, rosterGen)` for `verify` / `getTxSessionKey` (`0x03` is rejected in `verifyMessage`).
- **`tag = 0x04` (Direct Threshold Genesis Bootstrap):** `0x04 || U8(M) || U8(N) || [U8(schemeId_0) || pk_0] ... [U8(schemeId_{N-1}) || pk_{N-1}] || LE16(signerMask) || rawSig_0 || ... || rawSig_{M-1}`
  - Legal only when account absent AND `tx.Script` begins with `bootstrapAccount(accountId)`.
  - Requires `1 <= M <= N <= 10`, every member scheme `Active`, member `keyHash_i = SHA256(U8(schemeId_i) || pk_i)` strictly ascending and duplicate-free, `accountId == SHA256(0x02 || U8(M) || U8(N) || memberKeyHash_0..N-1)[0:20] != 00*20`, worst-case subquorum expressibility (`<= 67,072` B and `<= MaxVerificationGas`), `PopCount(signerMask) == M` with zero high bits, and `M` valid signatures over `DsaTx(0, 0)`. Auto-registers missing member keys into `0x60` at active storage billing and creates the account directly in `Mode = 1`, `epoch = 1`, `rosterGen = 1` (with `custodyKeyHash = memberKeyHashes[0]` purely as a structural Mode-0 fallback anchor carrying zero single-key spending rights during Mode 1), with zero initial timelock delay (`REQ-SA-SA-004`).

### 3. Signing Domains (`REQ-SA-DOMAIN-001` .. `004`)

SmartAccount defines four signing domains.

1. **`DsaTx` (`101` B preimage, `REQ-SA-DOMAIN-002`):**
   ```text
   DsaTx = SHA256(UTF8("NeoSA/Tx")[8] || 0x01 || LE32(networkMagic)[4]
                  || core20[20] || accountId20[20] || BE64(epoch)[8] || BE64(rosterGen)[8] || raw32(tx.Hash)[32])
   ```
2. **`DsaAdmin` (`105` B preimage, `REQ-SA-DOMAIN-003`):**
   ```text
   DsaAdmin = SHA256(UTF8("NeoSA/Admin")[11] || 0x01 || LE32(networkMagic)[4]
                     || core20[20] || accountId20[20] || BE64(epoch)[8] || BE64(rosterGen)[8]
                     || U8(actionTag)[1] || payloadHash32[32])
   ```
   - `0x01` (`Rotate`): `SHA256(U8(newSchemeId) || newKeyHash32 || LE32(expiryBlock))`
   - `0x02` (`ProposeThreshold`): `SHA256(LE32(expiryBlock) || U8(M) || U8(N) || memberKeyHash_0..N-1)`, `rid32 = DsaAdmin`
   - `0x03` (`CancelThreshold`): `rid32`
   - `0x04` (`GrantSession`): `SHA256(sessionKeyHash32 || U8(scopeMode) || allowedContract20 || LE32(validUntilBlock) || LE64(maxFeePerTx) || LE32(expiryBlock) || BE64(sessionEpoch))`
   - `0x05` (`RevokeSession`): `SHA256(sessionKeyHash32 || LE32(expiryBlock))`
   - `0x06` (`SetGuardians`): `SHA256(LE32(expiryBlock) || BE64(guardianGen) || U8(guardianM) || U8(N) || guardianKeyHash_0..N-1)`
   - `0x07` (`CancelRecovery`): `rid32`
   - `0x08` (`RevokeAllSessions`): `SHA256(LE32(expiryBlock) || BE64(sessionEpoch))`
3. **`DsaGuardian` (`108` B preimage, `REQ-SA-REC-001`):**
   ```text
   DsaGuardian = SHA256(UTF8("NeoSA/Guardian")[14] || 0x01 || LE32(networkMagic)[4]
                        || core20[20] || accountId20[20] || BE64(epoch)[8] || BE64(guardianGen)[8]
                        || U8(0x01)[1] || payloadHash32[32])
   ```
   where `payloadHash32 = SHA256(U8(newSchemeId) || newKeyHash32 || LE32(expiryBlock))` and `rid32 = DsaGuardian`.
4. **`DsaMsg` (`134` B preimage, `REQ-SA-DOMAIN-004`):**
   ```text
   DsaMsg = SHA256(UTF8("NeoSA/Msg")[9] || 0x01 || LE32(networkMagic)[4]
                   || core20[20] || accountId20[20] || BE64(epoch)[8] || BE64(rosterGen)[8]
                   || SHA256(appDomain)[32] || payloadHash32[32])
   ```
   Requires `1 <= len(appDomain) <= 256` and `len(payloadHash32) == 32`.

### 4. Native Transaction Shell, State Machine, Fee Sponsorship, and Replay Protection (`REQ-SA-TX-001` .. `004`, `REQ-SA-SA-004`)

SmartAccount transactions are standard `Transaction (Version = 0)` envelopes whose `tx.Script` can execute arbitrary Neo N3 contract logic scoped by `Signers[k].Scopes` across the 16-feature Neo N3 ecosystem matrix (NEP-17, NEP-11, NEO voting/GAS claim, `CalculateNetworkFee` including unsigned `ModeThreshold` sizing, `invokescript`, `OracleResponse` with live witness re-check, `Notary`, `NEP-6`, and atomic legacy migration, `REQ-SA-TX-004`). Fee sponsorship sets `tx.Signers = [payer(Scope=None), accountProxy(Scope=...)]` (`tx.Hash` commits to `SystemFee`, `NetworkFee`, and `ValidUntilBlock`). Replay protection and concurrent ordering use `Transaction.Nonce`, `Transaction.ValidUntilBlock`, and dBFT finality with zero on-chain nonce tables. Account states compose four orthogonal dimensions—`Mode` (`Uninitialized` / `SingleKey(0)` / `Threshold(1)` where `custody` acts solely as Mode-0 downgrade fallback with zero standalone authority), `PendingThreshold (0x58)`, `PendingRecovery (0x5B)`, and generation-bound `ScopedDelegation (0x59)`—following the cross-dimension invalidation rules in Section 5.1 (`REQ-SA-SA-004`).

#### Concurrent threshold and recovery requests

A pending threshold proposal (`0x58`) and a pending recovery request (`0x5B`) MAY coexist. Each has its own `rid` and inclusive execution window. Passing the end height does not delete a record. Execution follows ledger order. When both records exist, a successful call MUST remove both records and emit these events in the stated order.

| Call | Events in order | Counters incremented once |
| --- | --- | --- |
| `rotateCustody` | `ThresholdCancelled`, `RecoveryCancelled`, `CustodyRotated` | `epoch` |
| `applyThreshold` | `RecoveryCancelled`, `ThresholdApplied` | `epoch`, `rosterGen` |
| `finalizeRecovery` | `ThresholdCancelled`, `RecoveryFinalized` | `epoch`, `rosterGen` |

Each cancellation MUST identify the account and the original 32-byte request ID. Omit the cancellation event for an absent record. Incidental cancellation MUST NOT increment a second counter on its own. These calls preserve the receiving address, guardian roster, `guardianGen` and `sessionEpoch`. The epoch change invalidates earlier sessions. Rotation in Mode 1 preserves the active threshold roster. Recovery always returns to Mode 0.

Explicit cancellation removes only the matching request. `cancelThreshold` advances only `rosterGen`. `cancelRecovery` advances only `guardianGen`. Creating a first proposal leaves `rosterGen` unchanged. Replacing a pending proposal with a different one advances it once and emits `ThresholdCancelled` for the old ID before `ThresholdProposed` for the new ID.

### 5. Closed Native ABI (`23` Methods / `13` Events) and Storage Model (`8` Prefixes)

#### 5.1 Closed ABI (`REQ-SA-ABI-001` .. `008`, `REQ-SA-REC-001`, `REQ-SA-SESSION-001` .. `002`)

Contract `SmartAccount` (`abiVersion = 1`, `profileParameterDigest = 66d442ce4b7a4ed554b69515413a15adbdc30da6840215094b4bc864777e36d6`, `activeIn = HF_PostQuantum` when `SmartAccountEnabled == true`). All mutating methods (`safe = false`) require `TriggerType.Application` at height `h >= H_SA` (effective height in section 6) and `FAULT` on failure. Administrative calls enforce **Unified Mode 1 Quorum Authority** (`mode == 0` -> custody `0x00`; `mode == 1` -> active `0x57` M-of-N bitmask `0x02` quorum). All eight `DsaAdmin` governance methods (`rotateCustody` `oldAuth`, `proposeThreshold`, `cancelThreshold`, `grantSessionKey`, `revokeSessionKey`, `revokeAllSessions`, `setGuardians`, `cancelRecovery`) accept either an explicit detached `authProof` over `DsaAdmin` OR the **Witness-First native self-authentication fast-path** (`authProof = []`), which succeeds iff called directly from the transaction entry frame (`CallingContext == EntryContext`), container is a non-`OracleResponse` `Transaction`, the account proxy carries a live master witness (`0x00`/`0x01` in Mode 0, `0x02`/`0x04` in Mode 1; `0x03` delegation keys strictly rejected), and `Runtime.CheckWitness(proxy)` passes (`WitnessScope`-enforced)—enabling 1-signature atomic `[bootstrapAccount, setGuardians([]), grantSessionKey([])]` onboarding and avoiding a second copy of large quorum signatures. The incoming key signature `rotateCustody.newSig` and the proof for `verifyMessage` MUST still be explicit and nonempty.

| Method | Parameters | Return | `safe` | `callFlags` | Normative Semantics |
|---|---|---|---|---|---|
| `registerKey` | `(schemeId: Integer, publicKey: ByteArray)` | `ByteArray` | `false` | `States \| AllowNotify` | If absent and `Active`, bills `(37+1+len(pk))*StoragePrice`, writes `0x60\|\|keyHash32`, emits `KeyRegistered`, returns `keyHash32`. An identical existing key incurs no new storage charge. Invocation and verification fees still apply (`REQ-SA-ABI-002`). |
| `bootstrapAccount` | `(accountId: Hash160)` | `Void` | `false` | `All` | Entry-frame only (`CallingScriptHash == EntryScriptHash`) and requires `ContractManagement.GetContract(proxyAddress) == null`. Independently re-verifies proxy witness slot `0x01` (single-key) or `0x04` (direct threshold genesis) over `DsaTx(0,0,tx.Hash)` before writes. Initializes `0x60` (and `0x57` for `0x04`), `0x51` (`mode=0,epoch=1,rosterGen=0` for `0x01`; `mode=1,epoch=1,rosterGen=1` for `0x04`), `0x11`, emits `AccountCreated` (`REQ-SA-ABI-003`). |
| `verify` | `(accountId: Hash160, proof: ByteArray)` | `Boolean` | `true` | `ReadOnly` | Restricted to `TriggerType.Verification`, `Transaction` container, `CallingScriptHash == proxyAddress(accountId) && EntryScriptHash == proxyAddress(accountId)`. Verifies `0x00`/`0x01`/`0x02`/`0x03`/`0x04` (`REQ-SA-ABI-004`). |
| `rotateCustody` | `(accountId: Hash160, newSchemeId: Integer, newKeyHash: ByteArray, expiryBlock: Integer, oldAuth: ByteArray, newSig: ByteArray)` | `Void` | `false` | `All` | Atomic swap (`h <= expiryBlock`, `newKeyHash != oldKeyHash`, registered `Active`, current authority required). For `oldAuth = []` the entry-frame rules above require a valid owner `DsaTx` witness. A nonempty `oldAuth` must authorize `DsaAdmin(Rotate)` under the current mode. Both paths require `newSig` by the new key over `DsaAdmin(Rotate)`. Sets `epoch += 1`, purges pending `0x58` (`ThresholdCancelled`) and `0x5B` (`RecoveryCancelled`), emits `CustodyRotated` (`REQ-SA-ABI-005`). |
| `proposeThreshold` | `(accountId: Hash160, expiryBlock: Integer, thresholdM: Integer, members: Array, authProof: ByteArray)` | `ByteArray` | `false` | `All` | Unified authority over `DsaAdmin(ProposeThreshold)` or Witness-First `authProof = []`. Validates `1 <= M <= N <= 10` (or `M=0, N=1` with the single incumbent `custodyKeyHash` in threshold mode and a registered `Active`/`Retiring` key), strictly sorted unique members, and **worst-case subquorum expressibility** (`<=67,072` B and `ComputeProxyWitnessFee <= MaxVerificationGas`). Rejects identical `rid` replay; if a distinct `0x58` exists, first increments `rosterGen += 1` (invalidating prior-gen sessions/`DsaTx`) and emits `ThresholdCancelled`, then overwrites `0x58` in place stamped with the incremented `rosterGen` (`readyHeight = h + effectiveDelay`, `endHeight = readyHeight + effectiveWindow` using the separate Policy-scaled threshold parameters described below, `40,320` blocks each at 15 s or `201,600` at 3 s, billed per Neo N3 `CalculateChargableSize` without new-slot 4 B surcharge), emits `ThresholdProposed`, returns `rid32` (`REQ-SA-ABI-006`). |
| `applyThreshold` | `(accountId: Hash160)` | `Void` | `false` | `All` | Permissionless once `readyHeight <= h <= endHeight`, `(epoch, rosterGen)` matches `0x51`, roster remains expressible, and (if `M=0`) the account is still in threshold mode, the single target still matches the incumbent custody hash and its registered key remains `Active`/`Retiring`. Deletes `0x58` (and any pending `0x5B`, emitting `RecoveryCancelled`), writes/clears `0x57`, sets `mode`, increments `rosterGen += 1`, `epoch += 1`, emits `ThresholdApplied` (`REQ-SA-ABI-006`). |
| `cancelThreshold` | `(accountId: Hash160, rid: ByteArray, authProof: ByteArray)` | `Void` | `false` | `All` | Cancels `0x58` matching `rid` via unified mode authority over `DsaAdmin(CancelThreshold)` or Witness-First `authProof = []`, increments `rosterGen += 1` (invalidating cancelled proposal and prior-gen sessions/`DsaTx`), emits `ThresholdCancelled` (`REQ-SA-ABI-006`). |
| `grantSessionKey` | `(accountId: Hash160, sessionKeyHash: ByteArray, scopeMode: Integer, allowedContract: Hash160, validUntilBlock: Integer, maxFeePerTx: Integer, expiryBlock: Integer, authProof: ByteArray)` | `Void` | `false` | `All` | Unified authority over `DsaAdmin(GrantSession)` bound to `sessionEpoch` or Witness-First `authProof = []`; requires `h <= expiryBlock`, `validUntilBlock > h`, `scopeMode in {1, 2}`, `0 < maxFeePerTx <= Int64.MaxValue`, registered `Active` session key with neither a tombstone nor a full `0x59` record (including an expired one) in current `(epoch, rosterGen, sessionEpoch)`, and non-zero `allowedContract != core20 && allowedContract != proxyAddress`. Writes `0x59` bound to `(epoch, rosterGen, sessionEpoch)`, emits `SessionKeyGranted` (`REQ-SA-SESSION-001`..`002`). |
| `revokeSessionKey` | `(accountId: Hash160, sessionKeyHash: ByteArray, expiryBlock: Integer, authProof: ByteArray)` | `Void` | `false` | `All` | Unified authority over `DsaAdmin(RevokeSession)` or Witness-First `authProof = []`; requires `h <= expiryBlock` and an unrevoked current-generation `0x59` session record, including one past its expiry; writes 25 B generation-scoped tombstone `U8(0) \|\| BE64(epoch) \|\| BE64(rosterGen) \|\| BE64(sessionEpoch)` (billed via `CalculateChargableSize` without new-slot surcharge, blocking same-generation `grantSessionKey` replay), emits `SessionKeyRevoked`. |
| `revokeAllSessions` | `(accountId: Hash160, expiryBlock: Integer, authProof: ByteArray)` | `Void` | `false` | `All` | O(1) kill switch: unified authority over `DsaAdmin(RevokeAllSessions)` or Witness-First `authProof = []`, `sessionEpoch += 1`, emits `AllSessionsRevoked` (`REQ-SA-SESSION-002`). |
| `setGuardians` | `(accountId: Hash160, expiryBlock: Integer, thresholdM: Integer, guardians: Array, authProof: ByteArray)` | `Void` | `false` | `All` | Unified authority over `DsaAdmin(SetGuardians)` bound to `guardianGen` or Witness-First `authProof = []`; configures `1 <= guardianM <= N <= 10` (worst-case expressible) or clears (`M=0, []`), cancels any pending `0x5B` (`RecoveryCancelled`), increments `guardianGen += 1`, updates `0x5A`, emits `GuardiansUpdated` (`REQ-SA-REC-001`). |
| `initiateRecovery` | `(accountId: Hash160, newSchemeId: Integer, newKeyHash: ByteArray, expiryBlock: Integer, guardianProof: ByteArray)` | `ByteArray` | `false` | `All` | Requires a registered Active target key and verifies the `0x02` proof from the `0x5A` quorum over `DsaGuardian(epoch, guardianGen)`, rejects `newKeyHash == custodyKeyHash` when `mode == 0`, overwrites expired/stale `0x5B` in place (`RecoveryCancelled`, billed via `CalculateChargableSize`) or blocks concurrent active `0x5B`, increments `guardianGen += 1` (blocking post-expiry `guardianProof` replay), schedules the Policy-scaled recovery delay and window, writes `0x5B` stamped with new `guardianGen`, emits `RecoveryInitiated`, returns `rid32` (`REQ-SA-REC-001`). |
| `cancelRecovery` | `(accountId: Hash160, rid: ByteArray, authProof: ByteArray)` | `Void` | `false` | `All` | Active custody authority cancels `0x5B` over `DsaAdmin(CancelRecovery)` or Witness-First `authProof = []`, increments `guardianGen += 1`, emits `RecoveryCancelled` (`REQ-SA-REC-001`). |
| `finalizeRecovery` | `(accountId: Hash160)` | `Void` | `false` | `All` | Permissionless in `[readyHeight, endHeight]` matching `(epoch, guardianGen)`: requires a configured `0x5A` guardian roster and a target key that is still registered and Active, clears `0x57` and any `0x58` (`ThresholdCancelled`), resets `mode = 0` with target key, increments `rosterGen += 1`, `epoch += 1`, deletes `0x5B`, emits `RecoveryFinalized` (`REQ-SA-REC-001`). |
| `getKey` | `(keyHash: ByteArray)` | `Array` | `true` | `ReadStates` | Returns `[schemeId, publicKey]` or `Null`. |
| `getAccount` | `(accountId: Hash160)` | `Array` | `true` | `ReadStates` | For an absent account returns `[false, 0, emptyBytes, 0, 0, 0, 0, [], Null, 0]`. Otherwise returns `[exists, custodySchemeId, custodyKeyHash, mode, epoch, rosterGen, thresholdM, members, pendingChange, sessionEpoch]` where `pendingChange` is `[rid, readyHeight, endHeight, epoch, rosterGen, thresholdM, members]` or `Null` (`REQ-SA-ABI-007`). |
| `getAccountAddress` | `(accountId: Hash160)` | `Hash160` | `true` | `ReadStates` | Returns `proxyAddress(accountId)`. |
| `getProtocolInfo` | `()` | `Array` | `true` | `ReadStates` | Returns `[1, networkMagic, genesisHash, core20, profileDigest, activationHeight, schemeStatuses, storagePrice, baseCpuUnits]` (`schemeStatuses` enumerates all registered `[schemeId, status]` pairs in ascending order across `0x01`–`0xFF`; `storagePrice` projected live at height; never cache, `REQ-SA-ABI-007`). |
| `getSchemeInfo` | `(schemeId: Integer)` | `Array` | `true` | `ReadStates` | Returns `[schemeId, name, keyBytes, signatureBytes, verifyCpuUnits, statusAtHeight]` or `Null`. |
| `getSessionKey` | `(accountId: Hash160, sessionKeyHash: ByteArray)` | `Array` | `true` | `ReadStates` | Returns `[validUntilBlock, allowedContract, epoch, rosterGen, scopeMode, maxFeePerTx, sessionEpoch]` if unrevoked and matching current `(epoch, rosterGen, sessionEpoch)`, else `Null`. Expiry alone does not hide the record. A current-generation tombstone also returns `Null` and still occupies the slot. |
| `getTxSessionKey` | `(accountId: Hash160)` | `ByteArray` | `true` | `ReadStates` | Resolves direct transactions and `OracleResponse` callbacks (`OriginalTxid`); returns `Null` for non-session witnesses or unauthorized callers; if the `authTx` proxy slot carries a `0x03` session witness that was revoked or invalidated mid-tx/mid-block, faults with `SA_SESSION_NOT_FOUND` (while `Runtime.CheckWitness(proxy)` enforces live O(1) snapshot liveness across all tags); when `CallingScriptHash == activeSession.AllowedContract`, bills `baseCpuUnits + verificationCpuUnits` to `SystemFee`, verifies the `0x03` witness, and returns 32 B `sessionKeyHash` (`REQ-SA-SESSION-002`). |
| `getRecovery` | `(accountId: Hash160)` | `Array` | `true` | `ReadStates` | Returns `Null` iff the account does not exist (`0x51`, `0x5A`, `0x5B` all absent); for any existing account returns `[guardianThresholdM, guardianGen, guardians, pendingRecovery]` (`[0, guardianGen, [], Null]` when guardians are unset or cleared so clients can always read live `guardianGen`). The pending field is `Null` or `[rid, targetSchemeId, targetKeyHash, readyHeight, endHeight, epoch, guardianGen]`. |
| `verifyMessage` | `(accountId: Hash160, appDomain: ByteArray, payloadHash: ByteArray, proof: ByteArray)` | `Boolean` | `true` | `ReadStates` | Read-only ERC-1271 verifier over `DsaMsg`: verifies full custody/quorum authority only — `0x00` (Mode 0) or `0x02` (Mode 1), strictly rejecting genesis proofs `0x01` and `0x04`, session proofs `0x03`, invalid `appDomain`, and cross-mode proofs (`REQ-SA-ABI-008`). |

**Events (13):** `KeyRegistered(keyHash, schemeId)` (0), `AccountCreated(accountId, receivingAddress, schemeId, keyHash)` (1), `CustodyRotated(accountId, newSchemeId, newKeyHash, epoch)` (2), `ThresholdProposed(accountId, rid, readyHeight, endHeight)` (3), `ThresholdApplied(accountId, rid, epoch, rosterGen, thresholdM)` (4), `ThresholdCancelled(accountId, rid)` (5), `SessionKeyGranted(accountId, sessionKeyHash, scopeMode, allowedContract, validUntilBlock, maxFeePerTx)` (6), `SessionKeyRevoked(accountId, sessionKeyHash)` (7), `AllSessionsRevoked(accountId, sessionEpoch)` (8), `GuardiansUpdated(accountId, guardianThresholdM, guardianGen, guardianCount)` (9), `RecoveryInitiated(accountId, rid, targetSchemeId, targetKeyHash, readyHeight, endHeight)` (10), `RecoveryFinalized(accountId, rid, newSchemeId, newKeyHash, epoch)` (11), `RecoveryCancelled(accountId, rid)` (12).

**Recommended Witness-First Admin Default (`authProof = []`) & 4-Counter Matrix:** Self-paid governance transactions calling any of the 8 `DsaAdmin` entrypoints (`rotateCustody` `oldAuth`, `proposeThreshold`, `cancelThreshold`, `grantSessionKey`, `revokeSessionKey`, `revokeAllSessions`, `setGuardians`, `cancelRecovery`) SHOULD attach `account.proxyAddress` as a transaction signer and pass empty `authProof = []` (`0` B) from the entry frame, eliminating duplicate signatures while allowing relayed calls to supply explicit `DsaAdmin` proofs. A separate fee payer does not prevent use of an empty proof when the proxy co-signs and all entry-frame, authority and scope checks pass. The four monotonic counters invalidate as follows: `epoch` (`+1` on `rotateCustody`, `applyThreshold`, `finalizeRecovery`) invalidates prior `DsaTx`/`DsaAdmin`/`DsaMsg`, active `0x59` sessions, and pending `0x58`/`0x5B`; `rosterGen` (`+1` on proposal overwrite, `cancelThreshold`, `applyThreshold`, `finalizeRecovery`) invalidates prior threshold/custody signatures and `0x59` sessions; `sessionEpoch` (`+1` on `revokeAllSessions`) invalidates all active `0x59` sessions and stale intra-epoch `GrantSession` proofs in O(1); `guardianGen` (`+1` on `setGuardians`, `initiateRecovery`, `cancelRecovery`) invalidates prior `SetGuardians` and `DsaGuardian` signatures.

**Companion Verifier:** `CryptoLib.verifyByKeyHash(digest32, keyHash32, rawSig)` (`CallFlags.ReadOnly`) decodes `0x60 || keyHash32` to verify arbitrary 32-byte digests for user contracts on demand; it grants zero SmartAccount authority.

#### Explicit return to a single key

For a return from threshold authority use `M=0, N=1, members=[custodyKeyHash]`. The one element MUST equal the current 32-byte custody key hash at proposal and execution. It names the future controller and MUST NOT authorize any single-key spending before execution. The pending value is 93 B (61 B header and 32 B target). Expose it in the pending member array, keeping the live roster separate. Both the entry transaction and an explicit action 02 authorization commit to the same target. Reject empty, multiple and different targets. Clearing guardians still takes an empty array.

To name a different controller, first complete rotation under the incumbent quorum with the new key's acceptance. Rotation keeps threshold mode, advances the epoch and invalidates old sessions and pending requests. Read the new state before proposing the return. Cancelling the proposal leaves that completed rotation in force. Retaining the incumbent does not prove that its holder still has the key.

#### 5.2 Deterministic Binary Storage Layout & Key-Size Billing (`REQ-SA-STORE-001` .. `003`)

Physical database key = `4 B contractId || 1 B prefix || logical suffix`. Codecs emit deterministic fixed-size control/session/recovery records and length-linear roster records without `BinarySerializer` reflection wrappers or decode/re-encode verification overhead:

| Prefix | Logical Key | Value Layout |
|---|---|---|
| `0x11` | `0x11 \|\| address20` | `accountId20` (permanent receiving-address reverse index) |
| `0x51` | `0x51 \|\| accountId20` | Fixed **67 B**: `U8(1) \|\| U8(custodySchemeId) \|\| custodyKeyHash32 \|\| U8(mode) \|\| BE64(epoch) \|\| BE64(rosterGen) \|\| BE64(sessionEpoch) \|\| BE64(guardianGen)` |
| `0x57` | `0x57 \|\| accountId20` | `3 + 32*N` B: `U8(1) \|\| U8(thresholdM) \|\| U8(N) \|\| memberKeyHash_0..N-1` |
| `0x58` | `0x58 \|\| accountId20` | `61 + 32*N` B: `U8(1) \|\| rid32 \|\| BE32(readyHeight) \|\| BE32(endHeight) \|\| BE64(epoch) \|\| BE64(rosterGen) \|\| U8(thresholdM) \|\| U8(N) \|\| U16(0) \|\| memberKeyHash_0..N-1` |
| `0x59` | `0x59 \|\| accountId20 \|\| sessionKeyHash32` | Full **58 B**: `U8(1) \|\| U8(scopeMode) \|\| BE32(validUntilBlock) \|\| allowedContract20 \|\| BE64(maxFeePerTx) \|\| BE64(epoch) \|\| BE64(rosterGen) \|\| BE64(sessionEpoch)`; or **25 B** revoked tombstone: `U8(0) \|\| BE64(epoch) \|\| BE64(rosterGen) \|\| BE64(sessionEpoch)` (`revokeSessionKey` overwrites in place to block intra-epoch replay; counter-bumping ops supersede stale rows in O(1), and same-keyHash new-generation grants overwrite directly) |
| `0x5A` | `0x5A \|\| accountId20` | `3 + 32*N` B: `U8(1) \|\| U8(guardianM) \|\| U8(N) \|\| guardianKeyHash_0..N-1` |
| `0x5B` | `0x5B \|\| accountId20` | Fixed **90 B**: `U8(1) \|\| rid32 \|\| U8(targetSchemeId) \|\| targetKeyHash32 \|\| BE32(readyHeight) \|\| BE32(endHeight) \|\| BE64(epoch) \|\| BE64(guardianGen)` |
| `0x60` | `0x60 \|\| keyHash32` | `U8(schemeId) \|\| publicKey` (global shared key registry) |

Inserting a new `0x60` key bills `(4 + 1 + 32 + 1 + len(pk)) * StoragePrice = (37 + 1 + len(pk)) * StoragePrice` (`REQ-SA-STORE-002`). For long-term state sustainability (`REQ-SA-STORE-003`), one new `ML-DSA-65` delegation adds `2,105` B (`1,990` B `0x60` key row + `57` B `0x59` DB key + `58` B active value -> `~750 KiB`/yr at daily key rotation, or `~76.8 GB`/yr across `100,000` daily-rotating accounts); the `1.990 GAS` registration charge for that key at `100,000` datoshi/B prices new key creation directly while O(1) counter bumps and `0x59` in-place slot reuse/tombstoning avoid unbounded on-chain sweeping.

### 6. Fees, Policy-Calibrated Timelocks, Activation, and Layer Boundaries

- **Fee accounting (`REQ-SA-FEE-001`, `REQ-SA-FEE-002`):** `SmartAccount.verify` charges zero operation-decode surcharge and bills exact `verificationCpuUnits` per attempted verification; each proxy witness also pays the contract call (32,768 CPU), native method base (32,768 CPU) and applicable opcode charges. Under Huyao the proxy opcode term is 17,381 thousandths of a CPU unit, including the proof push. Public `Application` calls charge the method base separately. Pre-verification checks in `TriggerType.Verification` enforce `nep-pq-native-witness` `MaxVerificationGas` (`150,000,000` datoshi across all witnesses combined) and mempool per-`signer.Account` verified PQ/proxy concurrency quotas (`16` pooled transactions, allowing `Conflicts` fee-bump replacement).
- **Separated 4-timelock block-height calibration (`REQ-SA-THRESH-001`, `REQ-SA-REC-001`):** `profile.json` separates `builtinThresholdChangeDelayBlocks`, `builtinThresholdChangeWindowBlocks`, `recoveryMinDelayBlocks`, and `recoveryWindowBlocks`, each holding `40,320` (`>= 7` days at `15 s`), while runtime execution scales dynamically via `max(baseBlocks15s, ceil(baseBlocks15s * 15000 / msPerBlock))` using `Policy.GetMillisecondsPerBlock(snapshot)` under `HF_Echidna` (producing `201,600` blocks = `7` days at a `3 s` interval while preserving the `40,320`-block minimum floor), evaluated strictly as `readyHeight <= h <= endHeight` and rendered in wallets as both exact block heights and estimated wall-clock times.
  - Sample the interval once at proposal or recovery creation. Before `HF_Echidna` or without a persisted Policy interval, use `ProtocolSettings.MillisecondsPerBlock`. Resolve a zero interval to 15,000 ms. Add the scaled delay to the creation block and the independently scaled width to the first eligible height using checked UInt32 arithmetic. Both endpoints are inclusive, so a width of `W` covers `W + 1` heights. Later Policy changes MUST NOT move a stored window.
- **Decoupled activation & consensus boundary (`REQ-SA-ACT-001`, `REQ-SA-ACT-002`):** Layer 0 (`HF_PostQuantum`) enables the registry. With `HF_PostQuantum` configured and `SmartAccountEnabled` true (the default), `H_SA = SmartAccountActivationHeight ?? HF_PostQuantum`. An explicit height MUST be at least `HF_PostQuantum` and MUST be omitted when disabled. The `ExtensiblePayload` limit remains `1,024` B. An inactive singleton may be unavailable. A gateway reporting `activationHeight = -1` also indicates that the service is unavailable.
- **Companion client specifications:** Key derivation belongs to [the derivation draft](https://github.com/neo-project/proposals/issues/258), encrypted private keys to [the keystore draft](https://github.com/neo-project/proposals/issues/248), and NEP-6 entries to [the wallet file draft](https://github.com/neo-project/proposals/issues/257). Wallet/dApp recovery, live `getAccount` login checks, `AgentPolicyGuard` composition, PQ quorum completeness (`N_classic < M`), and the three mandatory pre-mainnet operational drills (`REQ-SA-GATE-001`) live in `nep-smartaccount-client-interop`; hardware clear-signing and chunked transport live in `nep-pq-hardware-signer`.

The service MUST use the same scheme visibility at the requested height for the status list and individual scheme lookup. Before `introduced` omit the row and return Null for a single lookup. From `retired` retain the record with status 0. Apply the signature registry timeline to the historical height being evaluated.

Transaction verification MUST find the deployed service in the committed parent state as well as meet the configured height. Deployment during OnPersist at H_SA first satisfies that parent requirement for H_SA+1. A contract already deployed at genesis is available in the genesis state. An eligible witness size alone never establishes successful admission.

### Identity across authority changes (informative)

A wallet can keep a single account selected for its entire lifetime. The original identifier fixes the proxy address. The authority record answers who may act now.

```mermaid
flowchart LR
    I["Original accountId"] --> P["60 B verification script"]
    P --> R["Fixed receiving address"]
    P --> V["SmartAccount.verify"]
    V --> C["Live control, mode and epoch"]
    C --> K["Current key or roster"]
    K --> S["Registered schemes and public keys"]
```

The diagram shows registered owner verification. For a single-key opening the witness carries the tagged key. Application rechecks the proof before writing registration and control state. A transfer can follow in the same transaction. After rotation, the current key changes and the account keeps its address and assets. An approved threshold change takes effect only on application after the delay. Configuring guardians enables the recovery procedure. Granting a scoped session delegates limited actions. None of these operations requires a second receiving address. The [wallet flow](https://github.com/neo-project/proposals/issues/249) handles state discovery and confirmation.

## Rationale

### How does authorization reuse signature verification?

The registry selects the verifier for each authorized key. The account supplies the operation digest and resolves the authorized keys. For a registered threshold roster, the bitmap selects exactly M members. Each signature is checked against its selected member and scheme, so members can use different algorithms. Legacy `System.Crypto.CheckMultisig` matches ordered P-256 keys against the container message and cannot interpret this proof.

In Mode 0, `rotateCustody` can change the signing scheme while preserving the proxy address. In Mode 1, rotating custody alone leaves the active threshold in force. Use `proposeThreshold` and `applyThreshold` to replace signing members through ordinary governance.

### Why use a native service?

A deployed contract can already serve multiple accounts. The [general script proposal](https://github.com/neo-project/proposals/pull/218) describes how wallets can recognize these calls. A wallet can use such a contract when its users agree on the verifier, its upgrade policy and its state format. No network upgrade is required to introduce that application-specific policy.

This proposal chooses a native service so independent nodes can identify the same 60 B template, apply the extended invocation limit, price verification and recheck current authority against the same account records. For example, after a custody rotation the stored key changes while the signer address stays fixed. Wallets can query the same interface and nodes can check the new authority without a per-wallet verifier list. This choice requires coordinated node upgrades for changes to the shared rules. Other deployed verifiers remain valid under their own rules.

[NEP-30](https://github.com/neo-project/proposals/blob/master/nep-30.mediawiki) concerns a contract signing for its own address. Here the signer supplies a non-empty verification script that explicitly calls the service. The method name alone does not identify the account. The service hash identifies the callee, the account ID identifies a record, and only the proxy script hash identifies the receiving account. Network magic enters the signature preimage and does not change this address.

A wallet can put several calls in an ordinary transaction script. The account proves authority for the transaction and introduces no separate execution envelope, fee sponsor contract or sequence counter. An opening transaction must retain the specified bootstrap prefix.

The proxy calls `SmartAccount.verify` during `TriggerType.Verification`. The standard signer list determines the fee payer and `WitnessScope` limits the authority available to Application. Section 1.3 shows how moving the proof into the invocation accommodates large signatures while retaining a fixed address.

Deriving `proxyAddress` from fixed 60-byte `proxyScript(core20, accountId)` preserves the user's receiving address across custody swaps, threshold changes, and social recovery. Independently re-verifying `0x01` witnesses inside `bootstrapAccount` closes Application-only forgery vectors; monotonic `(epoch, rosterGen, sessionEpoch, guardianGen)` counters with domain separation (`DsaTx`, `DsaAdmin`, `DsaGuardian`, `DsaMsg`) eliminate dual-active windows and cross-context replay; and using `WitnessRules` (`CalledByGuard`) + `getTxSessionKey` supports stateful AI-agent policies in external Layer-2 contracts while keeping the 23-method singleton non-reentrant.

## Backwards Compatibility

Classic ECDSA accounts (`CheckSig`, `CheckMultisig`, custom scripts) remain completely unmodified. Before `H_SA`, all 23 `SmartAccount` methods are inactive and no native contract hashes change. `SmartAccount` is deployed cleanly at `H_SA` (`abiVersion = 1`, `recordSchemaVersion = 1`) and outputs standard Neo N3 `Hash160` addresses (`proxyAddress`) that can be used by applications accepting script hashes. Applications that assume a single public key need to support the proxy explicitly. Using the same initial key for an ordinary witness and a proxy produces two addresses. No balance or approval migrates automatically.

Earlier unpublished drafts encoded a return with no target. Such proposals and signatures over them MUST be rebuilt, including any cancellation referencing their request ID. Nodes MUST NOT reinterpret empty historical proposals as an implicit current target. The parameter digest does not distinguish draft revisions. Test deployments must coordinate builds and vectors before activation.

## Test Cases

All golden vectors below match `protocol/vectors.json` and `protocol/gen_vectors.py` byte-for-byte.

### TC-1: Core Derivation & Profile Commitment

- `coreScript` (38 B): `380c140000000000000000000000000000000000000000100c0c536d6172744163636f756e74`
- `core20` wire (`20` B): `8480150c393799ced53e53c5fa7e7d22f0c38d39` (`0x398dc3f0227d7efac5533ed5ce9937390c158084`)
- `profileDigest`: `66d442ce4b7a4ed554b69515413a15adbdc30da6840215094b4bc864777e36d6` (`1,627` B JCS)
- Interop4: `ContractCall = 627d5b52`

### TC-2: Sample `accountId` and `proxyScript` (`04` Synthetic Fixture)

Inputs: `networkMagicMainnet = 860833102`, `txHashWireHex = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`, scheme `04` synthetic key (`04 || 01..1f || aa*1920`).

- `sampleKeyHash04Hex`: `304ff3eefb36ed085b8f785dca5dc3afd7fcfe2cc80f7b1bbe2dfd4ccb7c5690`
- `sampleAccountIdWireHex`: `304ff3eefb36ed085b8f785dca5dc3afd7fcfe2c`
- `smartAccountProxyScriptHex` (`60` B): `0c14304ff3eefb36ed085b8f785dca5dc3afd7fcfe2c12c0150c067665726966790c148480150c393799ced53e53c5fa7e7d22f0c38d3941627d5b52`
- `smartAccountProxyAddressWireHex`: `b4c0e578b1799e583bc1e9c7a3f97aba131f99a6` (`NcPhtxey1bKhrn31BFPXd8xnpFFQhuavov`)
- **Direct Threshold Genesis `2-of-3` Fixture (`thresholdGenesis2of3`, `tag = 0x04`):** `thresholdM = 2`, sorted 3 members -> `genesisHashHex = 9f53a3e38146f6bef5d88df3041a671f6d2d5d195a39f6d70202d5180e184359`, `accountIdWireHex = 9f53a3e38146f6bef5d88df3041a671f6d2d5d19`, `proxyAddressBase58 = NijjXpJUZJbW46WncrivPzsgBnZrounRR3`

### TC-3: SmartAccount Signing Domains (Mainnet Vectors from `protocol/vectors.json`)

- **`DsaTx` (`101` B, `epoch = 1`, `rosterGen = 0`):**
  `preimage = 4e656f53412f5478014e454f338480150c393799ced53e53c5fa7e7d22f0c38d39304ff3eefb36ed085b8f785dca5dc3afd7fcfe2c00000000000000010000000000000000000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
  `digest = fcb6fa2769529fbcdf2e41871d012df19555de275f35236f9091e7a9b4240376`
- **`DsaAdminRotate` (`0x01`, `105` B):** `payloadHash = 4c8092d9935b647c8942088eba237eb65d1dcd572174d49a864659f0ad5ced9a`, `digest = a665775cee2581f53083d7b9c36bf6ec9b433153172381b4205884674bcde385`
- **`DsaAdminProposeThreshold` (`0x02`, `105` B):** `payloadHash = a99093e8e966161a67d87766118b1af4baa9d3e838677c117186d725b3d83872`, `rid = 2bcab4ea3ab1f1af88c3ab8776bd92e3cc82723aed3811f7d60be41043ced432`
- **`DsaAdminCancelThreshold` (`0x03`, `105` B):** `digest = 0bfc0826477f8eb97501f4c5ba13e7bb7b5a602c93b61038ead40348f23a92c1`
- **`DsaAdminGrantSession` (`0x04`, `105` B, `sessionKeyHash = sampleKeyHash04`, `scopeMode = 2`, `allowedContract = GAS`, `validUntilBlock = 1500000`, `maxFeePerTx = 100000000`, `sessionEpoch = 0`):** `payloadHash = 1cb36c299cccf76d1645ad29fe33b5d5cf2444f34e880b3941e105a84783ce5e`, `digest = 517deebe314f21c55a671181c810b86c0dcb02c12df423d9d79cda00c472e69e`
- **`DsaAdminRevokeSession` (`0x05`, `105` B, `sessionKeyHash = sampleKeyHash04`):** `payloadHash = 55f543e2b58272704cfde4e0bf5f9d98b92965033bbeb094b55a051a36cdba0f`, `digest = 32c450cbaf20ed449c66ebcba5bfe87f7894d899ef359fcc4a2cbab6df0c8ac7`
- **`DsaAdminSetGuardians` (`0x06`, `105` B, `guardianGen = 0`):** `payloadHash = 0174e5696d6415a247a8b2918a961c426978cb1631294caf274af5627348385f`, `digest = 50fedf2a04e2a1fbacbaf5ea0c035e6c12ca003022f1a5019b09614d1df746e6`
- **`DsaGuardianInitiateRecovery` (`108` B):** `payloadHash = 4c8092d9935b647c8942088eba237eb65d1dcd572174d49a864659f0ad5ced9a`, `rid = 622e285781664f01396f4bd791b101936bda45ef3729ed0f614d06358c1f30cf`
- **`DsaAdminCancelRecovery` (`0x07`, `105` B):** `digest = 4fa2fca985345bd15ecdf4deae5b805b92c919fb614921109fd46d44252f8e55`
- **`DsaAdminRevokeAllSessions` (`0x08`, `105` B):** `payloadHash = da75bca7a4e482ce0f46ec72c3a0cac13ac94d65cdbec3a7967e085322669a31`, `digest = 6974e4b596bfcafc77b7dd1d4a0ede489bcbf14621966e1a85f3f317bfdf2baa`
- **`DsaMsg` (`134` B, `appDomain = "app.neo.org"`, `appDomainSha256 = 48215797aa3414d2ce974cc4667c753819a88b1b6935f60a2c43caaccbfea1c2`):** `digest = 76c92f62a557d6fa9d6b0869ae89bcdebb7761cb69badba86d68f460e90804ae`

For `DsaAdminReturnToSingle`, use the TC-2 key hash as custody, epoch 2, rosterGen 1, expiryBlock 1234567 and action 02. The payload is SHA256 of the little-endian expiry, bytes 00 01 and the custody key hash. The request ID is `e8e843baa811cf2b5fef8cb844ce608619d11e6358355e2ccaa4cb21d45aa69a`. After execution, mode is 0 with an empty live roster and unchanged address.

### TC-4: Critical Boundary Predicates

1. **Zero `accountId` rejection:** Any `keyHash[0:20] == 00*20` MUST fail derivation and `bootstrapAccount`.
2. **Exact-length `proofBlob`:** Trailing bytes, wrong `PopCount(signerMask)`, or wrong `mode` tag MUST return `false`.
3. **Worst-case expressibility ceiling:** For otherwise valid proposals at `F=300,000` under Huyao, check the recurring `0x02` witness. `proposeThreshold` MUST accept an eligible `10-of-10` ML-DSA-65 roster (33,096 B invocation, 80,609,802 datoshi). Scheme 07 is Reserved at launch and MUST NOT be admitted then. In a test configuration with 07 Active, an eligible `8-of-10` SLH-DSA roster MUST pass (62,854 B invocation, 127,795,722 datoshi). A `9-of-10` SLH-DSA roster or an over-budget mixed roster MUST cause `FAULT`.
4. **Window & replay guards:** `applyThreshold` and `finalizeRecovery` MUST fail outside `[readyHeight, endHeight]`; `rotateCustody` and `cancelRecovery` MUST block stale signatures and replay via `epoch` and `guardianGen`.

### TC-5. Rotation with two outstanding requests

Start with a single-key account, counters `(epoch, rosterGen, sessionEpoch, guardianGen) = (1, 0, 0, 0)` and no guardians. Set a guardian, propose a threshold and initiate recovery. Expect `(1, 0, 0, 2)`. Record both IDs. Rotate to a registered key distinct from the recovery target. Check the two cancellation IDs in the order above, followed by `CustodyRotated`. Expect `(2, 0, 0, 2)`, no pending records, the original guardian and the original address.

## Implementations

The reference implementation in `neo-os-aa` includes the native overlay (`contracts/native/`), ABI (`protocol/smartaccount-native.abi.json`), JS SDK (`sdk/js/src/native/`), tests (`tests/SmartAccount.Native.Tests/`) and Coq models (`formal/coq/`). See `docs/engineering/VERIFICATION-AND-GATES.md` for the current test results and outstanding release gates. No public activation is claimed.
