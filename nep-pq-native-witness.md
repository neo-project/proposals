```text
NEP: <to be assigned>
Title: Post-Quantum Native Verification Script
Author: Jimmy Liao
Discussions-To: https://github.com/neo-project/proposals/issues/246
Status: Draft
Type: Standard
Created: 2026-12-11
```

## Abstract

This proposal defines a signature scheme registry and a 39-byte verification script for ordinary Neo N3 transactions (Track A). The script commits to a key and its algorithm. Each witness supplies the public key and signature, so an account requires no prior key registration or SmartAccount deployment. The transaction format remains version 0.

The registry includes classical and post-quantum signature schemes. A Track A account can use ML-DSA-65 at launch when enabled by network settings. A different key or algorithm yields a different address. This proposal covers authentication, not payload encryption.

In this proposal, “ordinary” refers to the generic Track A template. A native post-quantum account uses that template with a post-quantum scheme. A traditional single-signature account uses a 40-byte CheckSig script. A SmartAccount uses a 60-byte proxy and may also use post-quantum signatures. All three can initiate transfers directly.

Network settings activate the registry and Track A witnesses separately. The SmartAccount proposal reuses the registry under its own activation rules. This proposal leaves validator consensus signatures unchanged.

## Motivation

Neo N3 derives standard single-signature account addresses (`UInt160`) from the hash of a `VerificationScript` that embeds a 33-byte compressed `secp256r1` key and invokes `System.Crypto.CheckSig`. Extending that pattern naively with one script template and one syscall per post-quantum scheme fragments address derivation across signature algorithms, complicates script recognition, and locks every ordinary address to one specific verification opcode.

Conversely, requiring every user to pay storage rent to register a key on chain before spending introduces state prerequisites and storage-lookup coupling into ordinary Neo N3 accounts. Stateful key rotation, built-in thresholds, session keys, and social recovery belong in the Layer-1 `SmartAccount` native contract (specified in `nep-smartaccount`), whereas ordinary Neo N3 addresses need a zero-registration, stateless primitive:

1. **Algorithm-independent 39-byte `VerificationScript` with unified `keyHash`.** Committing to `C = SHA256(U8(schemeId) || publicKey)` keeps every native witness account to one constant 39-byte script shape regardless of algorithm or key size while unifying key identifiers with `SmartAccount` (`0x60`), hardware signers, and keystores.
2. **Stateless execution.** Carrying `(schemeId, publicKey, rawSignature)` directly in the `InvocationScript` allows `System.Crypto.CheckSigGeneric` to verify transactions with zero contract storage reads and zero prior registration transactions, deployable standalone even if `SmartAccountEnabled == false`.
3. **Hardened anti-substitution binding.** Binding `U8(schemeId)` inside both `C = keyHash` and the `Dnative` signing preimage plus exact fixed byte lengths eliminates cross-scheme substitution across both address derivation and transaction signing.
4. **Cross-family agility from day one.** Launching `04` (`ML-DSA-65-pure`) while reserving `07` (`SLH-DSA-SHA2-128s-pure`, NIST FIPS 205, pure SHA-256 hash security) inside one canonical scheme table hedges against single-family cryptanalytic breakthroughs without later renumbering scheme IDs.
5. **Clear separation from validator consensus.** Expanding transaction witness capacity to `67,072` B requires no change to Transaction v0 serialization and keeps dBFT consensus `ExtensiblePayload` (`1,024` B) isolated on its own track (`REQ-SA-ACT-002`).

## Specification

This specification owns the ordinary account verification script and its three-item invocation. Section 2 defines the shared signature registry. Section 3 defines the exact script bytes. The [SmartAccount verification script](https://github.com/neo-project/proposals/issues/256) has a different address and a separate activation condition.

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in RFC 2119. Requirement identifiers (`REQ-SA-*`) correspond to `protocol/requirements.json` and the pinned machine-readable profile `protocol/profile.json` (`1,627` B canonical JSON, `profileDigest = 66d442ce4b7a4ed554b69515413a15adbdc30da6840215094b4bc864777e36d6`, `REQ-SA-ENC-004`).

### 1. Notation, Canonical Encoding, and Profile Fingerprint

- `||` denotes bare byte concatenation.
- `U8(x)`, `LE16(x)`, and `LE32(x)` denote unsigned 8-bit, 16-bit little-endian, and 32-bit little-endian integer encodings.
- `SHA256(x)` denotes single SHA-256; `ScriptHash(s)` denotes `RIPEMD160(SHA256(s))`.
- **Wire order vs. display order (`REQ-SA-ENC-001`):** All internal `Hash160` (`20` B) and `UInt256` (`32` B) bytes inside scripts, signing preimages, and transaction payloads MUST use Neo **wire order** (little-endian internal bytes). Reversal applies solely to `0x`-prefixed hexadecimal display strings; Neo N3 Base58Check addresses encode `Base58Check(0x35 || wire20)` directly over the unreversed 20-byte wire script hash.
- **`raw32(tx.Hash)`:** The 32 wire-order bytes of `SHA256(N3.SerializeUnsigned(tx))` for a `Transaction` (`Version = 0`), excluding witnesses and without double SHA-256.
- **Minimal canonical `PUSHDATA` (`REQ-SA-ENC-002`):** `P(b)` encodes byte array `b` of length `L`:
  - `0 <= L <= 255`: `0x0C || U8(L) || b` (`PUSHDATA1`)
  - `256 <= L <= 65,535`: `0x0D || LE16(L) || b` (`PUSHDATA2`)
  - `L >= 65,536`: `0x0E || LE32(L) || b` (`PUSHDATA4`)
  Non-minimal encodings (e.g., `0x0D` for `L <= 255` or `0x0E` for `L <= 65,535`) MUST be rejected by all parsers and verifiers.
- **Opcodes & Interop ID:** `PUSHn(n) = 0x10 + n` (`0 <= n <= 16`), `SYSCALL = 0x41`, and `System.Crypto.CheckSigGeneric` interop identifier `SHA256("System.Crypto.CheckSigGeneric")[0:4] = 2d9c4132` (`2D 9C 41 32`).
- **Profile Commitment & Three-Tier Evolution (`REQ-SA-ENC-004`, `REQ-SA-ENC-005`):** Implementations MUST bind the static protocol constants and scheme baseline to `profile.json` (`1,627` B under RFC 8785 JCS), separating immutable Protocol Constants, hardfork/settings Network Parameters, and dynamic committee-governed Economic Parameters (`StoragePrice`, `FeePerByte`, `ExecutionFeeFactor`, `MillisecondsPerBlock` never mutate `profileDigest` or `protocolVersion`):

```text
profileDigest = SHA256(UTF8("NeoSmartAccount/Profile") || RFC8785(profile.json))
              = 66d442ce4b7a4ed554b69515413a15adbdc30da6840215094b4bc864777e36d6
```

The following JSON is the launch profile. Whitespace is insignificant before JCS canonicalization. The shared fingerprint covers parameters used by both proposals. Its historical domain label does not require an account service to be deployed.

```json
{
  "name": "NeoSmartAccount-PostQuantum",
  "protocolVersion": 1,
  "recordSchemaVersion": 1,
  "preferredPqcSchemeId": 4,
  "transactionMaxBytes": 102400,
  "witnessInvocationMaxBytes": 67072,
  "verificationScriptMaxBytes": 1024,
  "thresholdRosterMax": 10,
  "guardianRosterMax": 10,
  "builtinThresholdChangeDelayBlocks": 40320,
  "builtinThresholdChangeWindowBlocks": 40320,
  "recoveryMinDelayBlocks": 40320,
  "recoveryWindowBlocks": 40320,
  "baseCpuUnits": 32768,
  "prefix": {
    "addressIndex": 17,
    "accountControl": 81,
    "thresholdRoster": 87,
    "thresholdPending": 88,
    "sessionKey": 89,
    "guardianRoster": 90,
    "recoveryPending": 91,
    "publicKey": 96
  },
  "scheme": [
    {
      "id": 1,
      "name": "secp256r1-SHA256-prehashed",
      "family": "ECDSA",
      "keyBytes": 33,
      "signatureBytes": 64,
      "verificationCpuUnits": 32768,
      "launchStatus": "Active"
    },
    {
      "id": 2,
      "name": "secp256k1-SHA256-prehashed",
      "family": "ECDSA",
      "keyBytes": 33,
      "signatureBytes": 64,
      "verificationCpuUnits": 32768,
      "launchStatus": "Active"
    },
    {
      "id": 3,
      "name": "UOV-Is-pkc-OV16-160-64",
      "family": "MQ",
      "keyBytes": 66576,
      "signatureBytes": 96,
      "verificationCpuUnits": 524288,
      "launchStatus": "Reserved"
    },
    {
      "id": 4,
      "name": "ML-DSA-65-pure",
      "family": "Lattice",
      "keyBytes": 1952,
      "signatureBytes": 3309,
      "verificationCpuUnits": 262144,
      "launchStatus": "Active"
    },
    {
      "id": 5,
      "name": "FN-DSA-512-reserved",
      "family": "Lattice",
      "keyBytes": null,
      "signatureBytes": null,
      "verificationCpuUnits": null,
      "launchStatus": "Reserved"
    },
    {
      "id": 6,
      "name": "Falcon-padded-512",
      "family": "Lattice",
      "keyBytes": 897,
      "signatureBytes": 666,
      "verificationCpuUnits": 524288,
      "launchStatus": "Reserved"
    },
    {
      "id": 7,
      "name": "SLH-DSA-SHA2-128s-pure",
      "family": "Hash",
      "keyBytes": 32,
      "signatureBytes": 7856,
      "verificationCpuUnits": 524288,
      "launchStatus": "Reserved"
    }
  ]
}
```

### 2. Cross-Family Cryptographic Scheme Registry (`0x01`–`0xFF`, Launch Baseline `01`–`07`)

The 1-byte unsigned identifier `schemeId` spans `0x01`–`0xFF` (`1..255`). Identifier `00`, permanently reserved `05` (`FN-DSA-512-reserved`), and any unassigned identifier at execution height MUST be rejected (`REQ-SA-SCHEME-001`). Implementations MUST dispatch key validation and signature verification through a pluggable descriptor table `(id, name, family, isPostQuantum, publicKeySize, signatureSize, verificationCpuUnits, activationHardfork, retiringHardfork, validator, verifier)` so adding future post-quantum algorithms (`0x08..0xFF`) or moving older algorithms to `Retiring (2)` requires only registering a descriptor entry and coordinated hardfork activation without altering `VerificationScript`, signing domains, `SmartAccount` records, or Layer-2 guard contracts:

| ID | Name & Cryptographic Convention | Family | `pk` / `sig` (B) | `verificationCpuUnits` | Native Unified Inv (B) | Baseline status (`HF_PostQuantum`) |
|---:|---|---|---:|---:|---:|---|
| `01` | `secp256r1-SHA256-prehashed` (SEC1 compressed point; fixed 64 B `r \|\| s`, non-DER, canonical low-S `1 <= s <= n/2`; prehashed verify over digest) | ECDSA | 33 / 64 | 32,768 | 102 | `1` (Active) |
| `02` | `secp256k1-SHA256-prehashed` (SEC1 compressed point; fixed 64 B `r \|\| s`, non-DER, canonical low-S `1 <= s <= n/2`; prehashed verify over digest) | ECDSA | 33 / 64 | 32,768 | 102 | `1` (Active) |
| `03` | `UOV-Is-pkc-OV16-160-64` (compressed public key; pure verify over digest) | MQ | 66,576 / 96 | 524,288 | 66,680 | `0` (Reserved) |
| `04` | `ML-DSA-65-pure` (NIST FIPS 204, pure mode, empty context `""`; not HashML-DSA) | Lattice | 1,952 / 3,309 | 262,144 | 5,268 | `1` (Active; default PQC) |
| `05` | `FN-DSA-512-reserved` (permanently unassignable slot) | Lattice | — | — | — | `0` (Reserved permanently) |
| `06` | `Falcon-padded-512` (detached fixed padded form) | Lattice | 897 / 666 | 524,288 | 1,570 | `0` (Reserved) |
| `07` | `SLH-DSA-SHA2-128s-pure` (NIST FIPS 205 SHA-256 pure mode; cross-family hedge) | Hash | 32 / 7,856 | 524,288 | 7,894 | `0` (Reserved) |

For `0x08..0xFF` post-quantum extensions added via future coordinated hardforks (`REQ-SA-SCHEME-003`), `profileDigest` continues to pin the launch baseline parameters and static baseline table (`01`–`07`), while runtime clients MUST consult verified network descriptors. Where the SmartAccount service is available, clients can also query `getProtocolInfo().schemeStatuses` and `getSchemeInfo(schemeId)`. In either case, an unknown `schemeId > 7` MUST be treated as `family = "Unknown"` (`isPostQuantum = false`) until a signed/verified client descriptor explicitly establishes its cryptographic family.

#### 2.1 Wire Status Lifecycle & Promotion Gate (`REQ-SA-SCHEME-002`, `REQ-SA-SCHEME-003`)

Scheme status values use a 3-value wire encoding across a 4-stage operational lifecycle (`REQ-SA-SCHEME-002`, `REQ-SA-SCHEME-005`):

- `0` = `Reserved / Inactive`: MUST NOT be accepted for signature verification or new witness construction. Scheme `05` (`FN-DSA-512-reserved`) is permanently `0` and MUST NEVER be activated, registered, verified, or reassigned.
- `1` = `Active`: Permitted for signature verification and new witness construction.
- `2` = `Retiring`: Permitted to verify existing transactions and custody/threshold exits at heights where it remains retiring (preserving spendability so users can rotate funds), MUST NOT be used by compliant wallets to create new addresses or credentials.
- `Post-Retirement` (staged future hardfork governance): If a previously retiring scheme reaches full retirement after sufficient notice window, spending is discontinued only by explicit coordinated hardfork while historical ledger replay boundaries remain defined; silent unannounced invalidation is forbidden (`REQ-SA-SCHEME-005`).

Promoting any reserved scheme (`03`, `06`, `07`) from `Reserved (0)` to `Active (1)` MUST occur through a coordinated network hardfork after publishing all four `requiredMaterial` deliverables (`REQ-SA-SCHEME-003`):

1. **Source & binary artifact pin:** Committed upstream provider revision pin plus SHA-256 checksums of built native verifier binaries.
2. **Cross-implementation KATs:** Known-answer test vectors and malformed public-key/signature rejection tests verified across at least two independent implementations.
3. **Worst-case execution & budget measurements:** Benchmarked worst-case verification CPU time and verification under shared transaction/block gas budgets.
4. **Independent review:** Independent cryptographic, consensus, and security audit sign-off.

Scheme identifiers MUST NEVER be burned or reassigned (`REQ-SA-SCHEME-003`).

#### 2.2 Fail-Stop Startup Self-Check (`REQ-SA-SCHEME-004`)

At node startup—before joining consensus or evaluating mempool/block witnesses—the node MUST verify native verifier library availability, binary artifact integrity, and exact `WireSizes` / `SigningSizes` parity for every scheme whose status is `Active (1)` or `Retiring (2)` at any configured network height. Missing libraries, artifact hash mismatches, or size mismatches MUST halt startup immediately (`fail-stop`); nodes MUST NOT mask broken verifiers behind `false` return values or per-transaction runtime exceptions (`REQ-SA-SCHEME-004`).

The registry selects a verifier for one signature over a supplied digest. Track A supplies `Dnative` and does not read SmartAccount state. Changing the scheme or public key changes the script commitment and thus the receiving address. A SmartAccount can use the same verifiers with its own signing domains and authorization rules. Neither track changes the existing `System.Crypto.CheckMultisig` interface.

### 3. Stateless Native Unified Witness (`REQ-SA-IDENT-004`, `REQ-SA-NATIVE-001` .. `004`)

#### 3.1 Fixed 39-Byte `VerificationScript`

A conforming Track A witness account MUST use the exact 39-byte `VerificationScript` (`REQ-SA-NATIVE-001`, `REQ-SA-IDENT-004`):

```text
VerificationScript = 0C 20 || C(32) || 41 || 2D 9C 41 32
C                  = keyHash(schemeId, publicKey) = SHA256(U8(schemeId) || publicKey)
address            = ScriptHash(VerificationScript) = RIPEMD160(SHA256(VerificationScript))
```

| Offset | Length (B) | Bytes | Meaning |
|---:|---:|---|---|
| `0` | `2` | `0C 20` | `PUSHDATA1`, length `32` |
| `2` | `32` | `C` | `keyHash = SHA256(U8(schemeId) \|\| publicKey)` |
| `34` | `1` | `41` | `SYSCALL` |
| `35` | `4` | `2D 9C 41 32` | `System.Crypto.CheckSigGeneric` (`2d9c4132`) |

An ordinary verification script commits to exactly one scheme-bound key hash. SmartAccount reuses the same key-hash function for custody records, but derives its receiving address from its own proxy script.

#### 3.2 Exact Three-Item `InvocationScript` (`REQ-SA-NATIVE-002`)

The Track A `InvocationScript` MUST consist of **exact three** minimal canonical pushes (`REQ-SA-NATIVE-002`):

```text
InvocationScript = MinimalPushInt(schemeId) || P(publicKey) || P(rawSignature)
```

where `MinimalPushInt(schemeId)` is `PUSHn` (`0x10 + schemeId`, `1` B) for `1 <= schemeId <= 16`, `PUSHINT8` (`0x00 || U8(schemeId)`, `2` B) for `17 <= schemeId <= 127`, and `PUSHINT16` (`0x01 || U8(schemeId) || 0x00`, `3` B) for `128 <= schemeId <= 255`. Non-minimal encodings (such as `PUSHINT8` or `PUSHINT16` for `schemeId <= 16`, or `PUSHINT16` for `schemeId <= 127`) MUST be rejected fail-closed.

| ID | Scheme | `pk` Push + Len | `sig` Push + Len | Total Invocation (B) |
|---:|---|---|---|---:|
| `01` | `secp256r1-SHA256-prehashed` | `0C 21` + 33 | `0C 40` + 64 | `102` |
| `02` | `secp256k1-SHA256-prehashed` | `0C 21` + 33 | `0C 40` + 64 | `102` |
| `03` | `UOV-Is-pkc-OV16-160-64` | `0E 10 04 01 00` + 66,576 | `0C 60` + 96 | `66,680` |
| `04` | `ML-DSA-65-pure` | `0D A0 07` + 1,952 | `0D ED 0C` + 3,309 | `5,268` |
| `06` | `Falcon-padded-512` | `0D 81 03` + 897 | `0D 9A 02` + 666 | `1,570` |
| `07` | `SLH-DSA-SHA2-128s-pure` | `0C 20` + 32 | `0D B0 1E` + 7,856 | `7,894` |

Scheme `03` (`0E 10 04 01 00`) is the sole valid `PUSHDATA4` exception. Witnesses with `< 3` or `> 3` items, non-minimal push headers, non-push opcodes, or trailing bytes MUST be rejected.

#### 3.3 Signing Domain `Dnative` (`REQ-SA-NATIVE-003`, `REQ-SA-DOMAIN-001`)

Signatures verified by `System.Crypto.CheckSigGeneric` MUST sign the 32-byte digest computed from the exact 37-byte preimage:

```text
Dnative = SHA256( LE32(networkMagic) || raw32(tx.Hash) || U8(schemeId) )
```

`Dnative` is one of **five** exclusive protocol signing domains (`Dnative`, plus SmartAccount's `DsaTx`, `DsaAdmin`, `DsaGuardian`, and `DsaMsg` defined in `nep-smartaccount`, `REQ-SA-DOMAIN-001`). Every independent network deployment MUST use a distinct `networkMagic`. `Dnative` is intentionally incompatible with classic Neo N3's 36-byte preimage `SHA256(LE32(networkMagic) || raw32(tx.Hash))` and guarantees anti-substitution across algorithms sharing public-key lengths (e.g., `01` vs. `02`).

#### 3.4 `System.Crypto.CheckSigGeneric` Execution Semantics (`REQ-SA-NATIVE-004`)

- **Interop hash**: `2d9c4132`; **CallFlags**: `CallFlags.None` (`0x00`); **Fee**: `0` base fee + `AddRequiredCpuFee(scheme.verificationCpuUnits)` charged immediately once `schemeId` passes scheme-table admission at the verifying height (before `SHA256(pk)` hashing).
- **Trigger & container**: Legal only when `Trigger == TriggerType.Verification` and `ScriptContainer` is a `Transaction` (`Version = 0`); otherwise returns `false`.
- **NeoVM stack**: `[C32, sig, pk, schemeId]` from top of evaluation stack downward.
- **Stateless verification order**:
  1. Confirm height satisfies `h >= PostQuantumWitnessHeight` (and `h >= HF_PostQuantum`) and `schemeId` is registered in the `CryptoLib` scheme descriptor table (`0x01`–`0xFF`, excluding `0x05`) with status `Active (1)` or `Retiring (2)` at the verifying height (`NextBlockIndex` in mempool; block height during execution/import).
  2. Confirm `len(pk) == scheme.keyBytes`, `len(sig) == scheme.signatureBytes` exactly without padding or truncation, and any scheme-specific `KeyValidator` passes identically across Track A and Track B.
  3. Confirm `SHA256(U8(schemeId) || pk) == C32`.
  4. Recompute `Dnative` from chain `networkMagic`, `raw32(tx.Hash)`, and `U8(schemeId)`, and verify `sig` over `Dnative` under `schemeId` (pure mode, zero extra pre-hashing, empty context `""` for `04`).
  5. Return `true` iff all checks succeed; never read contract storage and never fall back to another scheme.

### 4. Wire Ceilings, Anti-Unpaid-DoS Admission, and Activation

#### 4.1 Pre-Allocation Wire Ceilings (`REQ-SA-FEE-002`)

| Parameter | Ceiling (B) | Scope |
|---|---:|---|
| `transactionMaxBytes` | `102,400` | Serialized `Transaction` (`Version = 0`), including `Transaction.Script <= 102,400` B post-activation |
| `witnessInvocationMaxBytes` | `67,072` | Single `Witness.InvocationScript` in a `Transaction` matching the 39 B Track A unified template at `h >= PostQuantumWitnessHeight` or the 60 B Track B `SmartAccount` `proxyScript` template at `h >= H_SA` |
| `verificationScriptMaxBytes` | `1,024` | Single `Witness.VerificationScript` |
| Baseline invocation ceiling | `1,024` | All custom/non-whitelisted `InvocationScript` witnesses, Track A witnesses when `PostQuantumWitnessHeight` is omitted or `h < PostQuantumWitnessHeight`, pre-activation `InvocationScript`s, and all non-`Transaction` containers (`Header.Witness`, `ExtensiblePayload`, standalone witnesses) |

Network, header, and extensible payload deserializers MUST check declared `VarBytes` length prefixes against the applicable limit (`1,024` B for `Header.Witness` and `ExtensiblePayload.Witness`) **before** heap allocation, and block payload ceiling checks MUST reject `> 1,024` B custom-script witnesses even post-`H_SA` (`REQ-SA-FEE-002`).

#### 4.2 Parallel Pre-Filtering, Fail-Closed Fee Budget Check & Mempool Quota (`REQ-SA-FEE-002`)

Before mempool admission and prior to running cryptographic PQ verification in `TriggerType.Verification`, nodes MUST:

1. Run O(1) structural and SHA-256 commitment filtering in state-independent checks (`witness.ScriptHash == signer.Account`, 39-byte `VerificationScript` structure, 3-item minimal push `InvocationScript`, exact `pk`/`sig` lengths, and `SHA256(U8(schemeId) || pk) == C32`) without executing expensive PQ math prior to GAS balance checks.
2. Verify that the remaining verification fee budget `R` covers the sum of the applicable witness costs. For one ordinary unified witness, use the following contribution under `MaxVerificationGas = 150,000,000` datoshi (`1.5 GAS`):

```text
R = min(tx.NetworkFee - tx.Size * FeePerByte - attributeFees, 150_000_000)
costA = ceil((verificationCpuUnits * 1000 + opcodeFemtoUnits(schemeId)) * ExecPicoFeeFactor / 10000000)
Require: R >= sum(witnessCosts)
```

This formula uses the Huyao opcode schedule and the Faun pico fee factor. Use the network’s applicable fee schedule at the parent height for earlier forks. Exact opcode-inclusive ceiling division is mandatory (`opcodeFemtoUnits(schemeId)` = `7,242` for `schemeId` in `1..16` [`PUSHn` `2,187` + `3 * PUSHDATA` `5,055`], `7,853` for `17..127` [`PUSHINT8` `2,798` + `5,055`], and `7,900` for `128..255` [`PUSHINT16` `2,845` + `5,055`]; e.g., at `F=300,000`: `01`/`02` `32,768` CPU = `983,258` datoshi; `04` `262,144` CPU = `7,864,538` datoshi at `F=300,000` and `7,864,564` datoshi at `F=300,001`; `03`/`06`/`07` `524,288` CPU = `15,728,858` datoshi).

3. As local mempool policy, enforce a per-`signer.Account` verified PQ/proxy concurrency quota (`16` pooled transactions per signer, discounting replaced `Conflicts` transactions and never blacklisting accounts on unauthenticated invalid signatures) to bound repeated validation work. This quota does not change block validity.

#### 4.3 Activation Height & Node Custody Boundary (`REQ-SA-ACT-001`, `REQ-SA-ACT-002`)

- **Three-Layer Decoupled Activation (`REQ-SA-ACT-001`):** Layer 0 (`HF_PostQuantum`) initializes the extensible signature scheme registry and verifier tables; Track A (`ProtocolSettings.PostQuantumWitnessHeight >= HF_PostQuantum`) activates `System.Crypto.CheckSigGeneric` and the 39-byte unified script independently of Track B. When SmartAccount is enabled, its effective height is `H_SA = SmartAccountActivationHeight ?? HF_PostQuantum` and MUST be at least `HF_PostQuantum`. Omitting `PostQuantumWitnessHeight` disables Track A unified witnesses (including 102-byte ECDSA unified witnesses); at `h < PostQuantumWitnessHeight`, nodes MUST reject `CheckSigGeneric`.
- **On-chain discovery alignment:** When `SmartAccount` is deployed alongside Layer 0, `SmartAccount.getProtocolInfo()` exposes `[protocolVersion, networkMagic, genesisHash, core20, profileDigest, activationHeight, pqWitnessHeight, schemeStatuses, storagePrice, baseCpuUnits]`. On a standalone Track A network the singleton may be absent. Clients MUST obtain the Track A schedule from independently verified network settings in that case.
- **Stateless node boundary:** Consensus nodes act purely as verifiers under this specification and MUST NOT store post-quantum user private keys or embed PQ seeds into node-managed NEP-2 files (wallet key storage is specified in `nep-pq-keystore`).
- **Validator consensus out of scope (`REQ-SA-ACT-002`):** dBFT `ExtensiblePayload` (`1,024` B) remains unmodified and is tracked separately.

### Address changes and wallet choice (informative)

An ordinary account commits to the scheme and public key. Restoring that same credential on another device reproduces the address. Replacing the credential creates a different script and address. Asset migration requires an authorized transfer and updated payment instructions. A user who needs to retain one address across key changes can start with the [SmartAccount proxy](https://github.com/neo-project/proposals/issues/256) on a network that enables it. An ordinary address cannot acquire that proxy script in place.

For the same ML-DSA-65 public key, a native witness carries the scheme, key and signature in a 5,268-byte invocation. An initialized single-key SmartAccount using ML-DSA-65 carries a 3,313-byte invocation under its own 60-byte proxy. These figures exclude the verification script and both VarBytes length prefixes. The two addresses use different signing domains and account rules. Wallets select the witness by the signer's script and live authority, never by the algorithm name alone.

## Rationale

The network ceiling accommodates a 66,680-byte invocation for the reserved UOV encoding. This sizing example grants no activation rights. Wallets and devices can impose lower local limits and report an unsupported request. A validator applies the network rules even if its local wallet could not construct that witness. The 102,400-byte transaction limit and the aggregate verification budget still apply.

Keeping `VerificationScript` to `0C 20 || SHA256(U8(schemeId) || publicKey) || 41 || 2D 9C 41 32` consumes only 39 bytes (`985` B below `verificationScriptMaxBytes`), preserves single-script address uniformity across ECDSA and post-quantum schemes, unifies `keyHash` identity with Track B and wallet custody metadata, and decouples ordinary stateless accounts from on-chain registration state or `SmartAccount` deployment. Binding `U8(schemeId)` inside both `C` and `Dnative` plus exact length tables eliminates cross-scheme substitution attacks cleanly.

Allocating `67,072` B (`65.5` KiB) for `witnessInvocationMaxBytes` accommodates the `66,680` B native invocation of `UOV-Is-pkc-OV16-160-64` (`03`) with `392` B to spare while `04` (`ML-DSA-65-pure`, `5,268` B) and reserved cross-family hedge `07` (`SLH-DSA-SHA2-128s-pure`, `7,894` B) remain far below the ceiling. Deferring `03`, `06`, and `07` in `Reserved (0)` behind four explicit review deliverables prevents activating unpinned native verifier dependencies before multi-implementation KATs and timing bounds are complete.

## Backwards Compatibility

This specification is consensus-affecting and requires a coordinated hardfork setting `HF_PostQuantum` and `PostQuantumWitnessHeight >= HF_PostQuantum` (independent of `SmartAccountEnabled` / `SmartAccountActivationHeight`). Below `PostQuantumWitnessHeight` (or when omitted), `System.Crypto.CheckSigGeneric` is invalid and existing witness rules apply unchanged.

Existing classic accounts (`System.Crypto.CheckSig`, `System.Crypto.CheckMultisig`, and arbitrary scripts) remain valid without modification and MUST NOT migrate in-place onto the old address. Classic keys (`01`/`02`) retain their existing witness scripts and MAY optionally adopt 39-byte unified witnesses after `PostQuantumWitnessHeight`. Because Track A addresses commit strictly to `keyHash = SHA256(U8(schemeId) || publicKey)`, key rotation under a stable address requires `SmartAccount` (`nep-smartaccount`) and moving assets via atomic migration scripts.

## Test Cases

All golden vectors below are generated deterministically by `protocol/gen_vectors.py` and recorded in `protocol/vectors.json`.

### TC-1: Profile Fingerprint and Interop ID

- `profile.json` RFC 8785 JCS length: `1,627` B (raw SHA-256 `93bbadf442349fba8f5de0faa8f0730759b573b2aaa75cf22644906c4f3bf132`)
- `profileDigest`: `66d442ce4b7a4ed554b69515413a15adbdc30da6840215094b4bc864777e36d6`
- `SHA256("System.Crypto.CheckSigGeneric")[0:4]`: `2d9c4132`

### TC-2: Fixed 39-Byte `VerificationScript` and Unified Address (Scheme `04` Fixture)

Using the pinned synthetic 1,952-byte `ML-DSA-65-pure` (`04`) fixture key (`04 || 01..1f || aa*1920`) from `protocol/vectors.json`:

- `nativeUnifiedCommitmentCHex` (`SHA256(U8(0x04) || pk)`): `304ff3eefb36ed085b8f785dca5dc3afd7fcfe2cc80f7b1bbe2dfd4ccb7c5690`
- `nativeUnifiedVerifScriptHex` (`39` B): `0c20304ff3eefb36ed085b8f785dca5dc3afd7fcfe2cc80f7b1bbe2dfd4ccb7c5690412d9c4132`
- `nativeUnifiedAddressWireHex` (`20` B wire): `dc7ee1de86d78dd92a027e12e8653d97e64b0c65` (display `0x650c4be6973d65e8127e022ad98dd786dee17edc`, Base58Check `Ng1qqttnacsrrihgAQ1ZUNETZDcGUATtLK`)

### TC-3: `Dnative` Preimage and Digest Separation

Inputs: `networkMagicMainnet = 860833102` (`4e454f33`), `txHashWireHex = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`.

| Scheme | 37-Byte `Dnative` Preimage (hex) | `Dnative` Digest (hex) |
|---:|---|---|
| `01` | `4e454f33000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f01` | `1c591a3a3a7fb294e26ac3004acf55bb41c0bfc4524483bbb3cf99c4cbc26dd8` |
| `02` | `4e454f33000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f02` | `8ba310b760e138325806d5794dacc4944f999453e8b411e0c040b587fd949933` |
| `03` | `4e454f33000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f03` | `15fb7b2ff04c1535af81fbe4523cf38af391ac80e58dc48e71fdb6cd86378f37` |
| `04` | `4e454f33000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f04` | `86df9afbf6324756d84b457c1d1d48156694b8d4206361b76e1229abac2cc708` |
| `06` | `4e454f33000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f06` | `8980302a7851b99641d374031133390093aa546233170802023862404aed2ec7` |
| `07` | `4e454f33000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f07` | `e7df26475d9b894f252ecb332026ff956cb22af8af55fad8a85cdfa49fda3c01` |

Testnet fixture (`894710606`, `07`) yields `dcc65c8264baf597a7f38deb4f4fb35aa2050e81b13e856896e79654701cac00`; classic 36-byte N3 mainnet digest yields `553de66b69c995af9b09b91c5a9aaf8a5190cb6e4fba3dad3fef90765375a0f3`, distinct from all `Dnative` digests.

### TC-4: `InvocationScript` Layout, Real ML-DSA-65 Signing, and Fee Arithmetic

| ID | `pk` Header | `sig` Header | Inv (B) | CPU Units | Verification fee @ `F=300000` | Verification fee @ `F=300001` |
|---:|---|---|---:|---:|---:|---:|
| `01` | `0c21` | `0c40` | `102` | `32,768` | `983,258` | `983,261` |
| `02` | `0c21` | `0c40` | `102` | `32,768` | `983,258` | `983,261` |
| `03` | `0e10040100` | `0c60` | `66,680` | `524,288` | `15,728,858` | `15,728,910` |
| `04` | `0da007` | `0ded0c` | `5,268` | `262,144` | `7,864,538` | `7,864,564` |
| `06` | `0d8103` | `0d9a02` | `1,570` | `524,288` | `15,728,858` | `15,728,910` |
| `07` | `0c20` | `0db01e` | `7,894` | `524,288` | `15,728,858` | `15,728,910` |

- Real ML-DSA-65 Track A Invocation (`5,268` B = `14 || 0da007 || pk || 0ded0c || sig`, derived from the [Post-Quantum Wallet Key Derivation](https://github.com/neo-project/proposals/issues/258) fixture `xi(04, 0, 0)`, signed over test-magic `168496141` `Dnative` `3c71b5377b3c64328759bf0329cf38e24816cfa1caa969276333a653b69712e9`): `SHA256(pk) = 5ae25477e0a9fcae12f3785c58298a26678961d7ca3cc5f5e9633b90c51e3c61`, `keyHash = 67b8303b3b2d6d36a3a7a7d3ab39c4e35e575b1432d841a4990fb9f84f773fc7`, `SHA256(sig) = 56666c9bf4455ac0b115c168bf5eb60100804dafd3ca012493a839552f4c0a8e`, `SHA256(Invocation) = 5a34ae6a7ec60e8a450c4e4bc4bbd289d8f39a6bf636b15f8458def1152c29e8`, yielding wire script hash `8e6d8395be025ccd85ccb2a83f73c6b0f3a06c82` and Base58Check address `NYu4LAN2eQexnjDUbVqMYLizhdqJjLhNt6`.
- The TC-4 rows for reserved schemes describe encoding sizes and cost calculations only. A conforming client cannot submit them until activation.

### TC-5: Rejection and Fail-Stop Cases

1. Non-minimal push (`0d 21 00` for 33 B key, or `0e a0 07 00 00` for 1,952 B key) MUST fail verification.
2. Item count `!= 3` or any trailing push item MUST fail verification.
3. Public key or signature differing by 1 byte from scheme table MUST fail verification.
4. `Reserved` (`03`, `06`, `07`), permanently reserved (`05`), or out-of-range (`00`, `>= 08`) scheme IDs MUST be rejected.
5. Transactions at `h < PostQuantumWitnessHeight` (or when `PostQuantumWitnessHeight` is omitted) invoking `CheckSigGeneric` MUST fail.
6. Transactions with fee budget `R < ceil((verificationCpuUnits * 1000 + 7242) * ExecPicoFeeFactor / 10000000)` MUST be rejected before verifier execution.
7. Node startup with missing or `WireSizes`/`SigningSizes`-mismatched verifier library for any `Active`/`Retiring` scheme MUST fail-stop immediately.

## Implementations

This draft makes no deployment claim. Reference consensus specification, profile parameters, native C# overlay, tests, and deterministic vector generators are identified by local paths in `neo-os-aa` (`protocol/NEO_SmartAccount_Protocol.md`, `protocol/profile.json`, `protocol/vectors.json`, `protocol/gen_vectors.py`, `contracts/native/Runtime/`).
