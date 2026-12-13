```text
NEP: <to be assigned>
Title: Post-Quantum Signature Algorithms for Neo N3
Author: Jimmy Liao
Discussions-To: https://github.com/neo-project/proposals/issues/246
Status: Draft
Type: Standard
Created: 2026-12-11
```

## Abstract

This proposal specifies the signature registry used by Neo N3 SmartAccount, including public-key encodings, signature validation, verification costs and the lifecycle of a scheme. It applies to classical and post-quantum algorithms. A scheme identifies a cryptographic verifier. The account verification script, identity and authorization policy belong to the companion SmartAccount specifications.

The registry starts at `HF_PostQuantum`. With the service enabled, `H_SA = SmartAccountActivationHeight ?? HF_PostQuantum`. An explicit account height MUST be at or above the registry height. A network may enable the registry without deploying the service. A client on such a network MUST report account creation and payment as unavailable.

## Motivation

Neo N3 derives standard single-signature account addresses (`UInt160`) from the hash of a `VerificationScript` that embeds a 33-byte compressed `secp256r1` key and invokes `System.Crypto.CheckSig`. Extending that pattern naively with one script template and one syscall per post-quantum scheme fragments address derivation across signature algorithms, complicates script recognition, and locks every ordinary address to one specific verification opcode.

A wallet may need to replace a signature algorithm without asking every counterparty to update a receiving address. An account stores the current authority separately from its permanent script. A single registry keeps the algorithm details identical across payment, threshold approval, recovery and delegated signing.

Related drafts pending NEP numbering: [SmartAccount verification script](https://github.com/neo-project/proposals/issues/256) and [SmartAccount](https://github.com/neo-project/proposals/issues/247).

## Specification

This specification owns scheme IDs, canonical key and signature formats, verifier selection and status transitions. The SmartAccount specification owns the four digest domains.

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

| ID | Name & Cryptographic Convention | Family | `pk` / `sig` (B) | `verificationCpuUnits` | Opening Inv (B) | Baseline status (`HF_PostQuantum`) |
|---:|---|---|---:|---:|---:|---|
| `01` | `secp256r1-SHA256-prehashed` (SEC1 compressed point; fixed 64 B `r \|\| s`, non-DER, canonical low-S `1 <= s <= n/2`; prehashed verify over digest) | ECDSA | 33 / 64 | 32,768 | 101 | `1` (Active) |
| `02` | `secp256k1-SHA256-prehashed` (SEC1 compressed point; fixed 64 B `r \|\| s`, non-DER, canonical low-S `1 <= s <= n/2`; prehashed verify over digest) | ECDSA | 33 / 64 | 32,768 | 101 | `1` (Active) |
| `03` | `UOV-Is-pkc-OV16-160-64` (compressed public key; pure verify over digest) | MQ | 66,576 / 96 | 524,288 | 66,679 | `0` (Reserved) |
| `04` | `ML-DSA-65-pure` (NIST FIPS 204, pure mode, empty context `""`; not HashML-DSA) | Lattice | 1,952 / 3,309 | 262,144 | 5,266 | `1` (Active; default PQC) |
| `05` | `FN-DSA-512-reserved` (permanently unassignable slot) | Lattice | — | — | — | `0` (Reserved permanently) |
| `06` | `Falcon-padded-512` (detached fixed padded form) | Lattice | 897 / 666 | 524,288 | 1,568 | `0` (Reserved) |
| `07` | `SLH-DSA-SHA2-128s-pure` (NIST FIPS 205 SHA-256 pure mode; cross-family hedge) | Hash | 32 / 7,856 | 524,288 | 7,893 | `0` (Reserved) |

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

The network maps `introduced`, `activation`, `retiring` and `retired` to inclusive block heights. The first two may coincide. Each later transition MUST follow its predecessor strictly. A plan may omit a suffix of these stages. Invalid ordering or missing prior stages MUST be rejected. Baseline identifiers 01 through 07 appear at HF_PostQuantum. A future identifier defaults to its activation fork unless a separate introduction is specified. A future reservation without activation requires an explicit introduction.

Before introduction, individual lookup returns Null and status lists omit the row. A visible reservation reports 0, an active row 1 and a retiring row 2. From complete retirement the row remains visible with status 0. Never reuse an identifier. Historical queries and block validation MUST evaluate the appropriate historical height. A locally known encoding or a successful size check cannot establish permission to use a scheme. These discovery rules apply whenever the service is available.

A descriptor alone suffices only if existing encodings, independent verification and resource limits can carry the scheme. Before activation, exercise registration, account opening, payment, rotation in and out, recovery, combined witness budgets and historical verification. Specify any extra encoding or state rules separately.

#### 2.2 Fail-Stop Startup Self-Check (`REQ-SA-SCHEME-004`)

At node startup—before joining consensus or evaluating mempool/block witnesses—the node MUST verify native verifier library availability, binary artifact integrity, and exact `WireSizes` / `SigningSizes` parity for every scheme whose status is `Active (1)` or `Retiring (2)` at any configured network height. Missing libraries, artifact hash mismatches, or size mismatches MUST halt startup immediately (`fail-stop`); nodes MUST NOT mask broken verifiers behind `false` return values or per-transaction runtime exceptions (`REQ-SA-SCHEME-004`).

### 3. Signature verification and key registration

Given a 32-byte digest, resolve the scheme by its unsigned one-byte ID. Reject unknown IDs, invalid lengths and unavailable schemes before calling the provider. Enforce the encoding rules in section 2. Pass the digest unchanged as the message for pure schemes. ECDSA verifies that digest directly. A failed verification MUST NOT trigger another algorithm.

`keyHash = SHA256(U8(schemeId) || publicKey)` binds a key to its scheme. A single-key opening commits to the first 20 bytes in wire order. At verification, the 0x01 proof supplies the algorithm and key. Application executes `bootstrapAccount` to persist the account and the key record. A wallet MUST check the execution result before treating the account as registered. For later 0x00 proofs, resolve the scheme and key from the registered authority. Recompute the transaction digest using the original account ID and live counters. Only an authorized transition changes authority. A key change MUST NOT change the account script.

For a threshold account resolve each selected member from the roster and apply the registry independently. Every selected signature MUST validate against its corresponding member. For delegated signing resolve the registered session key and check the session policy. See the SmartAccount specification for bit ordering, registration, policy and state transitions.

### 4. Resource limits

Nodes MUST apply the following byte limits to transaction witnesses and the complete transaction (`REQ-SA-FEE-002`).

| Field | Maximum | Scope |
|---|---:|---|
| InvocationScript | 1,024 B | Ordinary limit per witness, including before account activation |
| SmartAccount invocation | 67,072 B | Only an eligible proxy transaction witness as defined below |
| VerificationScript | 1,024 B | Per witness, including the 60 B proxy |
| Serialized transaction | 102,400 B | All transaction fields, witnesses and length prefixes combined |

For an invocation longer than 1,024 B, the candidate block MUST meet the account activation conditions and the service MUST be deployed in the committed parent state. The witness MUST use the exact [60 B proxy and single minimal push](https://github.com/neo-project/proposals/issues/256). Count the push opcode and its length field in the invocation size. Count the outer VarBytes prefix only in the serialized transaction. The extension does not apply to block headers or `ExtensiblePayload`.

All witnesses, including a fee sponsor's, share `MaxVerificationGas` of **150,000,000 datoshi** (1.5 GAS). Compute `remaining = NetworkFee - size * FeePerByte - attributeFees` using the full serialized size and applicable policy. Nodes MUST reject a negative remainder. Otherwise the total verification budget is `min(remaining, MaxVerificationGas)`. Each additional signer consumes part of that same budget.

Clients MUST price the complete transaction using live policy and simulate Application separately. The verification figures below exclude transaction byte fees, attribute fees and the `SystemFee` for execution and storage.

## Rationale

Assigning the ID to a precise encoding and verification procedure allows heterogeneous threshold rosters. Keeping the public key in a shared registration record avoids retransmitting a large key on every payment. A reserved slot permits testing codecs without allowing payments.

## Backwards Compatibility

Consensus activation requires coordinated settings. Existing CheckSig and CheckMultisig addresses, arbitrary contracts and validator signatures retain their rules. A traditional account must transfer assets to the new address if the user chooses SmartAccount. Historical verification uses the registry in effect at the original height.

## Test Cases

### TC-1: Registry profile

Canonicalize the JSON in section 1 using RFC 8785. Check its length and profile digest against the parameters in that section.

### TC-2: Scheme binding

For the 1,952-byte fixture `pk[i] = i mod 256` the hash of `04 || pk` is `fd27d2741a04ee6456703c21df2f05b0824b350847b7f7eb13973112ee84c503`. Replacing the ID changes the commitment. Scheme 01 MUST reject a key of that length.

### TC-3: Verifier conformance

Verify a pure ML-DSA-65 signature over the 32-byte `DsaTx` digest with empty context. Changing any digest byte MUST yield false. Reject noncanonical ECDSA encodings, a missing Active provider and transaction use of Reserved schemes. At activation minus one the service is unavailable. At activation and the following height resolve status from the corresponding snapshot.

### TC-4: Single-key cost and size vectors

For signature size S and public key size K, minimally push `2 + K + S` bytes at opening or `1 + S` bytes on a subsequent payment. Both use the same 60-byte verification script. The fixed 65,536 CPU units combine 32,768 for the contract call and 32,768 for the service. Under the Huyao opcode schedule use `ceil(((65536 + verificationCpuUnits) * 1000 + 17381) * F / 10000000)` datoshi for the single-key verification. Rows for reserved algorithms are sizing examples only.

| ID | Opening invocation (B) | Payment invocation (B) | F = 300,000 | F = 300,001 |
|---|---:|---:|---:|---:|
| `01` | `101` | `67` | `2,949,642` | `2,949,652` |
| `02` | `101` | `67` | `2,949,642` | `2,949,652` |
| `03` | `66,679` | `99` | `17,695,242` | `17,695,301` |
| `04` | `5,266` | `3,313` | `9,830,922` | `9,830,955` |
| `06` | `1,568` | `670` | `17,695,242` | `17,695,301` |
| `07` | `7,893` | `7,860` | `17,695,242` | `17,695,301` |

## Implementations

The reference overlay, SDK and vectors are maintained in the [implementation repository](https://github.com/r3e-network/neo-os-aa). This draft makes no deployment claim.
