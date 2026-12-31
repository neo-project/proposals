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

This proposal specifies the post-quantum signature verification methods activated in Neo N3 `CryptoLib` at `HF_Iara`, their exact public-key and signature encodings, consensus validation rules, verification costs, `HF_Iara` resource limits, and the managed off-chain signing API in `Neo.Cryptography.PostQuantum`. It also defines canonical lowercase algorithm identifiers for off-chain wallet, keystore, key-derivation, and hardware-signer interoperability.

## Motivation

Classical ECDSA signatures on Neo N3 (`secp256r1` and `secp256k1`) are vulnerable to future cryptographically relevant quantum computers. Adding post-quantum verification directly to `CryptoLib` lets standard verification scripts, deployed contracts, and SmartAccount controllers verify post-quantum signatures without native platform binaries or a separate on-chain algorithm registry.

The three algorithms offer complementary security assumptions and size-versus-cost profiles:

- **Falcon-padded-1024** (lattice): compact `1,793`-byte public keys and `1,280`-byte signatures that fit directly inside `HF_Iara` `2,048`-byte witness scripts and invocations.
- **UOV-Is-pkc** (multivariate quadratic): tiny `96`-byte signatures and cheap verification with a `66,576`-byte compressed public key stored on-chain inside the `98,304`-byte `HF_Iara` storage limit (for example in a deployed contract or SmartAccount controller).
- **SQIsign-I** (isogeny): smallest keys (`83` bytes) and signatures (`200` bytes) among the three, at higher verification CPU cost (`64×` ECDSA).

Related drafts pending NEP numbering: [SmartAccount Verification Script](https://github.com/neo-project/proposals/issues/256) and [SmartAccount Native Account Protocol](https://github.com/neo-project/proposals/issues/247).

## Specification

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in RFC 2119.

### 1. Activation and `CryptoLib` Interface (`HF_Iara`)

Post-quantum verification activates in `CryptoLib` at `Hardfork.HF_Iara`. There is no separate on-chain numeric algorithm registry and no separate post-quantum hardfork.

- Contract display hash: `0x726cb6e0cd8628a1350a611384688911ab75f51b`
- Wire-order hash: `1bf575ab1189688413610a35a12886cde0b66c72`
- Maximum message length (`MaxPostQuantumMessageBytes`): `4,096` bytes

| `CryptoLib` Method | Parameters | Return | CPU Fee | Relative to ECDSA |
|---|---|---|---:|---:|
| `verifyWithFalconPadded1024` | `(message, pubkey, signature)` | `Boolean` | `32,768` (`1 << 15`) | `1×` |
| `verifyWithUovIsPkc` | `(message, pubkey, signature)` | `Boolean` | `32,768` (`1 << 15`) | `1×` |
| `verifyWithSQIsignI` | `(message, pubkey, signature)` | `Boolean` | `2,097,152` (`1 << 21`) | `64×` |

All three arguments have type `ByteString` (represented in Neo N3 ABI as `ByteArray`). Callers pass the exact message bytes with no additional framing or pre-hashing. Each method MUST return `false` (without faulting) when `message.Length > 4096`, when `pubkey` or `signature` has the wrong length or invalid encoding, or when verification fails.

At the default execution fee factor (`30`), `32,768` CPU units cost `983,040` datoshi (`0.00983040 GAS`) and `2,097,152` CPU units cost `62,914,560` datoshi (`0.62914560 GAS`) before VM invocation overhead. Because the fee is fixed regardless of message length, the `4,096`-byte consensus cap bounds per-call hashing cost identically across all nodes.

### 2. Wire Encodings and Consensus Validation Rules

| Algorithm | Off-chain ID | Public Key (B) | Signature (B) | Encoding Summary |
|---|---|---:|---:|---|
| Falcon-padded-1024 | `falcon-padded-1024` | `1,793` | `1,280` | `0x0a` prefix + 1,024 14-bit coeffs `< 12289`; `0x3a` + 40 B nonce + compressed poly + canonical zero padding |
| UOV-Is-pkc | `uov-is-pkc` | `66,576` | `96` | `OV(16,160,64)` compressed public map (16 B `pkSeed` + 2,080 × 32 B stored terms); 80 B solution + 16 B salt |
| SQIsign-I (`p324_3`) | `sqisign-i` | `83` | `200` | 82 B curve + 1 B direct hint; 82 B aux curve + 100 B response matrix + 16 B challenge + 2 B direct hints |

#### 2.1 Falcon-padded-1024

- **Public key (`1,793` bytes):** Byte `0` MUST equal `0x0a`. The remaining `1,792` bytes pack 1,024 unsigned 14-bit coefficients (MSB first, 256 × 7-byte groups). Every coefficient `c` MUST satisfy `c < 12289` (`(((c + 4095) & 0x4000) == 0)`), rejected before allocating NTT buffers.
- **Signature (`1,280` bytes):** Byte `0` MUST equal `0x3a`, followed by a 40-byte nonce, the compressed signature coefficients, and canonical trailing zero padding to exactly `1,280` bytes. After stripping trailing `0x00` bytes (`TrimEnd(0)`), the compressed length MUST be at least `1 + 40 + 1024 * 9 / 8 = 1,193` bytes. Because every Falcon coefficient encoding terminates with a `1` bit, the last byte before zero padding is nonzero.

#### 2.2 UOV-Is-pkc

- **Parameters:** `OV(16,160,64)` with `v = 96`, `o = 64`, `n = 160`, vector length `32` bytes (`o / 2`).
- **Public key (`66,576` bytes):** `16`-byte AES `pkSeed` followed by `2,080` (`o * (o + 1) / 2`) stored `32`-byte quadratic terms. The remaining `10,800` generated terms (`v * (v + 1) / 2 + v * o`) are deterministically expanded from `pkSeed` using AES during verification.
- **Signature (`96` bytes):** `80`-byte solution vector (`160` GF(16) nibbles) followed by a `16`-byte salt.

#### 2.3 SQIsign-I (`p324_3`)

- **Consensus direct-hint rule:** Neo N3 restricts SQIsign-I to direct basis hints only. Hints `0` and `1` (resolved by fallback in the official reference specification) MUST be rejected before any arithmetic:
  ```text
  if (pubkey[82] < 2 || signature[198] < 2 || signature[199] < 2) return false;
  ```
- **Non-unique signature encoding:** SQIsign-I signature bytes are **not** canonical/unique. Bit `196` of response matrix entry `0` (byte `82 + 24`, mask `0x10`) and bit `197` of matrix entries `1` through `3` (bytes `82 + 25*k + 24`, mask `0x20`, for `k = 1, 2, 3`) do not affect the verified commitment. Every valid signature therefore has **16** distinct byte encodings that all verify identically. Contracts and off-chain indexers **MUST NOT** use raw SQIsign-I signature bytes for replay protection or deduplication; key on the signed message or transaction hash instead.
- **Transcript:** Uses `SHAKE256("SQI" || pubkey || encodedCommitmentA || message, 16)` where `encodedCommitmentA` encodes the little-endian Montgomery `A` coefficient modulo `p = 3 * 2^324 - 1`.

### 3. Canonical Off-Chain Algorithm Identifiers

Off-chain formats (`neo-pq-keystore`, `nep-pq-wallet`, `nep-pq-key-derivation`, and hardware signer capabilities) MUST identify algorithms with the following exact lowercase ASCII strings:

- Post-quantum: `"falcon-padded-1024"`, `"uov-is-pkc"`, `"sqisign-i"`
- Classical: `"secp256r1"`, `"secp256k1"`, `"ed25519"`

Implementations MUST reject unknown strings, uppercase variants, and numeric legacy identifiers when parsing v1 off-chain records. Implementations MUST NOT silently fall back from a post-quantum algorithm to a classical algorithm.

### 4. `HF_Iara` Protocol Resource Limits

`HF_Iara` raises the witness script limits for transactions, block headers, and extensible payloads. There is no SmartAccount-specific witness ceiling exception.

| Parameter | Pre-Iara Legacy | `HF_Iara` |
|---|---:|---:|
| `Witness.MaxInvocationScript` | `1,024` B | `2,048` B |
| `Witness.MaxVerificationScript` | `1,024` B | `2,048` B |
| `ApplicationEngine` storage value ceiling | `65,535` B | `98,304` B (`96 KiB`) |
| `Transaction.MaxTransactionSize` (entire serialized transaction) | `102,400` B | `102,400` B |
| `Transaction.Script` | `65,535` B | Limited by the remaining space in the transaction |
| `Helper.MaxVerificationGas` (shared across all witnesses) | `150,000,000` datoshi (`1.5 GAS`) | `150,000,000` datoshi (`1.5 GAS`) |

Integration patterns:

- **Direct verification script (`<= 2,048` B):** Both `falcon-padded-1024` (`1,793` B public key, `1,280` B signature) and `sqisign-i` (`83` B public key, `200` B signature) fit directly in standard transaction witnesses.
- **On-chain public key (`> 2,048` B):** `uov-is-pkc` (`66,576` B public key) exceeds `Witness.MaxVerificationScript` and MUST be stored on-chain—either in a deployed contract with an empty `VerificationScript`, or as a `SmartAccount` controller script (`createAccount` in `Transaction.Script`). Subsequent witnesses carry only the `96`-byte signature (`98` B push with `PUSHDATA1`).
- **Verification gas cap:** At the default execution fee factor (`30`), two `verifyWithSQIsignI` calls (`1.258 GAS`) fit inside the `1.5 GAS` witness verification budget; a third call exceeds it.

### 5. Managed Off-Chain Signing API (`Neo.Cryptography.PostQuantum`)

`Neo.Cryptography.PostQuantum` exposes the same four static methods on `FalconPadded1024`, `UovIsPkc`, and `SqiSignI` in fully managed .NET 10 code:

```text
GenerateKeyPair() -> (byte[] PublicKey, byte[] PrivateKey)
GetPublicKey(ReadOnlySpan<byte> privateKey) -> byte[]
Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> privateKey) -> byte[]
Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature) -> bool
```

| Algorithm | Off-Chain Private Key Representation |
|---|---|
| `falcon-padded-1024` | Bouncy Castle unencrypted Falcon-1024 PKCS#8 DER (`f`: 640 B, `g`: 640 B, `F`: 1,024 B, embedded 1,792 B public key) |
| `uov-is-pkc` | `348,704`-byte expanded `OV(16,160,64)` secret key (32 B seed, 3,072 B oil space, `P1` and `S` coefficients) |
| `sqisign-i` | `270`-byte `p324_3` secret key (starts with the 83 B public key) |

The `4,096`-byte message cap applies only to `CryptoLib`, not to the off-chain `Verify` and `Sign` methods. `SqiSignI.GenerateKeyPair` and `SqiSignI.Sign` are marked experimental (`NEOEXP001`) because constant-time execution and side-channel resistance have not been established; this does not apply to verification. `SqiSignI.Sign` validates Neo's direct-hint rule before returning.

## Rationale

Exposing verification directly through `CryptoLib` keeps Neo N3's consensus surface small, reuses existing witness verification paths (`CheckWitness`, `Helper.VerifyWitness`, and `SmartAccount`), and lets accounts adopt single-key, multisig, or hybrid post-quantum policies in NeoVM bytecode. Raising the witness script limits to `2,048` bytes and the storage value limit to `96 KiB` while lifting the separate `Transaction.Script` limit lets a `uov-is-pkc` public key fit within the existing `100 KiB` transaction limit.

## Backwards Compatibility

Pre-`HF_Iara` blocks retain `1,024`-byte witness script limits, `65,535`-byte limits on storage values and `Transaction.Script`, and unchanged `CryptoLib` method offsets. Existing `secp256r1`, `secp256k1`, and `ed25519` verification methods, `CheckSig`, `CheckMultisig`, and validator consensus signatures are unaffected.

## Test Cases

### TC-1: `post-quantum.json` Verification Vectors

Verified directly against `Neo.Cryptography.PostQuantum` (in `neo-project/neo` `tests/Neo.UnitTests/SmartContract/Native/TestFile/post-quantum.json`):

| Method | Source | Message (32 B hex) | `SHA256(pubkey)` | `SHA256(signature)` |
|---|---|---|---|---|
| `verifyWithFalconPadded1024` | PQClean Falcon-padded-1024 | `1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100` | `877e2e671339b65ddb26710b25aea66f0b5a6a28afe68e7f09e5204dc378a51d` | `efe238b53a41480e186e8965979655f219e953c409180304548d062095fcc41f` |
| `verifyWithUovIsPkc` | `uov-is-pkc` `3e88bb7`, zero seed/salt | `6f1effc50da686de4d2eb5bfcd5b0231399f485f8582700af0e248b7ae75ea5f` | `e68c1be8e3927345c3e29115e0247ff7c844af1f44274869cc8cf60472f1f0ea` | `5d4e0fa6573a484e5fe074fd806fcb0362084f7dd7e7b9a2cea4aa78c8e52a52` |
| `verifyWithSQIsignI` | SQIsign `p324_3` `6d01770` | `6f1effc50da686de4d2eb5bfcd5b0231399f485f8582700af0e248b7ae75ea5f` | `fcce572cb16600f1edfa9535a42a90bb8b48a8bf8a003f89206fe9c490d863b0` | `e9b5fdac130f6826b271ccd0aac9d33eb120f347606205d2cea00a9aa52c5f8e` |

The `verifyWithFalconPadded1024` signature above trims trailing zero bytes to `1,269` bytes (`>= 1,193`).

### TC-2: Boundary, Direct-Hint, and Non-Uniqueness Checks

From `post-quantum-boundary.json` (messages `message[i] = i mod 256` of lengths `4,096` and `4,097`):

| Algorithm | `SHA256(pubkey)` | `SHA256(sig @ 4096 B)` | `SHA256(sig @ 4097 B)` |
|---|---|---|---|
| `uov-is-pkc` | `cfc677fb0ca06aeecc7efbf67637b6eb2a1941d205919528daedd1ef27508b5a` | `f2f9b4fe68df0d5d477bf7a8a0abf81d7c0a053ae12da85c53f348374316dc97` | `9f944539637ee909d9a7539a9795dc721b94bd560d73d75923d854a089d68b54` |
| `sqisign-i` | `6f305dcfb417fb54e7471ef7a71f66dfc9dd1791b8106d625e58005633452cd0` | `42902ee173dd8c4b007dfa7c87c48583af91b423010fecb6b33b585c6f27e3bd` | `b37a336a771cf90148c5c219ee0e29ba09f2538c9a85bd20e66ed4700f403eb4` |

- Off-chain `Verify` accepts both `4,096` and `4,097` bytes; `CryptoLib` MUST accept `4,096` bytes and return `false` for `4,097` bytes.
- Flipping `pubkey[82]`, `signature[198]`, or `signature[199]` to `0` or `1` on SQIsign-I MUST return `false`.
- Toggling any combination of bit `196` of matrix entry `0` (byte `106`, `0x10`) and bit `197` of matrix entries `1..3` (bytes `131`, `156`, `181`, `0x20`) produces `16` distinct signatures that all return `true`.
- Altering `pubkey[0] != 0x0a`, setting any Falcon 14-bit coefficient `>= 12289`, altering `signature[0] != 0x3a`, or truncating/replacing trailing zero padding with non-zero bytes MUST return `false`.

### TC-3: `HF_Iara` Sizing Matrix (Single-Key `SmartAccount` Proxy)

| Algorithm | Signature Push (`InvocationScript`) | Serialized Witness (60 B proxy) | Controller Script (B) | `createAccount` Script (B) |
|---|---:|---:|---:|---:|
| `secp256r1` | `66` B (`0C 40`) | `128` B | `105` | `152` |
| `sqisign-i` | `202` B (`0C C8`) | `264` B | `155` | `202` |
| `falcon-padded-1024` | `1,283` B (`0D 00 05`) | `1,347` B | `1,874` | `1,922` |
| `uov-is-pkc` | `98` B (`0C 60`) | `160` B | `66,651` | `66,701` |

All four rows satisfy `Witness.MaxInvocationScript = 2,048` B, `MaxStorageValueSizeFromIara = 98,304` B, and `Transaction.MaxTransactionSize = 102,400` B.

## Implementations

Implemented and merged in `neo-project/neo`:

- [PR #4929](https://github.com/neo-project/neo/pull/4929): Managed `Neo.Cryptography.PostQuantum` verifiers and `HF_Iara` `CryptoLib` methods (`verifyWithFalconPadded1024`, `verifyWithUovIsPkc`, `verifyWithSQIsignI`).
- [PR #4950](https://github.com/neo-project/neo/pull/4950): `HF_Iara` witness script (`2,048` B) and storage value (`98,304` B) limits and removal of the separate `65,535`-byte cap on `Transaction.Script`.
- [PR #5015](https://github.com/neo-project/neo/pull/5015): Off-chain managed signing API (`FalconPadded1024`, `UovIsPkc`, `SqiSignI`).
