```text
NEP: <to be assigned>
Title: Post-Quantum Hardware Signer Protocol
Author: Jimmy Liao
Discussions-To: https://github.com/neo-project/proposals/issues/250
Status: Draft
Type: Standard
Created: 2026-12-11
```

## Abstract

This proposal defines how a Neo N3 host wallet discovers which post-quantum signing algorithms and payload sizes a hardware signer supports, what structured fields the device displays for confirmation, how kilobyte-scale payloads are framed over constrained physical transports, and how device firmware is authenticated. It aligns with `HF_Iara` `CryptoLib` and the two-script `SmartAccount` model.

## Motivation

Post-quantum keys and signatures change hardware-wallet constraints across SRAM budgets, transport links, clear-signing screens, and bootloader trust anchors:

1. **Asymmetric payload sizes:** A `uov-is-pkc` signature is only `96` bytes, while its compressed public key is `66,576` bytes (`66,729` B `createAccount` script). A `falcon-padded-1024` signature is `1,280` bytes (`1,283` B push) and its public key is `1,793` bytes (`1,950` B `createAccount` script).
2. **Heterogeneous device capabilities:** Legacy devices support only classical ECDSA; mid-tier devices may support `falcon-padded-1024` and `sqisign-i` within `2,048`-byte witnesses while declining `66,576`-byte `uov-is-pkc` keys.
3. **High-stakes controller rotation:** Blind digest signing exposes users to silent `SmartAccount.updateVerificationScript` hijacks or malicious `createAccount` trailing transfers. Devices must reconstruct signing preimages internally and display parsed fields.
4. **Quantum-safe firmware updates:** Protecting funds with post-quantum keys while accepting ECDSA-only firmware updates leaves a bootloader downgrade gap.

## Specification

Related drafts pending NEP numbering: [Post-Quantum Signature Algorithms for Neo N3](https://github.com/neo-project/proposals/issues/246), [SmartAccount Verification Script](https://github.com/neo-project/proposals/issues/256), [SmartAccount Native Account Protocol](https://github.com/neo-project/proposals/issues/247), [Post-Quantum Wallet Key Derivation](https://github.com/neo-project/proposals/issues/258).

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in RFC 2119. This specification defines a host/device protocol with zero consensus changes.

### 1. Verifiable Device Capability Declaration

#### 1.1 Capability Object Schema

Every conforming signer MUST return a capability object authenticated via device attestation signature or mutually authenticated secure channel:

```json
{
  "algorithms": ["secp256r1", "secp256k1", "falcon-padded-1024", "sqisign-i"],
  "maxSignatureBytes": 1280,
  "maxWitnessInvocationBytes": 2048,
  "maxTxScriptBytes": 102400,
  "supportsStreamingHash": true,
  "firmwarePqVerified": true
}
```

#### 1.2 Fail-Closed Validation Rules

Host wallets MUST enforce all five checks before dispatching signing requests:

1. **Algorithm membership:** `algorithms` MUST be a non-empty subset of canonical lowercase identifiers (`"secp256r1"`, `"secp256k1"`, `"ed25519"`, `"falcon-padded-1024"`, `"uov-is-pkc"`, `"sqisign-i"`). Unknown strings or uppercase variants MUST be rejected.
2. **Self-consistency:** `maxSignatureBytes` MUST be large enough for every declared algorithm (`>= 1280` for `falcon-padded-1024`, `>= 200` for `sqisign-i`, `>= 96` for `uov-is-pkc`, `>= 64` for ECDSA). `maxWitnessInvocationBytes` MUST NOT exceed `Witness.MaxInvocationScript` (`2,048` B at `HF_Iara`), and `maxTxScriptBytes` MUST NOT exceed `Transaction.MaxTransactionSize` (`102,400` B).
3. **Unauthenticated downgrade floor:** An unauthenticated capability response MUST restrict the session to classical algorithms (`["secp256r1", "secp256k1"]`) with an explicit warning and MUST NOT authorize post-quantum signing.
4. **SQIsign-I readiness disclosure:** Because software `sqisign-i` signing is experimental (`NEOEXP001`, side-channel resistance not established), hardware signers advertising `"sqisign-i"` SHOULD disclose whether constant-time hardware countermeasures have been audited.
5. **Pre-flight refusal:** If a signature, invocation script, or transaction script exceeds the device's declared limit, the host MUST fail closed before transmission.

### 2. Trusted-Display Clear-Signing Contract

#### 2.1 No Blind Signing of Consensus Digests

Hardware signers MUST NOT sign caller-supplied raw 32-byte digests for transaction authorization. Hosts stream structured transaction inputs; devices reconstruct the signed message internally, display verified fields on a non-bypassable screen, and require physical confirmation before returning raw signature bytes (`64`, `96`, `200`, or `1,280` B).

Two signing message formats exist on Neo N3:

- **Standard / direct witness (`tx.GetSignData`):** `36` bytes (`LE32(networkMagic) || txHash32`).
- **`SmartAccount` controller (`SmartAccount.getSigningDigest()`):** `85`-byte preimage hashed with single SHA-256:
  ```text
  digest = SHA256("NeoSA/Tx" || 0x01 || LE32(networkMagic) || core20 || accountId20 || txHash32)
  ```

#### 2.2 Mandatory Displayed Fields

| Flow | Required Clear-Display Fields |
|---|---|
| Standard transaction | Network, signer address, `SystemFee` + `NetworkFee`, `ValidUntilBlock`, `txHash32`, parsed transfer summary (or `"Unparsed Script / Hash-Only Confirmation"` warning) |
| `SmartAccount.createAccount` | Network, `core20`, `accountId` / receiving address, `initialVerificationScript` hash, explicit warning if any trailing instructions follow the canonical `createAccount` prefix |
| `SmartAccount.updateVerificationScript` | Network, `core20`, `accountId` / receiving address, current `controllerScriptHash`, new `controllerScriptHash` (and parsed algorithm/threshold summary if recognized), prominent rotation warning |
| Off-chain dApp login | Network, `accountId`, live `controllerScriptHash`, sanitized UTF-8 `domain` (rejecting ASCII control and bidirectional-override characters), `nonce`, `expiryUnixSeconds` |

### 3. Chunked Transport Framing and Streaming Hashing

#### 3.1 Fixed 16-Byte Chunk Header

Every multi-frame message uses a 16-byte header:

```text
ASCII("SA") [0x53 0x41] || U32BE(sessionId) || U32BE(totalBytes)
|| U16BE(totalChunks) || U16BE(chunkIndex) || U16BE(chunkLen)
```

Usable payload capacities: `48` B (64 B USB HID report), `239` B (255 B ISO 7816 short APDU), `228` B (247 B BLE MTU / 244 B ATT), and `224` B (240 B animated QR frame).

| Payload | Total Bytes | USB HID (`48` B) | ISO 7816 APDU (`239` B) | BLE ATT (`228` B) | QR Frame (`224` B) |
|---|---:|---:|---:|---:|---:|
| `uov-is-pkc` signature | `96` | `2` | `1` | `1` | `1` |
| `sqisign-i` signature | `200` | `5` | `1` | `1` | `1` |
| `falcon-padded-1024` signature | `1,280` | `27` | `6` | `6` | `6` |
| `falcon-padded-1024` public key | `1,793` | `38` | `8` | `8` | `9` |
| `falcon-padded-1024` `createAccount` script | `1,950` | `41` | `9` | `9` | `9` |
| `uov-is-pkc` public key | `66,576` | `1,387` | `279` | `292` | `298` |
| `uov-is-pkc` `createAccount` script | `66,729` | `1,391` | `280` | `293` | `298` |

Memory-constrained signers SHOULD prioritize `falcon-padded-1024` and keep `uov-is-pkc` disabled until bounded-SRAM streaming key/signing support is verified.

#### 3.2 Reassembly Integrity

1. Chunk indices MUST run strictly sequentially `0 .. totalChunks - 1` with no gaps, duplicates, or trailing bytes.
2. On completion (buffered or streaming-hashed), the receiver MUST verify whole-message SHA-256 against the session manifest checksum and fail closed on mismatch, timeout, or sequence error.

### 4. Firmware Verification and Side-Channel Requirements

1. **Post-quantum firmware signatures:** Devices setting `firmwarePqVerified: true` MUST verify `SHA256(firmwareImage)` with a manufacturer-pinned post-quantum key (`falcon-padded-1024` recommended, or `uov-is-pkc` / hybrid co-signature). Accepting classical-only firmware updates after enabling PQ verification is forbidden.
2. **Anti-downgrade counter:** Bootloaders MUST enforce a strictly monotonic firmware version counter and reject rollbacks fail-closed.
3. **Side-channel resistance:** Key generation and signing SHOULD employ constant-time arithmetic, blinding/masking, and immediate zeroization of ephemeral secret buffers.

## Rationale

Separating device limits (`maxSignatureBytes`, `maxWitnessInvocationBytes`, `maxTxScriptBytes`), structured clear signing, chunked framing, and firmware verification into one transport-layer protocol keeps software keystore and consensus specifications independent of hardware form factors.

## Backwards Compatibility

Classical ECDSA hardware wallets continue working unchanged; hosts treat devices without authenticated PQ capability objects as `["secp256r1", "secp256k1"]`.

## Test Cases

### TC-1: Capability Matching and Rejection Matrix

Given `{"algorithms":["secp256r1","secp256k1","falcon-padded-1024","sqisign-i"],"maxSignatureBytes":1280,"maxWitnessInvocationBytes":2048,"maxTxScriptBytes":102400,"supportsStreamingHash":true,"firmwarePqVerified":true}`:

- Signing a `1,280`-byte `falcon-padded-1024` signature (`1,283`-byte push) or `200`-byte `sqisign-i` signature (`202`-byte push): **Accepted**.
- Requesting a `uov-is-pkc` signature (not listed in `algorithms`) or a `2,100`-byte invocation (`> 2,048` B): **Refused** pre-flight.
- Declaring `"falcon-padded-1024"` with `maxSignatureBytes: 1024`: **Rejected** as self-contradictory.
- Declaring an unknown or uppercase identifier such as `"FALCON-1024"`: **Rejected**.

### TC-2: `falcon-padded-1024` Firmware Verification KAT

Using the deterministic `falcon-padded-1024` KAT keypair (`SHA256(pk) = 2c433a3a7032e8e9fde0d2ab82d1b4d53698078a9c37f7877d12536943fb9adf`, `1,793` B):

- Synthetic firmware digest `SHA256("neo-pq-test/firmware-image-v1")`: `d01e4b8fe017a6a1f246a113a4f6660a5a5490d2b59eb93c39f4361547c798ad`
- Valid `1,280`-byte signature (`TrimEnd(0)` length `1,275` B): `SHA256(sig) = a06d523b285660a9b77fa5a3a95841d8b85094e8e4c875ccbaf8083c8108daf0`
- Flipping any bit in the digest or signature, supplying a classical-only signature when `firmwarePqVerified == true`, or supplying an older version counter MUST halt flashing/boot fail-closed.

### TC-3: Clear-Signing Preimage and Chunk Reassembly

1. Streaming the structured inputs for `SmartAccount.getSigningDigest()` (`network = 860833102`, `core20 = 8480150c393799ced53e53c5fa7e7d22f0c38d39`, `accountId = cf28274d86cfdd0b9557132623b58edebbc7f396`, `txHash32 = 00..1f`) MUST reconstruct the exact `85`-byte preimage and digest `a2f8b0f2036113bdbdae264bf5634c1e8f28b5bce6ac7ead92e21e2a89de30c3`.
2. Returning a `1,280`-byte `falcon-padded-1024` signature over ISO 7816 short APDU uses exactly `6` chunks (`5 * 239 + 85 = 1,280` B).
3. Submitting a bare 32-byte raw digest for transaction signing or dropping/corrupting chunk `3` of `6` MUST fail closed without emitting a signature.

## Implementations

Firmware KAT vector verified against `Neo.Cryptography.PostQuantum.FalconPadded1024.Verify` ([PR #4929](https://github.com/neo-project/neo/pull/4929), [PR #5015](https://github.com/neo-project/neo/pull/5015)); `getSigningDigest` layout matches [neo-project/neo#5000](https://github.com/neo-project/neo/pull/5000).
