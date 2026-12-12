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

This proposal defines how a Neo N3 wallet discovers which signing requests a device can process and what the user confirms on the device. It separates the largest item a signer can handle from the size of the complete invocation. It covers ordinary signatures, SmartAccount signing, transport framing and firmware verification.

## Motivation

Post-quantum signatures alter hardware-wallet engineering across buffer sizes, transport bandwidth, RAM limits, and firmware trust anchors:

1. **Orders-of-magnitude size variance:** A Track A `ML-DSA-65` Invocation is `5,268` B (`1,952` B pk + `3,309` B sig), a `SmartAccount` `10-of-10` threshold Invocation reaches `33,096` B, a reserved `SLH-DSA-SHA2-128s` (`07`) Invocation is `7,894` B, and a reserved `UOV-Is-pkc` (`03`) public key is `66,576` B—all far larger than a single 64-byte HID packet or 255-byte APDU.
2. **Heterogeneous secure-element limits:** Legacy hardware devices may support only ECDSA (`01`/`02`), mid-tier devices may support `04` (`ML-DSA-65`) up to specific witness limits while rejecting `03` (`UOV`), and unauthenticated devices must never mislead hosts about post-quantum capability.
3. **High-stakes governance clear signing:** Under `SmartAccount`, blind digest signing exposes users to silent key rotation (`0x01`), threshold takeover (`0x02`), guardian replacement (`0x06`), or unbounded AI-session authorization (`0x04`). Devices must decode exact domain tags and governance parameters on their trusted screen.
4. **Classical firmware updates break quantum security:** Protecting keys with `ML-DSA-65` while flashing firmware signed solely with ECDSA leaves a device vulnerable to forged firmware upgrades.

## Specification

Related drafts pending NEP numbering: [Post-Quantum Native Verification Script](https://github.com/neo-project/proposals/issues/246), [SmartAccount Witness-First Native Account](https://github.com/neo-project/proposals/issues/247), [Post-Quantum Wallet Key Derivation](https://github.com/neo-project/proposals/issues/258).

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in RFC 2119. This specification inherits scheme identifiers `01`–`07`, wire limits (`witnessInvocationMaxBytes = 67,072`), and `profileDigest = 66d442ce4b7a4ed554b69515413a15adbdc30da6840215094b4bc864777e36d6` (`REQ-SA-ENC-004`..`005`) from `nep-pq-native-witness`, and `SmartAccount` domain preimages (`DsaTx`, `DsaAdmin`, `DsaGuardian`, `DsaMsg`) from `nep-smartaccount`. It defines strictly a Layer-2 host/device protocol with zero consensus changes.

### 1. Verifiable Device Capability Declaration

#### 1.1 Capability Object Schema

Every conforming signer MUST return a capability object authenticated via a device attestation signature or mutually authenticated secure channel:

```json
{
  "schemes": [1, 2, 4],
  "maxWitnessBytes": 4096,
  "maxInvocationBytes": 6144,
  "maxPreimageBytes": 256,
  "supportsStreamingHash": true,
  "firmwarePqVerified": true
}
```

#### 1.2 Fail-Closed Validation Rules & Modular Capability Boundary

A device can support Track A alone without a SmartAccount deployment. In that case the host obtains the scheme schedule from verified network settings. SmartAccount domains require the additional account rules. Section 3 applies to implementations using the chunked transport. Section 4 defines the firmware requirements for hardware that advertises PQ signing. No device capability changes chain activation or network limits.

Host wallets MUST enforce all five checks before dispatching any key-derivation or signing request:

1. **Scheme membership:** `schemes` MUST be a non-empty subset of network-recognized non-banned scheme IDs in `0x01`–`0xFF` (baseline `{1, 2, 3, 4, 6, 7}` plus any active/retiring scheme descriptor discovered from `getSchemeInfo`); scheme `05` (`FN-DSA-512-reserved`), `00`, or unknown IDs without registered wire sizes MUST cause immediate device rejection.
2. **Self-consistency check:** `maxWitnessBytes` bounds any single returned/streamed witness item (`P(pk)`, `P(sig)`, or `P(proofBlob)`), while `maxInvocationBytes` bounds the complete `InvocationScript`. Hosts MUST reject self-contradictory capability objects (for example, declaring `03` (`66,680` B native Invocation, `66,581` B `P(pk)`) while advertising `maxInvocationBytes < 66,680` or `maxWitnessBytes < 66,581`, or declaring `04` (`3,312` B `P(sig)`) while advertising `maxWitnessBytes < 3,312`).
3. **Unauthenticated downgrade floor:** An unauthenticated or unsigned capability declaration MUST default the host session to classic-only (`[1, 2]`) with an explicit security warning and MUST NOT authorize PQ signing.
4. **Live chain alignment (`Active` vs. `Retiring` vs. `Reserved`):** Even when a device advertises a `Reserved (0)` scheme (e.g. `03`, `06`, `07`), hosts and devices MUST block all key generation, registration, and signing for `Reserved (0)` schemes on the target network. For `Retiring (2)` schemes on the target network, hosts and devices MUST block new key registration, `bootstrapAccount` (single-key `0x01` and direct threshold `0x04`), new custody or recovery targets, new session grants, and additions to threshold or guardian rosters, while PERMITTING outbound spend and custody-migration signing (`Dnative`, `DsaTx`, and `DsaAdmin(0x01)` old-key authorization) accompanied by a mandatory `"RETIRING SCHEME — MIGRATE"` trusted-display warning.
5. **Deterministic pre-flight refusal:** If a requested transaction or witness item exceeds `maxInvocationBytes` or `maxWitnessBytes`, the host MUST fail closed prior to transport transmission.

### 2. Trusted-Display Clear-Signing Contract

#### 2.1 Prohibition on Blind Consensus Digest Signing

Hardware signers MUST NOT sign raw caller-supplied 32-byte digests for consensus domains (`Dnative`, `DsaTx`, `DsaAdmin`, `DsaGuardian`, `DsaMsg`). Instead, the host MUST stream the structured domain inputs (and transaction/action parameters), and the device MUST validate UTF-8, well-formedness, and absence of ASCII control or bidirectional-override characters on `appDomain`/`appId` strings, reconstruct the exact SHA-256 domain preimage internally, verify `schemeId` matches the selected signing key, display verified fields on a non-bypassable physical display, and require explicit hardware button confirmation before returning exact fixed-length signature bytes (`64`, `64`, `96`, `3,309`, `666`, or `7,856` B). With a single owner signing a self-paid transaction and an empty `authProof`, the device confirms `DsaTx` once. Rotation also requires the new key to sign `DsaAdmin(Rotate)`. In threshold mode each selected signer confirms its own contribution.

#### 2.2 Mandatory Displayed Fields by Domain

| Domain | Preimage (B) | Mandatory Clear-Display Fields |
|---|---|---|
| `Dnative` | `37` | Chain `networkMagic` / network name, `raw32(tx.Hash)` (or decoded tx summary), `schemeId`, destination/amount if full tx parsed |
| `DsaTx` | `101` | Network, `core20`, `accountId` / `proxyAddress`, `(epoch, rosterGen)`, `raw32(tx.Hash)`, sponsor fee & expiry if full tx parsed |
| `DsaAdmin` (`0x01`–`0x08`) | `105` | Network, `core20`, `accountId`, `(epoch, rosterGen)`, exact `actionTag` name (`Rotate`, `ProposeThreshold`, `CancelThreshold`, `GrantSession`, `RevokeSession`, `SetGuardians`, `CancelRecovery`, `RevokeAllSessions`), plus exact action parameters: `expiryBlock` on `{0x01, 0x02, 0x04, 0x05, 0x06, 0x08}`, `rid32` on `{0x03, 0x07}`, `guardianGen` on `0x06`, `sessionEpoch` on `{0x04, 0x08}`, and `newSchemeId`/`newKeyHash`, `(M, N)`/`members`, or `sessionKeyHash`/`scopeMode`/`allowedContract`/`maxFeePerTx`/`validUntilBlock` as applicable |
| `DsaGuardian` | `108` | Network, `core20`, `accountId`, `(epoch, guardianGen)`, `newSchemeId`, `newKeyHash`, `expiryBlock` |
| `DsaMsg` | `134` | Network, `accountId`, `(epoch, rosterGen)`, UTF-8 `appDomain` (`1..256` B), `payloadHash32` |
| `Dmsg` | Variable (`107` B KAT) | Off-chain badge, network, `schemeId`, UTF-8 `appId` (`1..256` B), message preview/hash |

When an action payload uses a digest not fully inspectable on constrained hardware (e.g., an arbitrary multi-call `tx.Script` exceeding device parser memory), the device MUST display an explicit `"Unparsed Script / Hash-Only Confirmation"` warning alongside `raw32(tx.Hash)` or `payloadHash32`.

### 3. Chunked Transport Framing & Streaming Hashing

To transfer kilobyte-scale public keys, proofs, and signatures deterministically over constrained physical links without unbounded heap allocation:

#### 3.1 Fixed 16-Byte Chunk Header & Per-Transport Payload Sizing

Every transport frame carries an explicit **16-byte** header `ASCII("SA") [2 B: 0x53 0x41] || U32BE(sessionId) || U32BE(totalBytes) || U16BE(totalChunks) || U16BE(chunkIndex) || U16BE(chunkLen)` (`2 + 4 + 4 + 2 + 2 + 2 = 16` B) followed by `chunkLen` payload bytes, yielding usable payload capacities of `48` B (64 B USB HID report), `239` B (255 B ISO 7816 short APDU data), `228` B (247 B BLE MTU -> 244 B ATT payload), and `224` B (240 B animated QR frame):

| Scheme & Track | Total Payload (B) | USB HID (`48` B usable) | ISO 7816 APDU (`239` B usable) | BLE ATT (`228` B usable) | QR Frame (`224` B usable) |
|---|---:|---:|---:|---:|---:|
| `04` Track A Native Inv | `5,268` | `110` | `23` | `24` | `24` |
| `04` SmartAccount `0x00` Inv | `3,313` | `70` | `14` | `15` | `15` |
| `07` Track A Native Inv (Reserved) | `7,894` | `165` | `34` | `35` | `36` |
| `03` UOV Native pk (Reserved) | `66,576` | `1,387` | `279` | `292` | `298` |

Hardware wallets SHOULD prioritize scheme `04` (`ML-DSA-65-pure`) at launch; support for `03` (`UOV-Is-pkc`, `66,576` B pk) MUST remain disabled on memory-constrained devices until bounded-RAM streaming key/signature processing is demonstrated and verified.

#### 3.2 Mandatory Reassembly Integrity

1. Every multi-frame message MUST encode `(sessionId, totalBytes, totalChunks, chunkIndex, chunkBytes)` with strictly sequential chunk indices (`0 .. totalChunks - 1`) and no unverified gaps or trailing bytes.
2. Upon reassembly—whether buffered or incrementally hashed inside bounded SRAM (`supportsStreamingHash = true`)—the receiver MUST verify whole-message SHA-256 against the session manifest checksum and fail closed on any corruption, timeout, or sequence mismatch.

### 4. Firmware Verification & Side-Channel Requirements

1. **Post-quantum firmware authentication:** Every hardware device advertising PQ schemes MUST authenticate firmware updates over `SHA256(firmwareImage)` using an active network-recognized PQ scheme (`ML-DSA-65-pure` `04` at launch, or any subsequent `Active (1)` PQ scheme `!= 05`; `Reserved` or `Retiring` PQ schemes MUST NOT satisfy fresh firmware PQ quorum checks) against a manufacturer-anchored vendor key, and MAY require multi-family hybrid co-signatures (e.g., Lattice `04` + Hash `07`, or a complete classical co-signature tuple). Accepting classic-only or partial classic firmware signatures once PQ firmware protection is active is forbidden; transition periods MUST be disclosed truthfully.
2. **Anti-downgrade monotonic counter:** Bootloaders MUST bind firmware images to a strictly monotonic firmware version counter and reject rollback attempts fail-closed.
3. **Side-channel resistance:** Implementations generating or signing with PQ keys MUST employ constant-time arithmetic, masking/blinding over secret polynomials and rejection-sampling loops, and zeroized ephemeral RAM buffers immediately after signing.

## Rationale

The same ML-DSA-65 key participates in two different witness formats. A native invocation carries its public key and signature (5,268 bytes in total). The SmartAccount single-key invocation carries a proof tag and signature inside one push (3,313 bytes). Device checks must use the requested format. Supporting one format does not imply that the device implements every account operation.

Separating hardware signer rules from `neo-pq-keystore` keeps host/device transport framing, clear-signing displays, and vendor firmware verification cleanly decoupled from software keystore formats. Prohibiting blind raw-digest signing for `DsaTx`, `DsaAdmin`, `DsaGuardian`, and `DsaMsg` eliminates entire classes of compromised-host attacks where malware trick-signs custody rotations or unbounded session grants. Enforcing `ML-DSA-65-pure` firmware verification closes the classic bootloader downgrade gap.

## Backwards Compatibility

Classic hardware wallets supporting only `secp256r1` (`01`) and `secp256k1` (`02`) continue functioning identically; hosts lacking PQ device capability simply treat unauthenticated or classic-only devices as `[1, 2]` and prevent silent cross-track misuse. Zero consensus encodings or `profileDigest` fields are modified.

## Test Cases

### TC-1: Capability Matching & Rejection Matrix

Given device capability `{"schemes":[1,2,4],"maxWitnessBytes":4096,"maxInvocationBytes":6144,"maxPreimageBytes":256,"supportsStreamingHash":true,"firmwarePqVerified":true}`:

- Dispatching `04` (`ML-DSA-65` Track A `5,268 <= 6,144`, max single item `3,312` B = `0d ed 0c` + `3,309` B sig `<= 4,096`): **Permitted**.
- Dispatching `03` (`UOV` `66,680 > 6,144`) or SmartAccount `10-of-10` `04` single-device full witness (`33,096 > 6,144`): **Refused** pre-flight (note: in an M-of-N threshold ceremony, each participant device signs the 101 B `DsaTx` preimage and returns only its own `3,309` B signature!).
- Declaring scheme `05` or claiming `03` with `maxInvocationBytes = 6144`: **Rejected** as invalid capability object.

### TC-2: Post-Quantum Firmware Verification KAT (`04` ML-DSA-65)

Using the scheme `04` key derived from the `nep-pq-key-derivation` fixture `xi(04, 0, 0)` (`SHA256(pk) = 5ae25477e0a9fcae12f3785c58298a26678961d7ca3cc5f5e9633b90c51e3c61`):

- Synthetic firmware image SHA-256: `dae304547aa6c1dc5a8cc911c2072ba886cf41b73d4b16b045bd7afdf6026eab`
- Valid deterministic `3,309`-byte `ML-DSA-65-pure` signature (FIPS 204 `rnd = 0x00^32`, empty context `""`): `SHA256(sig) = a947944ea30549397fab7e7db39167c80dd2c62d2870f586cd149587d0359fd2`
- Negative checks: flipping 1 bit of image hash or signature, passing a classic-only firmware signature when `firmwarePqVerified == true`, or replaying an older monotonic firmware counter MUST halt flash/boot fail-closed.

### TC-3: Clear-Signing Domain Isolation & Chunk Reassembly

1. (a) Clear-signing a structured `DsaAdmin(0x04 GrantSession)` governance request (`105` B reconstructed domain preimage, excluding the separate action fields and transport metadata) MUST reconstruct `SHA256(preimage) == 517deebe314f21c55a671181c810b86c0dcb02c12df423d9d79cda00c472e69e` (`vectors.json`), display `scopeMode`, `allowedContract`, `maxFeePerTx`, `validUntilBlock`, `expiryBlock`, and `sessionEpoch`, and stream back the `3,309`-byte raw `ML-DSA-65` signature across `14` APDU chunks (`13 * 239 + 202 = 3,309` B); (b) streaming the complete `5,268`-byte Track A `04` invocation script across `23` APDU chunks (`22 * 239 + 10 = 5,268` B) MUST verify whole-message SHA-256 on reassembly.
2. Submitting an unframed 32-byte raw digest for consensus signing or dropping/corrupting chunk #12 of 23 MUST fail closed without emitting a signature.
3. All implementations MUST bind `profileDigest = 66d442ce4b7a4ed554b69515413a15adbdc30da6840215094b4bc864777e36d6`.

## Implementations

This draft makes no deployment claim. Reference capability, protocol parameter (`profile.json`), and domain vector generators (`gen_vectors.py`, `vectors.json`) are identified by local paths in `neo-os-aa/protocol/`.
