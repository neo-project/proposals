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

This proposal defines the verification script for a Neo N3 SmartAccount. It maps a nonzero 20-byte account identifier to one 60-byte script and a stable receiving address. A witness supplies one proof. A shared native contract evaluates it against current account state.

## Motivation

A wallet must be able to derive a receiving address offline, and an indexer must be able to recognize a proxy without guessing from a method name. A user who rotates a key needs the same address after the change. These tasks depend on the script bytes, even for tools that never create a proof.

### One script for post-quantum and programmable accounts (informative)

A wallet can offer one creation flow. Use this same 60-byte script from the first ML-DSA-65 payment through key rotation, threshold changes and scoped sessions. The algorithm registry and SmartAccount suffice.

## Specification

The permanent receiving address (`REQ-SA-IDENT-004`) follows from a single script (`REQ-SA-NATIVE-001`). Supply exactly one minimal push of the proof (`REQ-SA-NATIVE-002`). All transaction signatures use `DsaTx` (`REQ-SA-NATIVE-003`). For an existing account, resolve the authorized key and scheme from live state (`REQ-SA-NATIVE-004`).

Related drafts pending NEP numbering: [Post-Quantum Signature Algorithms for Neo N3](https://github.com/neo-project/proposals/issues/246).

The terms MUST, MUST NOT, SHOULD and MAY have the meanings in RFC 2119. The reference parameter set has `profileDigest = 66d442ce4b7a4ed554b69515413a15adbdc30da6840215094b4bc864777e36d6`. A shared fingerprint does not couple the activation heights.

### 1. Inputs and address identity

Use the 20 wire-order bytes of `accountId` supplied by the [account service](https://github.com/neo-project/proposals/issues/247). A display-form UInt160 reverses these bytes. Reverse it exactly once at the display boundary. Reject a zero ID or a length other than 20. The wire-order native target is `8480150c393799ced53e53c5fa7e7d22f0c38d39` (`core20`). It identifies the callee, not the signer.

The account proposal defines genesis IDs, including direct threshold creation. After rotation or recovery, use the original ID. Reconstructing it from a replacement public key would produce a different script.

### 2. VerificationScript (`REQ-SA-SA-001`)

Concatenate the following bytes without an outer length prefix. The symbol `||` denotes byte concatenation.

```text
0C 14 || accountId(20 B) || 12 C0 15 || 0C 06 || UTF8("verify") || 0C 14 || core20(20 B) || 41 62 7D 5B 52
```

| Offset | Bytes | Instruction | Effect |
|---:|---:|---|---|
| 0 | 22 | `PUSHDATA1 14` and the ID | Push the account identifier. |
| 22 | 1 | `PUSH2` | Specify two arguments. |
| 23 | 1 | `PACK` | Construct `[accountId, proofBlob]`. |
| 24 | 1 | `PUSH5` | Select `CallFlags.ReadOnly`. |
| 25 | 8 | `PUSHDATA1 06` and `verify` | Push the six ASCII method bytes. |
| 33 | 22 | `PUSHDATA1 14` and the native target | Push the service hash. |
| 55 | 5 | `SYSCALL 62 7D 5B 52` | Invoke `System.Contract.Call`. |

A recognizer MUST match the exact length and all fixed bytes before returning the identifier at offsets 2 through 21 inclusive. The receiving script hash is `RIPEMD160(SHA256(VerificationScript))` (`REQ-SA-IDENT-003`). Use this value as `tx.Signers[k].Account`. For the N3 address examples, use Base58Check of version byte `35` (hex) followed by the wire-order script hash. Neither the proof nor network magic is an input to this hash.

### 3. InvocationScript and result (`REQ-SA-SA-002`)

The invocation MUST consist of one minimal data push of a nonempty proof. With proof length L, the push starts with `0C U8(L)` for L up to 255, `0D LE16(L)` for 256 through 65,535, or `0E LE32(L)` for larger values. The invocation including its push header MUST fit the network ceiling. The activation rules below apply before the extended ceiling can be used. No additional stack item or trailing instruction is permitted.

Execution leaves the proof on the stack before the proxy pushes the account identifier. During transaction verification the call MUST return a single Boolean true. The native service defines the five proof variants, their state transitions, signature domains and fees. Parsing an invocation is independent of verifying a signature.

### 4. Activation and size accounting

The service requires a configured `HF_PostQuantum` and `SmartAccountEnabled` set to true (the default). The effective height is `H_SA = SmartAccountActivationHeight ?? HF_PostQuantum`. An explicit height MUST be at least `HF_PostQuantum`. If the service is disabled, omit `SmartAccountActivationHeight`. The extended 67,072-byte invocation ceiling applies to this template only for eligible transactions at or above the account activation height. The 102,400-byte transaction limit and aggregate verification budget apply separately.

For transactions, nodes MUST also find the native service in the committed parent state. When H_SA first deploys it during OnPersist, H_SA+1 is the earliest candidate with that deployment in its parent. Check the actual deployment and configured height, including on genesis-initialized networks.

A serialized witness has two VarBytes fields. Include the invocation and its length prefix, then the one-byte verification length `3c` and the 60 script bytes. Neither length prefix enters the address hash.

### Address continuity example (informative)

Let `I` be the ID of a single-key opening. The wallet stores the network, `I` and the address derived from the 60-byte script. After changing custody from key K1 to K2, rebuild that script with `I`. Its bytes and script hash are identical before and after rotation. The current authority determines which signature the native verifier accepts. Replacing `I` with an identifier derived from K2 would select another identity.

## Rationale

A constant target and method let clients recognize one specific use of the [general contract-call pattern](https://github.com/neo-project/proposals/pull/218). In contrast to [NEP-30](https://github.com/neo-project/proposals/blob/master/nep-30.mediawiki), the signer here is the address of a nonempty proxy script. One service can serve many distinct addresses. Moving the proof into the invocation keeps authorization changes out of the address.

## Backwards Compatibility

Existing traditional accounts retain their original scripts. All newly created SmartAccount identities, including post-quantum ones, use this script. A change of signing policy or algorithm requires no change to the verification script.

Future implementations MUST preserve the v1 entry point for existing addresses. Keep the exact script, native target, method bytes, argument order, read-only flags and single Boolean return. Upgrades may change internal storage and add explicitly activated proof variants. They MUST preserve the meaning of each historical proof at its original height. A release must not rederive the account identifier from a replacement key.

## Test Cases

### TC-1. Single-key genesis

- Account ID in wire order: `304ff3eefb36ed085b8f785dca5dc3afd7fcfe2c`
- Verification script: `0c14304ff3eefb36ed085b8f785dca5dc3afd7fcfe2c12c0150c067665726966790c148480150c393799ced53e53c5fa7e7d22f0c38d3941627d5b52`
- Script hash in wire order: `b4c0e578b1799e583bc1e9c7a3f97aba131f99a6`
- Receiving address: `NcPhtxey1bKhrn31BFPXd8xnpFFQhuavov`

### TC-2. Direct 2-of-3 genesis

- Account ID in wire order: `9f53a3e38146f6bef5d88df3041a671f6d2d5d19`
- Verification script: `0c149f53a3e38146f6bef5d88df3041a671f6d2d5d1912c0150c067665726966790c148480150c393799ced53e53c5fa7e7d22f0c38d3941627d5b52`
- Script hash in wire order: `fa5b55e446fab1311b674080d8739f926ddafbc5`
- Receiving address: `NijjXpJUZJbW46WncrivPzsgBnZrounRR3`

### TC-3. Encoding and lengths

A 65-byte single-key proof has a two-byte push header, a 67-byte invocation and a 129-byte serialized witness. A 3,310-byte ML-DSA-65 single-key proof has a three-byte push header, a 3,313-byte invocation and a 3,377-byte serialized witness. A zero account ID, an extra script byte or a different method does not match this template. A second invocation item is invalid.

## Implementations

The reference tree uses `SmartAccountProtocol.CreateProxyScript`, `IsProxyVerificationScript` and `GetAccountAddress` in `contracts/native/SmartAccount/SmartAccountProtocol.cs`. The JavaScript implementation is `proxyScript` in `shared/nativeSmartAccount.mjs`. These draft vectors do not imply network activation.
