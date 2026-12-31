```text
NEP: <to be assigned>
Title: SmartAccount Wallet and dApp Interop
Author: Jimmy Liao
Discussions-To: https://github.com/neo-project/proposals/issues/249
Status: Draft
Type: Standard
Created: 2026-12-11
```

## Abstract

This proposal defines how wallets, dApps, and indexers discover, back up, label, quote, and authenticate two-script `SmartAccount` accounts activated at `HF_Iara` on Neo N3. It keeps receiving addresses invariant across controller script rotations while preventing stale-login acceptance, classical quorum downgrade, and unsafe pre-funding. These rules are strictly client-layer conventions and make no consensus changes.

## Motivation

The two-script `SmartAccount` model ([SmartAccount Verification Script](https://github.com/neo-project/proposals/issues/256), [SmartAccount Native Account Protocol](https://github.com/neo-project/proposals/issues/247)) delegates policy entirely to replaceable NeoVM controller scripts and stores only `0x52 || accountId -> controllerScript`. Without client conventions, four operational failures occur:

1. **Silent authority staleness:** Replacing the controller script never changes `receivingAddress`, so dApps caching a past key or login continue accepting retired keys.
2. **No reverse storage index:** Native `SmartAccount` maintains no `receivingAddress -> accountId` mapping, so restoring a rotated account requires retaining `accountId` or indexing `AccountCreated` / `VerificationScriptUpdated` events.
3. **Mixed classical/PQ quorum downgrade:** A `2-of-3` threshold controller with `2` ECDSA keys and `1` post-quantum key can be satisfied by classical attackers alone unless wallets inspect the live controller script and enforce `N_classic < M`.
4. **Unsafe pre-funding of non-tx-bound initial controllers:** Because `createAccount` allows trailing instructions, an initial controller that does not bind proofs to the transaction can be front-run in the mempool.

## Specification

Related drafts pending NEP numbering: [Post-Quantum Signature Algorithms for Neo N3](https://github.com/neo-project/proposals/issues/246), [SmartAccount Verification Script](https://github.com/neo-project/proposals/issues/256), [SmartAccount Native Account Protocol](https://github.com/neo-project/proposals/issues/247), [Post-Quantum Private Key Encryption](https://github.com/neo-project/proposals/issues/248), [NEP-6 Wallets for PQ and SmartAccount](https://github.com/neo-project/proposals/issues/257), [Post-Quantum Wallet Key Derivation](https://github.com/neo-project/proposals/issues/258).

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in RFC 2119.

### 1. Live Network Discovery and Fee Quoting

Before building or signing a `SmartAccount` transaction, clients MUST verify:

1. **`HF_Iara` and contract availability:** Confirm `HF_Iara` is active and `ContractManagement.getContract(0x398dc3f0227d7efac5533ed5ce9937390c158084)` returns the native `SmartAccount` contract. Remember that if `H_Iara > 0`, `Application` calls work at block `H_Iara` after `OnPersist`, while proxy witnesses work starting at block `H_Iara + 1`.
2. **`CryptoLib` manifest check:** Verify the target controller's `CryptoLib` methods (`verifyWithFalconPadded1024`, `verifyWithUovIsPkc`, `verifyWithSQIsignI`, `verifyWithECDsa`, etc.) are present in `CryptoLib`'s manifest at the target height. Never silently fall back from a post-quantum algorithm to a classical algorithm.
3. **Dynamic fee quoting:** Read live `Policy.GetStoragePrice()`, `Policy.GetExecFeeFactor()`, and `Policy.GetFeePerByte()` rather than caching constants. Simulate `Application` execution via `invokescript`, and calculate `NetworkFee` with the exact final witness size (`InvocationScript` + `0x3C` + 60-byte proxy script) while checking `Helper.MaxVerificationGas` (`1.5 GAS`) across all witnesses combined.

### 2. Identity Backup, Indexing, and Spare-Device Recovery

#### 2.1 Non-Secret Identity Backup (`neo-sa-backup/v1`)

Immediately after deriving or rotating a `SmartAccount`, wallets SHOULD export a secret-free binding record alongside encrypted keys:

```json
{
  "schema": "neo-sa-backup/v1",
  "accountId": "0xdcc05c99cb07b30da1ad3ac9621a0943c2225301",
  "accountIdWireHex": "015322c243091a62c93aada10db307cb995cc0dc",
  "receivingAddress": "NNpWz5uVRAjH8E4Cfoi641RetsFYuvWwuc",
  "networkMagic": 860833102,
  "controllerScriptHash": "0xdcc05c99cb07b30da1ad3ac9621a0943c2225301",
  "initialVerificationScript": null,
  "derivation": null
}
```

- `accountId` and `controllerScriptHash` use `0x`-prefixed display-order `UInt160` hex.
- `initialVerificationScript` holds standard Base64 before opening so an uninitialized account can be opened from backup; after confirmation it may be set to `null`.
- For unrotated accounts, `controllerScriptHash` equals `accountId`. After `updateVerificationScript`, `accountId` and `receivingAddress` stay fixed while `controllerScriptHash` updates to `Hash160(newController)`.

#### 2.2 Event Indexing vs. Live Authority

Indexers MAY maintain a reverse lookup table (`receivingAddress -> accountId`) by indexing `AccountCreated(accountId, receivingAddress)` and track rotations via `VerificationScriptUpdated(accountId, scriptHash)`.

Events are **advisory only**: wallets and verifiers MUST always cross-check `SmartAccount.getAccountAddress(accountId) == receivingAddress` and read the live controller script via `SmartAccount.getVerificationScript(accountId)` before constructing witnesses or trusting authority.

#### 2.3 Spare-Device Recovery

To restore a `SmartAccount` on a new device:

1. Obtain `accountId` from backup, wallet file, or indexer lookup on `receivingAddress`.
2. Verify `getAccountAddress(accountId) == receivingAddress` and fetch the live controller via `getVerificationScript(accountId)`.
3. Parse the live controller script to identify required public keys / algorithms and match them against the restored keystore or derived keys (`uov-is-pkc` 32 B seed, `falcon-padded-1024` PKCS#8 DER `sk`, `sqisign-i` 270 B `sk` or experimental 48 B seed). Refuse to enable signing if the restored key does not match live controller authority.

### 3. Transaction Construction, Rotation, and Fee Sponsorship

For the standard controller templates, wallets sign the 36 bytes returned by `tx.GetSignData(networkMagic)` (`LE32(networkMagic) || txHash32`). The transaction hash commits to the ordered signers and their scopes. All signers using this format sign the same bytes, so wallets should display the complete signer list and scopes before confirmation.

1. **Opening (`createAccount`):** Verify locally that `initialVerificationScript` binds its proof to the transaction (for example via `System.Crypto.CheckSig` or a `CryptoLib` verifier over the standard transaction message) **before** displaying `receivingAddress` for pre-funding. Build `Transaction.Script` with the canonical `createAccount(initialVerificationScript)` prefix plus any optional trailing calls (atomic open-and-pay). Confirm Application `HALT`, the exact `AccountCreated(accountId, receivingAddress)` event, and separate outcomes for any trailing transfer calls.
2. **Proof encoding (`proof: Any`):**
   - Single-argument controllers: push one non-empty `ByteString` (`PUSHDATA1` for `<= 255` B, `PUSHDATA2` for `256..2,045` B).
   - Multi-argument controllers (e.g., M-of-N thresholds): push slots **last-to-first** (`slot_{N-1}` down to `slot_0`), using empty `0C 00` for omitted slots, followed by `PUSH(N); PACK`. Confirm total `InvocationScript <= 2,048` bytes.
3. **Controller rotation (`updateVerificationScript`):** Validate strict NeoVM bytecode, enforce `<= 98,304` bytes, and dry-run a test signature verification against the new controller locally **before** submitting `updateVerificationScript(accountId, newController)`. Confirm `VerificationScriptUpdated(accountId, Hash160(newController))` and reload live state.
4. **Fee sponsorship:** Place the fee payer at `Signers[0]` with `WitnessScope.None` and the `SmartAccount` proxy at `Signers[1]` with the minimal scope (`CalledByEntry` or `WitnessRules`). Display payer address, total fees, and transferred assets prior to signing.

### 4. PQ Security Labeling (Live Controller Inspection)

Wallets and explorers MUST inspect the live controller script from `getVerificationScript(accountId)` (never cached opening metadata) when displaying protection labels:

| Label | Condition on Live Controller Script |
|---|---|
| `all_keys_pq` | Recognized single-key PQ controller (`verifyWithFalconPadded1024`, `verifyWithUovIsPkc`, `verifyWithSQIsignI`), OR recognized M-of-N threshold where **all** `N` members use those PQ verifiers |
| `hybrid_co_auth` | Recognized M-of-N threshold containing both PQ and classical members where neither group alone reaches `M` (`N_classic < M` and `N_pq < M`) |
| `pq_required` | Recognized mixed M-of-N threshold where `0 < N_classic < M` and `N_pq >= M` (PQ members can reach the threshold on their own) |
| `classic_only` | Recognized controller where `N_classic >= M` or single-key ECDSA/Ed25519 |
| `custom_unverified` | Unrecognized bytecode or external Layer-2 policy contract whose security depends on external code/storage |

UI rules:

- `"Post-Quantum Protected"` MAY be shown only for `all_keys_pq`, `hybrid_co_auth`, or `pq_required`.
- Whenever a threshold controller allows classical members alone to satisfy `M` (`N_classic >= M`), wallets MUST suppress `"Post-Quantum Protected"` and display an explicit classical-bypass warning.
- For `custom_unverified` controllers, wallets MUST display the live `controllerScriptHash` and MUST NOT claim post-quantum protection without separate contract verification.

### 5. Off-Chain dApp Login and Authentication

dApps authenticating a `SmartAccount` MUST NOT pin a static public key from an earlier login. Each login challenge MUST bind:

```text
loginDigest = SHA256(
  "NeoSA/Login" || 0x01
  || LE32(networkMagic)
  || core20
  || accountId20
  || controllerScriptHash20
  || U16LE(len(domain)) || UTF8(domain)
  || nonce32
  || LE32(expiryUnixSeconds)
)
```

Verifiers MUST:

1. Query live `SmartAccount.getVerificationScript(accountId)`, verify `getAccountAddress(accountId) == receivingAddress`, and compute `controllerScriptHash20 = Hash160(controllerScript)`.
2. Reject challenges whose `controllerScriptHash20` differs from live chain state — any `updateVerificationScript` rotation immediately invalidates prior sessions and pending challenges.
3. Verify the proof directly against the live controller's signature rule (without raw-signature deduplication for `sqisign-i`, because 16 encodings verify identically).

### 6. Pre-Mainnet Operational Drills

Before production rollout, wallet, SDK, indexer, and node teams SHOULD jointly run three drills:

1. **Rotation invalidation:** Rotate a controller via `updateVerificationScript`, then verify that both a transaction signed by the old key and a dApp login bound to the prior `controllerScriptHash` are rejected immediately.
2. **Large PQ & hybrid threshold flow:** Execute opening, payment, and fee-sponsored transactions for single-key `uov-is-pkc` (`66,651` B controller), `falcon-padded-1024` (`1,283` B push), and hybrid `2-of-3` `[falcon-padded-1024, uov-is-pkc, sqisign-i]` (`68,707` B controller) under live `HF_Iara` limits. With minimal pushes, check both the largest two-signature invocation (`1,489` B) and the three-signature invocation (`1,585` B).
3. **Spare-device recovery:** Restore a rotated `SmartAccount` on a clean device using backup/indexer `accountId`, live `getVerificationScript(accountId)`, and the current signer's keystore, then complete a spend.

## Rationale

Inspecting the live controller bytecode directly replaces the earlier metadata and reverse-index lookups removed in the simplified two-script design. Binding off-chain logins to `controllerScriptHash20` achieves immediate rotation invalidation without needing an on-chain epoch counter.

## Backwards Compatibility

Strictly additive client, indexer, and dApp conventions. Classical ECDSA wallets and NEP-17/NEP-11 dApps remain unchanged.

## Test Cases

### TC-1: Standard Transaction Signing Message

Given a transaction hash in wire order, the wallet and controller MUST agree on the following bytes:

- `networkMagic`: `860833102` (`4e454f33` LE)
- `txHash32`: `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
- `tx.GetSignData(networkMagic)` (36 bytes): `4e454f33000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`

### TC-2: Login Invalidation on Rotation

1. Issue a `loginDigest` while `NNpWz5uVRAjH8E4Cfoi641RetsFYuvWwuc` runs its initial `105`-byte `secp256r1` controller (`controllerScriptHash = 0xdcc05c99cb07b30da1ad3ac9621a0943c2225301`).
2. Rotate to a `1,874`-byte `falcon-padded-1024` controller (`controllerScriptHash = 0xea88c61306402c70aef1cce92edcf88ff7009d55`).
3. Re-submitting the prior login proof MUST fail because live `getVerificationScript` yields a different `controllerScriptHash20`.

### TC-3: PQ Security Labeling Matrix

| Live Controller | `M` / `N` | `N_classic` | Label | `"Post-Quantum Protected"`? |
|---|---:|---:|---|---|
| Single-key `uov-is-pkc` | — | `0` | `all_keys_pq` | Yes |
| Single-key `secp256r1` | — | `1` | `classic_only` | No |
| Hybrid `2-of-3` `[falcon-padded-1024, uov-is-pkc, sqisign-i]` | `2/3` | `0` | `all_keys_pq` | Yes |
| Mixed `2-of-3` `[secp256r1, falcon-padded-1024, sqisign-i]` | `2/3` | `1` | `pq_required` | Yes |
| Mixed `3-of-3` `[secp256r1, falcon-padded-1024, sqisign-i]` | `3/3` | `1` | `hybrid_co_auth` | Yes |
| Mixed `2-of-3` `[secp256r1, secp256k1, falcon-padded-1024]` | `2/3` | `2` | `classic_only` | No (bypass warning) |
| External contract controller | — | — | `custom_unverified` | No |

### TC-4: Atomic Open-and-Pay, Rotation, and Spend Walkthrough

1. Derive `NNpWz5uVRAjH8E4Cfoi641RetsFYuvWwuc` offline from the `105`-byte `secp256r1` controller (`accountId = 0xdcc05c99cb07b30da1ad3ac9621a0943c2225301`).
2. Open with `createAccount(controllerV1)` plus a trailing GAS transfer (`ASSERT` return value). Confirm `HALT`, `AccountCreated`, and the GAS `Transfer` event independently.
3. Call `updateVerificationScript(accountId, controllerV2)` (`1,874`-byte `falcon-padded-1024` controller), confirm `VerificationScriptUpdated(accountId, 0xea88c61306402c70aef1cce92edcf88ff7009d55)`.
4. Spend from `NNpWz5uVRAjH8E4Cfoi641RetsFYuvWwuc` using the exact same 60-byte proxy script and a `1,283`-byte `PUSHDATA2` Falcon signature push (`1,347`-byte serialized witness).

## Implementations

Compatible with native `SmartAccount` in [neo-project/neo#5000](https://github.com/neo-project/neo/pull/5000) and `HF_Iara` `CryptoLib` in [PR #4929](https://github.com/neo-project/neo/pull/4929), [PR #4950](https://github.com/neo-project/neo/pull/4950), and [PR #5015](https://github.com/neo-project/neo/pull/5015).
