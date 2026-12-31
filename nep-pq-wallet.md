```text
NEP: <to be assigned>
Title: NEP-6 Wallets for PQ and SmartAccount
Author: Jimmy Liao
Discussions-To: https://github.com/neo-project/proposals/issues/257
Status: Draft
Type: Standard
Created: 2026-12-12
Requires: 6
```

## Abstract

This proposal extends [NEP-6](https://github.com/neo-project/proposals/blob/master/nep-6.mediawiki) with a canonical lowercase `algorithm` field and an embedded `neo-pq-keystore` v1 encrypted key record for post-quantum and `SmartAccount` entries. It preserves a `SmartAccount`'s original `accountId` and receiving address across controller script rotations while allowing classical NEP-6 and NEP-2 accounts to coexist in the same wallet file.

## Motivation

A key backup alone cannot identify which receiving address holds assets after a `SmartAccount` replaces its controller script. Portable wallet files must keep the permanent receiving address, proxy verification script, original `accountId`, and current signer's encrypted record together without altering existing NEP-2 strings.

### Account examples (informative)

- A traditional single-signature `secp256r1` account embeds a 33-byte key in a 40-byte verification script.
- A direct `HF_Iara` `falcon-padded-1024` or `sqisign-i` account embeds its public key directly inside a verification script of at most `2,048` bytes.
- A `SmartAccount` uses the fixed 60-byte proxy script (`#269`) from opening onward. Rotating to a new key or algorithm updates the on-chain controller script while leaving the receiving address unchanged.

## Specification

Related drafts pending NEP numbering: [Post-Quantum Signature Algorithms for Neo N3](https://github.com/neo-project/proposals/issues/246), [SmartAccount Verification Script](https://github.com/neo-project/proposals/issues/256), [SmartAccount Native Account Protocol](https://github.com/neo-project/proposals/issues/247), [Post-Quantum Private Key Encryption](https://github.com/neo-project/proposals/issues/248).

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in RFC 2119.

### 1. Wallet Scope

Use the NEP-6 JSON envelope with `version: "1.0"`. The top-level fields `name`, `scrypt`, `accounts`, and `extra` retain their NEP-6 meanings. The wallet's `scrypt` parameters apply only to conventional NEP-2 entries; each embedded `neo-pq-keystore` record carries its own Argon2id parameters. No new WIF or NEP-2 prefix is introduced.

Process each account entry independently. An entry without `extra.pqKeystore` follows its existing NEP-6 format. An unrecognized extension MUST NOT be treated as an available signing key. Exporters SHOULD preserve unrelated extensions and warn before lossy conversion.

### 2. Account Extension

| Field | Required Behavior for a PQ / `SmartAccount` Entry |
|---|---|
| `address` | Valid Neo N3 Base58Check address (`0x35 \|\| wire20`). MUST equal the non-empty `extra.pqKeystore.addressHint`. |
| `label`, `isDefault`, `lock` | Retain NEP-6 account semantics. |
| `key` | Writers emit JSON `null`; readers also accept omitted `key`. A PQ secret MUST NOT be stored as a NEP-2 string. |
| `contract` | Verification script descriptor (`deployed: false` for proxy or direct witness scripts); `null` allowed for watch-only entries. |
| `extra.algorithm` | Exact lowercase string matching `extra.pqKeystore.algorithm` (`"falcon-padded-1024"`, `"uov-is-pkc"`, `"sqisign-i"`, or classical identifier for `SmartAccount` watch-only/metadata). Do NOT set `extra.curve` for post-quantum entries. |
| `extra.pqKeystore` | Complete `neo-pq-keystore` v1 JSON object (not stringified). Do not edit `addressHint` in place because it is authenticated in AES-256-GCM AAD. |
| `extra.initialVerificationScript` | Optional standard Base64 of the initial controller script prior to on-chain opening. When present, `Hash160(initialVerificationScript)` MUST equal `meta.accountId`. |

### 3. Script and Address Binding

Encode `contract.script` using standard Base64 (as in N3 NEP-6). Binary fields inside `extra.pqKeystore` (`salt`, `nonce`, `payload.data`) use unpadded base64url (RFC 4648 §5).

| Account Type | `contract.script` | `contract.parameters` | `contract.deployed` |
|---|---|---|---|
| `SmartAccount` proxy | Exact 60-byte proxy script (`0x3C` bytes, `#269`) | `[{"name":"proof","type":"Any"}]` (single-arg wallets may use `"ByteArray"`) | `false` |
| Direct `HF_Iara` PQ account | Standard script `<= 2,048` B calling `CryptoLib` | `[{"name":"signature","type":"Signature"}]` (or `"ByteArray"`) | `false` |

For any `SmartAccount`-bound entry:

1. `extra.pqKeystore.meta.accountId` MUST be a `0x`-prefixed display-order `UInt160` (20-byte wire hash reversed for display).
2. Reconstruct the 60-byte proxy script from the wire-order bytes of `meta.accountId` and assert byte equality with the decoded `contract.script` (when supplied).
3. Compute `Hash160(proxyScript)` and assert equality with `address` and `extra.pqKeystore.addressHint`.
4. Verify live signing authority separately via `SmartAccount.getVerificationScript(accountId)`.

### 4. Import, Export, and Rotation

1. Validate `extra.algorithm`, `extra.pqKeystore.version`, `extra.pqKeystore.algorithm`, `key`, and absence of `extra.curve` on post-quantum entries. Report errors for the affected entry without dropping sibling conventional accounts and without falling back to a classical signer.
2. Check address, script, and `meta.accountId` byte-order bindings. Watch-only entries have `kdf`, `cipher`, and `payload` set to `null` and do not grant signing authority.
3. For a `SmartAccount` opening, construct `Transaction.Script` beginning with `SmartAccount.createAccount(initialVerificationScript)` and attach the proxy witness (per `#269`).
4. After `updateVerificationScript(accountId, newController)`, keep the original `meta.accountId` and receiving `address`, replace the embedded signer record with the new controller's record, and confirm live state via `SmartAccount.getVerificationScript(accountId)` before enabling signing.
5. Never export a mnemonic or unencrypted private key in wallet metadata.

## Rationale

Reusing NEP-6's `extra` object keeps wallet files backward compatible with existing parsers while isolating Argon2id/AES-256-GCM post-quantum key material from NEP-2. Matching `extra.algorithm` to `extra.pqKeystore.algorithm` removes the need for a separate numeric scheme registry.

## Backwards Compatibility

Existing NEP-6 and NEP-2 accounts require no migration. Older clients that do not recognize `extra.pqKeystore` treat entries with `key: null` as watch-only; users SHOULD verify extension preservation before re-exporting from older tools.

## Test Cases

### TC-1: Complete Wallet File (`uov-is-pkc` `SmartAccount`)

This existing account uses the fixed account ID and exact `uov-is-pkc` `seed`-mode keystore from `nep-pq-keystore` TC-1 (`accountId = 0x2b58db5c95fdbccc612af272080e58a2b2641da8`, receiving address `NQmJZ7xe3MsRGA71xQRNDbCShjF5rrE6mT`):

```json
{
  "name": "N3 SmartAccount fixture",
  "version": "1.0",
  "scrypt": {
    "n": 16384,
    "r": 8,
    "p": 8
  },
  "accounts": [
    {
      "address": "NQmJZ7xe3MsRGA71xQRNDbCShjF5rrE6mT",
      "label": "UOV-Is-pkc public test fixture",
      "isDefault": true,
      "lock": false,
      "key": null,
      "contract": {
        "script": "DBSoHWSyolgOCHLyKmHMvP2VXNtYKxLAFQwGdmVyaWZ5DBSEgBUMOTeZztU+U8X6fn0i8MONOUFifVtS",
        "parameters": [
          {
            "name": "proof",
            "type": "Any"
          }
        ],
        "deployed": false
      },
      "extra": {
        "algorithm": "uov-is-pkc",
        "pqKeystore": {
          "magic": "neo-pq-keystore",
          "version": 1,
          "algorithm": "uov-is-pkc",
          "kdf": {
            "alg": "argon2id",
            "params": {
              "m": 19456,
              "t": 2,
              "p": 1
            },
            "salt": "AAECAwQFBgcICQoLDA0ODw"
          },
          "cipher": {
            "alg": "AES-256-GCM",
            "nonce": "AAECAwQFBgcICQoL"
          },
          "payload": {
            "mode": "seed",
            "data": "IpXOBcVxQunjWE4rRcPqwEox3FnSymSfNQmABgRw6YpKGGIoMvsgoi3R0IB5xREq"
          },
          "addressHint": "NQmJZ7xe3MsRGA71xQRNDbCShjF5rrE6mT",
          "meta": {
            "publicKeyHash": "ac0fc0bb268623e5dd80f3ef68a2e957f6923df9d46520d35b574f7804af726e",
            "accountId": "0x2b58db5c95fdbccc612af272080e58a2b2641da8",
            "derivation": {
              "layer": "neo-pq-seed/v1",
              "account": 0,
              "index": 0
            },
            "label": "UOV-Is-pkc public test fixture"
          }
        }
      }
    }
  ],
  "extra": null
}
```

### TC-2: Proxy Stability Across Rotation

Starting from TC-1 of SmartAccount Verification Script (`105`-byte `secp256r1` controller):

- Wire `accountId`: `015322c243091a62c93aada10db307cb995cc0dc`
- Display `meta.accountId`: `0xdcc05c99cb07b30da1ad3ac9621a0943c2225301`
- Base64 60-byte proxy `contract.script`: `DBQBUyLCQwkaYsk6raENswfLmVzA3BLAFQwGdmVyaWZ5DBSEgBUMOTeZztU+U8X6fn0i8MONOUFifVtS`
- Receiving address: `NNpWz5uVRAjH8E4Cfoi641RetsFYuvWwuc`

After rotating the controller via `updateVerificationScript` to a `1,874`-byte `falcon-padded-1024` script, `address`, `contract.script`, and `meta.accountId` remain unchanged while `extra.algorithm` and `extra.pqKeystore` update to the new `falcon-padded-1024` signer record.

### TC-3: Inconsistent Entry Rejection (Mixed Wallet)

Place a valid conventional watch-only entry alongside TC-1. Readers MUST reject the affected entry while preserving the sibling conventional entry when any of the following occurs:

1. `extra.algorithm` differs from `extra.pqKeystore.algorithm` or uses uppercase/unknown strings.
2. `extra.pqKeystore.addressHint` is empty or differs from `address`.
3. `key` is non-null or `extra.curve` is set on a post-quantum entry.
4. **Wire-vs-display `meta.accountId` swap:** Replace TC-1's `meta.accountId` with `0xa81d64b2a2580e0872f22a61ccbcfd955cdb582b` (the same 20 bytes in wire order), leaving `contract.script`, `address`, and `addressHint` untouched. Although `address` and `addressHint` still agree, rebuilding the 60-byte proxy script from `meta.accountId` changes bytes `2..21` and MUST fail entry validation.

## Implementations

Test vectors above match `neo-pq-keystore` TC-1, `SmartAccount` proxy encoding in [neo-project/neo#5000](https://github.com/neo-project/neo/pull/5000), and `Neo.Cryptography.PostQuantum` ([PR #4929](https://github.com/neo-project/neo/pull/4929), [PR #5015](https://github.com/neo-project/neo/pull/5015)).
