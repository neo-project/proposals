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

This proposal extends a [NEP-6](https://github.com/neo-project/proposals/blob/master/nep-6.mediawiki) wallet file with a scheme identifier and a versioned key record for post-quantum accounts. A Track A address binds to a specific key. A SmartAccount address binds to a proxy and remains stable when the custody key changes.

## Motivation

A key backup does not tell a wallet which address holds the assets after a rotation. Wallets need to preserve both the receiving address and the information used to reconstruct its verification script. Portable files must also allow existing classical accounts to coexist with these entries.

### Account examples (informative)

A traditional account embeds a P-256 key in a 40 B single-signature script. A native post-quantum account commits to a scheme and key in a 39 B generic script. Both can pay directly and change address when the key changes. A SmartAccount binds an account ID in a 60 B proxy. It can start with ML-DSA-65 and keep its address through rotation. All three can pay their own GAS as `Signers[0]`. The generic template also supports ECDSA. Wallets can display the account type and active scheme separately. A post-quantum SmartAccount is a SmartAccount using post-quantum authorization. Moving an existing balance to a different address requires a transfer.

## Specification

Related drafts pending NEP numbering: [Post-Quantum Native Verification Script](https://github.com/neo-project/proposals/issues/246), [SmartAccount Verification Script](https://github.com/neo-project/proposals/issues/256), [SmartAccount Witness-First Native Account](https://github.com/neo-project/proposals/issues/247), [Post-Quantum Private Key Encryption](https://github.com/neo-project/proposals/issues/248).

The terms MUST, MUST NOT, SHOULD and MAY have the meanings in RFC 2119. The reference parameter set has `profileDigest = 66d442ce4b7a4ed554b69515413a15adbdc30da6840215094b4bc864777e36d6`. A shared fingerprint does not couple the activation heights.

### 1. Wallet scope

Use the NEP-6 JSON envelope with `version: "1.0"`. The wallet fields `name`, `scrypt`, `accounts` and `extra` retain their NEP-6 meanings. The wallet's scrypt settings apply to conventional NEP-2 entries. The encrypted PQ record specifies its own parameters. This proposal assigns no new private-key prefix.

Process each account independently. An entry without `extra.pqKeystore` follows its existing format. A conventional or externally managed SmartAccount need not contain a PQ record. An unrecognized extension MUST NOT be treated as an available signing key. Exporters SHOULD preserve unrelated extensions and warn before a lossy conversion.

### 2. Account extension

| Field | Required behavior for a PQ entry |
|---|---|
| `address` | A valid N3 Base58Check address, version 0x35. It MUST equal the nonempty `extra.pqKeystore.addressHint`. |
| `label`, `isDefault`, `lock` | Retain the NEP-6 account semantics. |
| `key` | Writers emit JSON null. Readers also accept an omitted key. A PQ secret MUST NOT be serialized as a NEP-2 string. |
| `contract` | The verification contract for this address. A watch-only address may use null as in NEP-6. |
| `extra.scheme` | Integer equal to the record's numeric `schemeId`. Do not set `extra.curve` for PQ entries. |
| `extra.pqKeystore` | The complete `neo-pq-keystore` v1 JSON object. Do not stringify it or change its address hint during import. |

A standalone record with an empty hint cannot be embedded until a bound record has been issued by the key provider. The address hint participates in authenticated encryption. Editing it in place is not a conversion.

### 3. Script and address binding

For an N3 contract descriptor, encode the verification script using standard Base64 as in the N3 NEP-6 implementation. This field and the unpadded base64url fields of the encrypted record use different encodings. For both templates here the script is supplied by the witness and `deployed` is false. A supplied script MUST reproduce the entry's receiving script hash. The parameter descriptions below follow the invocation push order.

| Account | Verification script | Invocation items |
|---|---|---|
| Generic (Track A) | 39 bytes committing to the scheme and public key | Integer scheme ID, public-key bytes, signature bytes |
| SmartAccount | 60 bytes committing to the account ID and native service | One ByteArray proof |

For a Track A account, reconstruct the commitment from the public key when available. For a SmartAccount record, preserve `meta.accountId` as a nonzero, lowercase, 0x-prefixed display UInt160, plus `meta.publicKey` and `meta.keyHash` in lowercase hex. Reconstruct the proxy from the account ID, independent of the current key. The same initial public key can correspond to distinct ordinary and proxy addresses. Wallets MUST NOT merge the two on the basis of a matching key hash.

### 4. Import, export and recovery

1. Decode the wallet and validate the account extension, version and scheme. Report an inconsistent record as an import error for the affected account. Do not fall back to a classical signer.
2. Check the address and any available script and public-key bindings. Watch-only records have null KDF, cipher and payload and include the public key. A watch-only import does not confer signing authority.
3. For a SmartAccount, retain the original identifier and receiving address as a pair. Before presenting a restored key as current authority, follow the [client interoperability rules](https://github.com/neo-project/proposals/issues/249) for live account, roster and generation checks. An offline import alone cannot establish the current authority.
4. Preserve the complete encrypted record and any derivation coordinates when exporting. Never export a mnemonic or unencrypted secret as account metadata. One member's record does not represent a complete threshold quorum.

For accounts using `neo-sa-origin/v1`, preserve the original identity binding across every rotation. The optional profile in [client interoperability](https://github.com/neo-project/proposals/issues/249) allows a wallet to locate that identity from the original mnemonic and passphrase. The encrypted entry for a current signer MUST retain that signer's own scheme and key material. A wallet MUST NOT overwrite them with the origin coordinates or infer current authority from the origin key. This profile adds no mandatory fields to existing NEP-6 files.

### Example of a change of signer (informative)

A wallet opens a SmartAccount with key K1. After a confirmed rotation to K2 it keeps the original network, `meta.accountId` and receiving address together and selects the signing record for K2. It can continue to display the same account and receiving QR code. Retain the backup material necessary to recover K2. Possession of the K1 record alone cannot demonstrate present control. By contrast, replacing the key of a 39-byte Track A account requires a new receiving address. A wallet importing both kinds of address keeps their balances and histories distinct.

### Example of two accounts using the same scheme (informative)

Import an ML-DSA-65 key for a 39-byte native commitment and a backup of a 60-byte SmartAccount proxy. The two records can even refer to the same public key. Match each entry to its verification script and address. Keep the histories and balances separate. For the proxy, look up current authority using the backed-up account ID. A successful key import alone does not establish current authority. If the live record is unavailable, show the saved address and an unconfirmed signing status. Never silently substitute the native commitment address.

## Rationale

NEP-6 already provides an extension object and permits a null key for nonstandard addresses. A wallet can use the same account list for traditional, native PQ and SmartAccount entries. The separate encryption record can be transferred independently of wallet presentation settings.

## Backwards Compatibility

Existing NEP-6 and NEP-2 entries need no conversion. Older clients may show a watch-only entry or ignore the extension. Confirm extension preservation before using an older client to re-export the only backup. The wallet extension changes no consensus parameter or address.

## Test Cases

### TC-1. Complete wallet file

This public, deterministic example embeds the encrypted-record test case from the private key encryption proposal. It is for interoperability tests only.

```json
{
  "name": "N3 native witness fixture",
  "version": "1.0",
  "scrypt": {
    "n": 16384,
    "r": 8,
    "p": 8
  },
  "accounts": [
    {
      "address": "NYu4LAN2eQexnjDUbVqMYLizhdqJjLhNt6",
      "label": "ML-DSA-65 public test fixture",
      "isDefault": true,
      "lock": false,
      "key": null,
      "contract": {
        "script": "DCBnuDA7Oy1tNqOnp9OrOcTjXldbFDLYQaSZD7n4T3c/x0EtnEEy",
        "parameters": [
          {
            "name": "schemeId",
            "type": "Integer"
          },
          {
            "name": "publicKey",
            "type": "ByteArray"
          },
          {
            "name": "signature",
            "type": "ByteArray"
          }
        ],
        "deployed": false
      },
      "extra": {
        "scheme": 4,
        "pqKeystore": {
          "magic": "neo-pq-keystore",
          "version": 1,
          "schemeId": 4,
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
            "data": "nT_vpVD4fqT5RyU56aqIU4NJ78PR6_VT_0Vt2swUF4skidIAMWRb26ClS-BnI8-c"
          },
          "addressHint": "NYu4LAN2eQexnjDUbVqMYLizhdqJjLhNt6",
          "meta": {
            "label": "seed-mode KAT"
          }
        }
      }
    }
  ],
  "extra": null
}
```

Expected result: one native PQ account, scheme 4, a 39-byte verification script and the address `NYu4LAN2eQexnjDUbVqMYLizhdqJjLhNt6`. Re-exporting must preserve the encrypted record.

### TC-2. Proxy and rotation

For wire ID `304ff3eefb36ed085b8f785dca5dc3afd7fcfe2c` the display value is `0x2cfefcd7afc35dca5d788f5b08ed36fbeef34f30`. The expected receiving address is `NcPhtxey1bKhrn31BFPXd8xnpFFQhuavov`. Replacing the custody key leaves this address and the stored identifier unchanged. The Track A address of the initial key, `Ng1qqttnacsrrihgAQ1ZUNETZDcGUATtLK`, is a separate account.

### TC-3. Inconsistent entries

Reject a different numeric scheme, an empty or mismatched embedded address hint, a non-null PQ `key`, or an `extra.curve` override. Preserve a traditional NEP-6 entry in a mixed wallet. The structural check alone does not decrypt a key or establish live authority.

## Implementations

The reference module `shared/pqKeystore.mjs` provides `validateNep6PqAccountEntry` for entry checks and `verifyKeystoreAddressBinding` for address binding. The SDK supplies the script builders. The example illustrates a full file, while these helpers cover individual entries and bindings.
