```text
NEP: <to be assigned>
Title: Post-Quantum Private Key Encryption
Author: Jimmy Liao
Discussions-To: https://github.com/neo-project/proposals/issues/248
Status: Draft
Type: Standard
Created: 2026-12-11
Requires: 2
```

## Abstract

This proposal defines `neo-pq-keystore` v1, a portable JSON record for password-encrypted post-quantum signing keys used with Neo N3 `HF_Iara`. It supports seed, expanded private-key, external reference, and watch-only records, binding version, algorithm, KDF parameters, payload mode, and address hint under Argon2id and AES-256-GCM authenticated encryption. The same record can stand alone or be embedded in a NEP-6 wallet entry.

## Motivation

Neo N3's `HF_Iara` post-quantum algorithms have very different secret-key formats: a `32`-byte seed or `348,704`-byte expanded key for `uov-is-pkc`, a PKCS#8 DER key for `falcon-padded-1024`, and a `270`-byte key (or experimental `48`-byte entropy) for `sqisign-i`. Length alone cannot identify the algorithm or recovery procedure. Separating `neo-pq-keystore` from NEP-2 leaves existing `6P` strings unchanged while preventing silent algorithm confusion.

## Specification

Related drafts pending NEP numbering: [Post-Quantum Signature Algorithms for Neo N3](https://github.com/neo-project/proposals/issues/246), [Post-Quantum Wallet Key Derivation](https://github.com/neo-project/proposals/issues/258), [SmartAccount Verification Script](https://github.com/neo-project/proposals/issues/256).

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in RFC 2119.

### 1. Custody Separation and Zero Node Keystore

1. **Zero node-side PQ keystore:** Consensus nodes and node RPC daemons MUST NOT persist post-quantum private keys or embed post-quantum seeds inside NEP-2 payloads. Key generation, mnemonic storage, and encrypted backups belong strictly in wallets and dedicated signers.
2. **Strict NEP-2 prohibition:** Wallets MUST NOT encode a post-quantum seed, BIP39 `rootSeed`, or post-quantum private key inside a NEP-2 `6P` string, MUST NOT repurpose NEP-2's `0xE0` flag, and MUST NOT infer algorithms from NEP-2's address checksum. Classical keys (`secp256r1`, `secp256k1`) MAY continue using NEP-2 unchanged.
3. **No silent classic downgrade:** If a requested post-quantum algorithm is unavailable, key generation and recovery MUST fail explicitly rather than falling back to a classical algorithm.

### 2. Schema and Encodings (`neo-pq-keystore` v1)

A `neo-pq-keystore` v1 document is a UTF-8 JSON object with exact top-level fields:

| Field | Type | Constraint |
|---|---|---|
| `magic` | string | Exact `"neo-pq-keystore"` |
| `version` | integer | Exact `1`; reject unknown versions |
| `algorithm` | string | Canonical lowercase identifier: `"falcon-padded-1024"`, `"uov-is-pkc"`, `"sqisign-i"`, or classical (`"secp256r1"`, `"secp256k1"`, `"ed25519"`) for watch-only/metadata |
| `kdf` | object or null | `{"alg":"argon2id","params":{"m":...,"t":...,"p":...},"salt":<16 B base64url>}`; `null` iff watch-only |
| `cipher` | object or null | `{"alg":"AES-256-GCM","nonce":<12 B base64url>}`; `null` iff watch-only |
| `payload` | object or null | `{"mode":"seed"\|"sk"\|"ref", ...}`; `null` iff watch-only |
| `addressHint` | string | Neo N3 Base58Check (`0x35 \|\| wire20`) address; `""` allowed only for standalone unbound records |
| `meta` | object | Metadata object (see Section 5) |

All binary fields (`salt`, `nonce`, `payload.data = ciphertext || 16 B GCM tag`) MUST use unpadded base64url (RFC 4648 §5). Compression wrappers or markers are forbidden and MUST be rejected before decryption.

### 3. Argon2id Parameters (`RFC 9106`, version `0x13`, 32-byte key)

| Profile | `m` (KiB) | `t` | `p` | Intended Role |
|---|---:|---:|---:|---|
| `desktop` | `2,097,152` | `1` | `4` | Desktop wallets |
| `mobile` | `65,536` | `3` | `4` | Mobile / browser wallets |
| `minimum` | `19,456` | `2` | `1` | Lowest accepted parameter floor |

Before allocating Argon2id working memory or starting key derivation, readers MUST validate the integer parameters against [RFC 9106 §3.1](https://www.rfc-editor.org/rfc/rfc9106.html#section-3.1) and enforce documented local upper bounds on `m`, `t`, `p` and estimated work (`m * t`). If a calculation overflows or a local bound is exceeded, readers MUST reject the operation with a resource-limit error. Readers MUST NOT reduce parameters to fit the budget.

Within these limits, readers MUST accept parameters meeting either the `desktop` floor (`m >= 2,097,152`, `t >= 1`, `p >= 4`) or the `minimum` floor (`m >= 19,456`, `t >= 2`, `p >= 1`) and MUST reject weaker parameters with an upgrade prompt. Readers MUST pass the UTF-8 bytes of `NFKC(password)` to Argon2id.

### 4. Payload Modes and Canonical AES-256-GCM AAD

| `algorithm` | Allowed `payload.mode` Values | Plaintext Format |
|---|---|---|
| `uov-is-pkc` | `seed`, `sk`, `ref` | `32` B seed (`seed`), or `348,704` B expanded secret key (`sk`) |
| `falcon-padded-1024` | `sk`, `ref` | Bouncy Castle Falcon-1024 PKCS#8 DER (`sk`); `seed` MUST be rejected |
| `sqisign-i` | `sk`, `ref`, `seed` (experimental) | `270` B secret key (`sk`), or `48` B CTR-DRBG entropy (`seed`) |

- **`ref` mode:** Carries `payload.uri` and `payload.sha256` (lowercase hex SHA-256 over the exact RFC 8785 JCS UTF-8 bytes of the referenced inner `sk`-mode `neo-pq-keystore` v1 record). The referenced record's `algorithm`, `addressHint`, `kdf`, `cipher`, and `meta.{publicKeyHash, accountId}` MUST match verbatim; independent records MUST NOT reuse `(salt, nonce)`.

Encryption uses AES-256-GCM with a fresh random 12-byte nonce per encryption and canonical associated data (including `payload.mode` so ciphertext cannot be reinterpreted across modes):

```text
AAD = UTF8("neo-pq-keystore")
      || U8(version)
      || U8(len(algorithm)) || UTF8(algorithm)
      || JCS({"m":m,"p":p,"t":t})
      || U8(len(payload.mode)) || UTF8(payload.mode)
      || UTF8(addressHint)
```

Changes to `version`, `algorithm`, KDF parameters, `payload.mode`, or `addressHint` that pass input validation MUST fail GCM authentication. Non-cryptographic label edits inside `meta` remain valid.

### 5. Watch-Only Records and Account Binding

Watch-only records set `kdf: null`, `cipher: null`, `payload: null` and MUST include `meta.publicKey` (for keys `<= 4,096` bytes) or `meta.publicKeyHash`.

Standard `meta` fields:

- `publicKeyHash`: Required `64`-char lowercase hex `SHA256(publicKey)`.
- `publicKey`: Lowercase hex public key. Required for keys `<= 4,096` bytes (`falcon-padded-1024`, `sqisign-i`, classical); OPTIONAL for `uov-is-pkc` (`66,576` B) when `publicKeyHash` is present.
- `accountId`: For `SmartAccount`-bound records, `0x`-prefixed display-order `UInt160` (`Hash160(initialVerificationScript)` reversed for display). Decryptors MUST verify locally that `addressHint == Base58Check(0x35 || Hash160(CreateProxyScript(wire(accountId))))`, and verify live control online via `SmartAccount.getVerificationScript(accountId)`.
- `derivation`: Optional `{"layer":"neo-pq-seed/v1","account":u32,"index":u32}`.
- `label`: Optional human-readable label.

Standalone unbound records MAY use `addressHint: ""`. Embedded NEP-6 wallet records MUST follow [NEP-6 Wallets for PQ and SmartAccount](https://github.com/neo-project/proposals/issues/257), which requires a non-empty `addressHint` equal to the wallet entry's `address`.

## Rationale

Binding `algorithm` and `payload.mode` into AES-256-GCM AAD prevents cross-algorithm and cross-mode substitution (such as presenting a `32`-byte `seed` ciphertext as a `sk` payload). Making `meta.publicKey` optional for `66,576`-byte `uov-is-pkc` keys avoids bloating wallet JSON files to ~133 KB per entry while preserving cryptographic binding via `meta.publicKeyHash` and `meta.accountId`.

## Backwards Compatibility

Existing NEP-2 (`6P`) strings, classical BIP32/SLIP-10 accounts, and legacy NEP-6 entries remain unaffected.

## Test Cases

All fixtures below use public test data only. Fixed parameters: `password = "correct horse battery staple"`, `salt = 000102030405060708090a0b0c0d0e0f` (`16` B), `nonce = 000102030405060708090a0b` (`12` B), `params = {"m":19456,"t":2,"p":1}` -> Argon2id derived key `818259b6310026a8e0dbac5d2e6927abcfdb07b32258fac4f61b18b80f929085`. Always generate fresh random salt and nonce in production.

### TC-1: `uov-is-pkc` `seed`-Mode Record

Encrypts `seed("uov-is-pkc", 0, 0) = fd2001184f65539c270c1d7a17bf430944618b2376f5ebc70e7fe3a4de7b86aa` for an existing SmartAccount. The account ID is fixed for this fixture, even if the current signing key was installed by rotation. The encrypted record authenticates the corresponding address.

```json
{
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
```

### TC-2: `sk`, `ref`, and Watch-Only Records

- **`uov-is-pkc` `sk` mode:** Encrypting the `348,704`-byte expanded private key from `seed("uov-is-pkc", 0, 0)` with the same KAT parameters, `addressHint`, and `meta` (`label = "UOV-Is-pkc expanded sk KAT"`) yields a `348,720`-byte ciphertext (`SHA256 = 4f9f389620c4642a7773178857d11d93ee724b5447b71f5507018e135dc93fd1`). Its `ref` digest (SHA-256 over RFC 8785 JCS UTF-8 bytes of the full record) is `367256bce032977e6062889a5dfb0ef41a3128b162b480407d5a07fc0194b52e`.
- **`falcon-padded-1024` `sk` mode:** Deterministic PKCS#8 DER key (`4,140` B, `SHA256(sk) = 58dd141fcd56a3983debb270dde474120a041bf8b56e12960c58594c90db8a3d`, `SHA256(pk) = 2c433a3a7032e8e9fde0d2ab82d1b4d53698078a9c37f7877d12536943fb9adf`) bound to SmartAccount `accountId = 0x58b3f424fc80f51a41a9c0b6ada2cb3e1905ca2e` (`addressHint = NegSR94zw732HGLdDiWLD8LL9SGYQwGr8S`, `label = "Falcon-padded-1024 PKCS#8 sk KAT"`): `4,156`-byte ciphertext (`SHA256 = d8792fd64f3956be381fd888472a3e4d8e2260ef54bb4fec89a32094fd40be59`). Its `ref` JCS SHA-256 is `fd839c2af5f8d5245afebb65ce8fc727bc1418f70ecbccb2ed57990539c758fe`.
- **Watch-only (`secp256r1`):** Bound to the 105-byte controller in TC-1 of SmartAccount Verification Script (`NNpWz5uVRAjH8E4Cfoi641RetsFYuvWwuc`):

```json
{
  "magic": "neo-pq-keystore",
  "version": 1,
  "algorithm": "secp256r1",
  "kdf": null,
  "cipher": null,
  "payload": null,
  "addressHint": "NNpWz5uVRAjH8E4Cfoi641RetsFYuvWwuc",
  "meta": {
    "publicKey": "03b209fd4f53a7170ea4444e0cb0a6bb6a53c2bd016926989cf85f9b0fba17a70c",
    "publicKeyHash": "0c2c4a7f314a6651197a79403b5706cc7dbc45e1433c044acd0a179b899609ba",
    "accountId": "0xdcc05c99cb07b30da1ad3ac9621a0943c2225301",
    "label": "secp256r1 watch-only fixture"
  }
}
```

### TC-3: Rejection Cases

1. Change `payload.mode`, `algorithm`, `addressHint`, `version`, or KDF `params` in TC-1. Reject the record during input validation or, if it passes those checks, on GCM tag verification.
2. Reject `payload.mode = "seed"` when `algorithm = "falcon-padded-1024"`.
3. Reject KDF parameters meeting neither floor in Section 3, compression wrappers, unknown `version`, or post-quantum secrets wrapped in NEP-2 `6P`.
4. Set test limits so each bound can be exercised independently. Accept otherwise valid parameters exactly at each bound. Exceed each bound in turn, including the work bound with all three parameters individually within limits. On excess or arithmetic overflow, report a resource-limit error without allocating Argon2id working memory or invoking the KDF.

## Implementations

Test vectors above were generated and round-trip verified with Argon2id (`RFC 9106`, version `0x13`), AES-256-GCM, and `Neo.Cryptography.PostQuantum` ([PR #4929](https://github.com/neo-project/neo/pull/4929), [PR #5015](https://github.com/neo-project/neo/pull/5015)).
