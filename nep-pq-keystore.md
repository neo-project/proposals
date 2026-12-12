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

This proposal defines `neo-pq-keystore` v1, a portable record for password-encrypted post-quantum signing keys. It specifies how to store a seed, an expanded private key or a reference to an encrypted record. It also defines a watch-only variant. The same record can be used independently or embedded in a wallet.

## Motivation

A signing scheme can require a 32-byte seed or a much larger expanded private key. Length alone cannot identify the algorithm or the recovery procedure. The format binds an explicit scheme and address hint to the encrypted payload and leaves existing NEP-2 strings unchanged.

## Specification

Related drafts pending NEP numbering: [Post-Quantum Native Verification Script](https://github.com/neo-project/proposals/issues/246), [Post-Quantum Wallet Key Derivation](https://github.com/neo-project/proposals/issues/258).

The terms MUST, MUST NOT, SHOULD and MAY have the meanings in RFC 2119. The reference parameter set has `profileDigest = 66d442ce4b7a4ed554b69515413a15adbdc30da6840215094b4bc864777e36d6`. A shared fingerprint does not couple the activation heights.

The SmartAccount fields below apply only when a wallet opts into [SmartAccount](https://github.com/neo-project/proposals/issues/247). Ordinary witness wallets can implement this format without the service. The related [client draft](https://github.com/neo-project/proposals/issues/249) describes account recovery after rotation.

### 1. Custody Separation and Zero Node Keystore (`REQ-SA-WALLET-001`)

1. **Zero node-side PQ keystore:** Consensus nodes and node RPC daemons MUST NOT persist post-quantum private keys or embed PQ seeds inside NEP-2 encrypted payloads. Key generation, mnemonic storage, and encrypted backups belong strictly in wallets and dedicated signers.
2. **Strict NEP-2 prohibition:** Wallets MUST NOT encode a PQ seed (`xi`), `rootSeed`, or PQ secret key inside a NEP-2 `6P` payload, MUST NOT repurpose NEP-2's `0xE0` header flag, and MUST NOT infer PQ schemes from NEP-2's 4-byte address hash. Classic `01`/`02` keys MAY continue using NEP-2 unchanged.
3. **Permanent rejection of scheme `05`:** Scheme `05` (`FN-DSA-512-reserved`) MUST be rejected across derivation, keystore parsing, and serialization.
4. **No silent classic downgrade:** If a target PQ scheme is unavailable or `Reserved`, key generation or recovery MUST fail explicitly rather than falling back to `01`/`02`.

### 2. Key material

The [key derivation draft](https://github.com/neo-project/proposals/issues/258) specifies recovery from a mnemonic and per-scheme backup requirements. A seed payload is always 32 bytes. Scheme 06 requires an expanded key or an external reference to one. A scheme 07 expanded key uses `sk` mode, with 48 or 64 bytes. The availability of a format does not authorize a reserved scheme on a network.

### 3. Container boundaries

The record has its own encryption parameters. It does not inherit the surrounding wallet's scrypt settings. A reference refers to an encrypted inner record, while a watch-only record carries no secret. A standalone, unbound record can have an empty address hint. Embedded records follow the [wallet file proposal](https://github.com/neo-project/proposals/issues/257).

### 4. Encrypted Key Container (`neo-pq-keystore` v1)

#### 4.1 Schema & Encodings

A `neo-pq-keystore` v1 document is a UTF-8 JSON object with exact top-level fields:

| Field | Type | Constraint |
|---|---|---|
| `magic` | string | Exact `"neo-pq-keystore"` |
| `version` | integer | Exact `1`; reject unknown versions |
| `schemeId` | integer | Active/supported scheme in `{1, 2, 3, 4, 6, 7}` or `0x08..0xFF`; `0` and `5` rejected |
| `kdf` | object or null | `{"alg":"argon2id","params":{"m":...,"t":...,"p":...},"salt":<16 B base64url>}`; `null` iff watch-only |
| `cipher` | object or null | `{"alg":"AES-256-GCM","nonce":<12 B base64url>}`; `null` iff watch-only |
| `payload` | object or null | `{"mode":"seed"\|"sk"\|"ref", ...}`; `null` iff watch-only |
| `addressHint` | string | Neo N3 Base58Check (`0x35 \|\| wire20`) address (`""` allowed only when unbound) |
| `meta` | object | Carries lowercase hex `publicKey`, lowercase hex `keyHash`, `0x`-prefixed display `UInt160` `accountId` (for SmartAccount custody), optional `derivation` (`{"layer":"neo-pq-seed/v1","account":u32,"index":u32}`), `label` |

All binary fields (`salt`, `nonce`, `payload.data = ciphertext || 16 B GCM tag`) MUST use unpadded base64url (RFC 4648 §5). Compression wrappers or markers are strictly forbidden (preventing compression side-channel leaks) and MUST be rejected before decryption.

#### 4.2 Argon2id Parameters (`RFC 9106`, version `0x13`, 32-byte key)

| Profile | `m` (KiB) | `t` | `p` | Intended Role |
|---|---:|---:|---:|---|
| `desktop` | 2,097,152 | 1 | 4 | Desktop wallets |
| `mobile` | 65,536 | 3 | 4 | Mobile / browser wallets |
| `minimum` | 19,456 | 2 | 1 | Lowest accepted parameter floor |

Readers MUST pass UTF-8 bytes of `NFKC(password)` to Argon2id, MUST accept records meeting either the RFC 9106 high-memory `desktop` floor (`m >= 2,097,152`, `t >= 1`, `p >= 4`) or the general `minimum` floor (`m >= 19,456`, `t >= 2`, `p >= 1`), and MUST reject weaker KDF records with an explicit upgrade prompt.

#### 4.3 Payload Modes & Canonical AES-256-GCM AAD

- **`seed`:** `payload.data` encrypts exactly 32 bytes of `xi`.
- **`sk`:** `payload.data` encrypts full expanded secret key (mandatory for `06`; `{48, 64}` B accepted for `07`; MUST support at least `348,704` B plaintext for future UOV).
- **`ref`:** `payload.uri` + `payload.sha256` (lowercase hex SHA-256 over the exact RFC 8785 JCS UTF-8 bytes of the referenced inner `sk`-mode `neo-pq-keystore` v1 record whose `schemeId`, `addressHint`, `kdf`, `cipher`, and `meta.{publicKey, keyHash, accountId}` bindings MUST match verbatim—including never reusing copied `(salt, nonce)` bytes across independent records; any mismatch fails closed).

Encryption uses AES-256-GCM with unique random 12-byte nonces (never reused under the same derived key) and canonical AAD:

```text
AAD = UTF8("neo-pq-keystore") || U8(version) || U8(schemeId)
      || JCS({"m":m,"p":p,"t":t}) || UTF8(addressHint)
```

Mutating `schemeId`, `version`, KDF parameters, or `addressHint` MUST fail GCM tag authentication, whereas non-cryptographic label edits in `meta` remain valid.

#### 4.4 Watch-Only Records, Pinned `meta` Verification, and Track Separation

Watch-only records set `kdf: null`, `cipher: null`, `payload: null` and MUST include `meta.publicKey`. Readers MUST enforce strict path verification:

- **Track A (stateless witness):** Verify `addressHint == Base58Check(0x35 || ScriptHash(0C 20 || SHA256(U8(schemeId) || pk) || 41 || 2D 9C 41 32))`.
- **Track B (`SmartAccount` custody):** `meta.publicKey` (hex), `meta.keyHash` (`SHA256(U8(schemeId) || pk)`, hex), and `meta.accountId` (`0x`-prefixed 20-byte display `UInt160`) are REQUIRED, and `meta.derivation = {"layer":"neo-pq-seed/v1","account":<uint32>,"index":<uint32>}` SHOULD be preserved alongside post-rotation backup records so deterministic mnemonic restoration avoids unbounded searches; decryptors MUST verify `addressHint == Base58Check(0x35 || ScriptHash(proxyScript(core20, meta.accountId)))` locally and verify active ownership via `getAccount(accountId)` (or `getstorage(core20, 0x11 || address20)` / `resolveAccountIdFromReceivingAddress` + bounded `(schemeId, account, index)` mnemonic scan when restoring from address-only backup) when online (`nep-smartaccount-client-interop`).

#### 4.5 NEP-6 Wallet Integration and Format Scope

A NEP-6 wallet embeds the object under `accounts[].extra.pqKeystore`. Its nonempty address hint MUST equal the account address. The wallet specification owns the outer envelope, entry rules, script descriptors and import examples.

- **Future encapsulation:** Version 1 requires no KEM processing. A future format would need to define its own recipient binding and envelope encoding. TLS hybrid key agreement (RFC 10024) does not specify a wallet backup format.

## Rationale

A versioned record keeps encryption independent of mnemonic derivation, transport and account presentation. The associated data commits to the scheme, version, KDF parameters and address hint. Human-readable labels can change without changing the encrypted bytes.

## Backwards Compatibility

Existing NEP-2 (`6P`) strings, BIP32/SLIP-10 ECDSA accounts, and NEP-6 classic entries remain completely unaffected. Placing PQ keystore payloads under NEP-6 `accounts[].extra` maintains structural compatibility with existing NEP-6 parsers while clearly isolating PQ secrets from `6P` parsers. Zero consensus rules, transaction bytes, or `profileDigest` fields are modified.

## Test Cases

### TC-1. Encrypted record

Use the public test input `xi(04, 0, 0) = 428a20b8daec6fd13d137668bbd6219a8d19b8b975d47a0bc4330e78161f78ab`. The fixed parameters below are for repeatable tests only.

Shared KDF inputs: `password = "correct horse battery staple"`, `salt = 000102030405060708090a0b0c0d0e0f` (16 B), `nonce = 000102030405060708090a0b` (12 B), `params = {"m":19456,"t":2,"p":1}` -> Argon2id key `818259b6310026a8e0dbac5d2e6927abcfdb07b32258fac4f61b18b80f929085` (encrypting `xi(04, 0, 0)` for `schemeId = 4`):

```json
{
  "magic": "neo-pq-keystore",
  "version": 1,
  "schemeId": 4,
  "kdf": {"alg": "argon2id", "params": {"m": 19456, "t": 2, "p": 1}, "salt": "AAECAwQFBgcICQoLDA0ODw"},
  "cipher": {"alg": "AES-256-GCM", "nonce": "AAECAwQFBgcICQoL"},
  "payload": {"mode": "seed", "data": "nT_vpVD4fqT5RyU56aqIU4NJ78PR6_VT_0Vt2swUF4skidIAMWRb26ClS-BnI8-c"},
  "addressHint": "NYu4LAN2eQexnjDUbVqMYLizhdqJjLhNt6",
  "meta": {"label": "seed-mode KAT"}
}
```

- `sk`-mode 4,032-byte filler (`SHAKE256("neo-pq-test/mldsa-sk-filler", 4032)`, `addressHint = "NYu4LAN2eQexnjDUbVqMYLizhdqJjLhNt6"`, `schemeId = 4`, `meta = {"label": "sk-mode KAT"}`): 4,048-byte ciphertext `SHA256 = 7d34a254866127925bcc5507d2b0df2baf5024ebeb371b269fcec7ea2083709b`.
- `ref`-mode (`schemeId = 4`, `uri = "keystore://local/mldsa-sk.json"`): `sha256 = "07c45dd6dca09c2da18af6de5f6291ad41d2608e3df19ffa4a267669e91e06dd"` over RFC 8785 JCS UTF-8 bytes of the `sk`-mode record above.
- Large-record 348,704-byte UOV filler (`SHAKE256("neo-pq-test/uov-sk-filler", 348704)`, `schemeId = 3`, `addressHint = ""`, `meta = {"label": "uov-sk-mode KAT"}`): 348,720-byte ciphertext `SHA256 = 35a01cfc80d29d977c5fb8d538c2beefc17167ac4331de830fea4940e79b275f`.
- Watch-only KAT (`schemeId = 1`, `kdf: null`, `cipher: null`, `payload: null`, `addressHint = "NQ47j3VVpUSUfXCL8c42RfKFQMCo7uUBgH"`, `meta.keyHash = "f20bb5a541b21aa3c05ed02573de2a7f40d16f3bd6cdc3cd6a5359b3de7dfc7a"`, `meta.publicKey = "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"`).

### TC-2. Rejection cases

1. Reject PQ key/seed imports or exports inside NEP-2 `6P` strings (`profileDigest`: `66d442ce4b7a4ed554b69515413a15adbdc30da6840215094b4bc864777e36d6`).
2. Reject AAD tampering (mutating `addressHint`, `schemeId`, `params`, or ciphertext), KDF floors below `(m=19456, t=2, p=1)`, or compression markers before decryption.

## Implementations

The reference tree provides the v1 record parser and encryption functions in `shared/pqKeystore.mjs` and wallet exports under `sdk/js/src/native/`. The stand-alone record and embedded example use the same test ciphertext.
