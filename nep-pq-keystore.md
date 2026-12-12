```text
NEP: <to be assigned>
Title: Post-Quantum Key Derivation and Keystore
Author: Jimmy Liao
Discussions-To: https://github.com/neo-project/proposals/issues/248
Status: Draft
Type: Standard
Created: 2026-12-11
Requires: 2, 6
```

## Abstract

This NEP defines how a wallet derives, stores and restores post-quantum signing keys. A versioned record distinguishes a reproducible seed, an expanded secret key, an external reference and a watch-only entry. The scheme identifier determines which representations are supported.

Wallets can associate these records with NEP-6 accounts. They must keep post-quantum seeds out of NEP-2 strings. This is a wallet convention and does not require a node-side keystore. The optional SmartAccount binding records account identity separately from key material.

## Motivation

Classic Neo N3 wallets rely on 32-byte `secp256r1` secrets encoded in NEP-2 `6P` strings and BIP32/SLIP-10 curve derivation. Four structural incompatibilities prevent reusing those formats for post-quantum keys:

1. **Fixed 32-byte NEP-2 envelope and type confusion:** NEP-2 fixes a 32-byte plaintext and uses a 4-byte address hash without an algorithm tag. It cannot hold 1,281-byte Falcon (`06`), 4,032-byte ML-DSA (`04`), or 348,704-byte UOV (`03`) expanded secret keys, and storing a 32-byte PQ seed inside `6P` creates irreversible key-type confusion.
2. **Absence of elliptic-curve public key homomorphism:** Post-quantum signatures lack BIP32-style non-hardened child public-key (`xpub`) derivation. Any wallet claiming `xpub` derivation for PQ addresses generates unspendable scripts.
3. **Platform-dependent randomness in Falcon:** Reference `Falcon-padded-512` (`06`) key generation uses floating-point arithmetic whose rounding can diverge across devices, making seed-only backups hazardous; the full expanded secret key MUST be persisted.
4. **Unified `keyHash` identity across tracks:** Track A 39-byte `VerificationScript` (`0C 20 || keyHash || 41 || 2D 9C 41 32`) and Track B `0x60` storage share the exact scheme-tagged identity `keyHash = SHA256(U8(schemeId) || pk)`, while keystore metadata continues recording `schemeId` and `meta.derivation` for deterministic restoration.

## Specification

Related draft specifications pending NEP numbering: [pq-native-witness](https://github.com/neo-project/proposals/issues/246).

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in RFC 2119. This standard inherits scheme identifiers `0x01`–`0xFF` (launch baseline `01`–`07`), status rules (`REQ-SA-SCHEME-001`..`005`), wire byte order (`REQ-SA-ENC-001`), and `profileDigest = 66d442ce4b7a4ed554b69515413a15adbdc30da6840215094b4bc864777e36d6` (`profile.json`, `1,627` B JCS, `REQ-SA-ENC-004`..`005`) from `nep-pq-native-witness`. Future activated post-quantum schemes (`>= 0x08`, `!= 0x05`) plug directly into `neo-pq-seed/v1` via their assigned 1-byte `schemeId` without altering the 88-byte derivation preimage or keystore envelope format.

The SmartAccount fields below apply only when a wallet opts into [SmartAccount](https://github.com/neo-project/proposals/issues/247). Ordinary witness wallets can implement this format without the service. The related [client draft](https://github.com/neo-project/proposals/issues/249) describes account recovery after rotation.

### 1. Custody Separation and Zero Node Keystore (`REQ-SA-WALLET-001`)

1. **Zero node-side PQ keystore:** Consensus nodes and node RPC daemons MUST NOT persist post-quantum private keys or embed PQ seeds inside NEP-2 encrypted payloads. Key generation, mnemonic storage, and encrypted backups belong strictly in wallets and dedicated signers.
2. **Strict NEP-2 prohibition:** Wallets MUST NOT encode a PQ seed (`xi`), `rootSeed`, or PQ secret key inside a NEP-2 `6P` payload, MUST NOT repurpose NEP-2's `0xE0` header flag, and MUST NOT infer PQ schemes from NEP-2's 4-byte address hash. Classic `01`/`02` keys MAY continue using NEP-2 unchanged.
3. **Permanent rejection of scheme `05`:** Scheme `05` (`FN-DSA-512-reserved`) MUST be rejected across derivation, keystore parsing, and serialization.
4. **No silent classic downgrade:** If a target PQ scheme is unavailable or `Reserved`, key generation or recovery MUST fail explicitly rather than falling back to `01`/`02`.

### 2. Scheme Derivation & Backup Classification

| `schemeId` | Scheme | Derivation Layer | Canonical Backup Mode | Expanded Secret Key (B) |
|---:|---|---|---|---:|
| `01` | `secp256r1-SHA256-prehashed` | BIP32/SLIP-10 | Classic ecosystem / NEP-2 | 32 |
| `02` | `secp256k1-SHA256-prehashed` | BIP32/SLIP-10 | Classic ecosystem / NEP-2 | 32 |
| `03` | `UOV-Is-pkc-OV16-160-64` | `neo-pq-seed/v1` | `seed` (32 B; or `ref` if `sk` cached) | 348,704 (32 B seed / 16 B salt) |
| `04` | `ML-DSA-65-pure` (FIPS 204) | `neo-pq-seed/v1` | `seed` (32 B, default PQC) | 4,032 |
| `05` | `FN-DSA-512-reserved` | Prohibited | Prohibited | — |
| `06` | `Falcon-padded-512` | `neo-pq-seed/v1` | **Mandatory `sk`** (`ref` allowed); MUST NOT rebuild from seed | 1,281 |
| `07` | `SLH-DSA-SHA2-128s-pure` (FIPS 205) | `neo-pq-seed/v1` | `seed` (32 B or 48/64 B standard `sk`) | 48 / 64 |

### 3. Mnemonic Layer & Flat Derivation (`neo-pq-seed/v1`)

#### 3.1 Mnemonic and `rootSeed`

1. **BIP39 English wordlist:** Wallets MUST use the canonical 2,048-word BIP39 English wordlist pinned by SHA-256 `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`, MUST verify the checksum strictly, and MUST NOT substitute alternative wordlists silently.
2. **Entropy floor:** Valid mnemonic lengths are `12`, `15`, `18`, `21`, and `24` words; newly created wallets MUST default to `24` words (256 bits). When ML-DSA-65 (`04`, NIST level 3) is active, wallets SHOULD advise `>= 18` words and MUST display an un-preselected explicit warning for `< 18` words.
3. **`rootSeed` computation:** Identical to BIP39 with NFKD normalization:
   ```text
   rootSeed = PBKDF2-HMAC-SHA512(password = NFKD(mnemonic), salt = "mnemonic" + NFKD(passphrase), iterations = 2048, dkLen = 64)
   ```
4. **Passphrase isolation:** Wallets MUST NOT derive `rootSeed` directly from an account password/PIN and MUST NOT reuse the `neo-pq-keystore` encryption passphrase as the BIP39 passphrase silently.

#### 3.2 Flat Domain-Separated `SHAKE256` Derivation (`neo-pq-seed/v1`)

For PQ schemes `{03, 04, 06, 07}`, derive the 32-byte seed `xi`:

```text
xi(schemeId, account, index) =
  SHAKE256( U8(14) || UTF8("neo-pq-seed/v1") || U8(schemeId)
            || U32BE(account) || U32BE(index) || rootSeed(64 B), 32 bytes )
```

Preimage layout MUST be exact **88 bytes**:

| Offset | Length | Field | Constraint |
|---:|---:|---|---|
| `0` | `1` | `labelLen` | `0x0E` (14); any other length rejected |
| `1` | `14` | `label` | Exact ASCII `"neo-pq-seed/v1"` |
| `15` | `1` | `schemeId` | Registered PQ scheme (`0x03`, `0x04`, `0x06`, `0x07`, or future PQ scheme `0x08..0xFF`); `01`/`02`/`05`/zero rejected |
| `16` | `4` | `account` | `U32BE` |
| `20` | `4` | `index` | `U32BE` |
| `24` | `64` | `rootSeed` | 64-byte BIP39 output |

- **Deterministic keygen binding:** Scheme `04` MUST pass `xi` directly as the 32-byte seed to FIPS 204 `ML-DSA.KeyGen_internal` (pure mode, empty context `""`). Scheme `03` passes `xi` to UOV-Is-pkc `pkc` keygen. Scheme `07` (`SLH-DSA-SHA2-128s-pure`) expands `xi` deterministically into the 48-byte FIPS 205 `(SK.seed[16] || SK.prf[16] || PK.seed[16])` input via `SHAKE256(U8(17) || UTF8("neo-pq-slh128s/v1") || xi(32 B), 48 bytes)`. Ad-hoc intermediate hashes between `xi` and standardized keygen are forbidden.
- **No PQ `xpub` derivation:** Wallets MUST NOT expose child public-key (`xpub`) derivation for schemes `03`–`07`. Any BIP32-like path label MAY act strictly as a display alias over `(schemeId, account, index)`.
- **Backup mode enforcement:** Rebuilding `03`, `04`, or `07` from `xi` MUST cross-check derived `pk` against stored address / `keyHash` / live `getAccount` (`nep-smartaccount-client-interop`). Wallets MUST refuse seed-only rebuilds for Falcon (`06`) during account recovery and restore `06` strictly from `sk`/`ref` records.
- **Orthogonal root protection:** SLIP-39 Shamir sharing or BIP-85 entropy derivation MAY wrap `rootSeed` orthogonally if explicitly tagged on export and strictly matched on import.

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

- **`seed`:** `payload.data` encrypts 32-byte `xi` (plus for `07`, `{48, 64}`-byte `SLH-DSA` `sk` or derived 32-byte seed).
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

- **NEP-6 (`accounts[]`):** Keep standard NEP-6 fields (`address`, `label`, `isDefault`, `lock`, `contract`), embed the `neo-pq-keystore` v1 object under `accounts[].extra.pqKeystore` (alongside numeric `accounts[].extra.scheme == schemeId`), verify `accounts[].address == pqKeystore.addressHint` whenever `addressHint != ""`, leave `accounts[].key` null/absent for PQ accounts, and never extend `extra.curve`, `0xE1`, or WIF `0x88` flags to PQ schemes.
- **Future encapsulation:** Version 1 requires no KEM processing. A future format would need to define its own recipient binding and envelope encoding. TLS hybrid key agreement (RFC 10024) does not specify a wallet backup format.

## Rationale

Separating `neo-pq-keystore` into its own Layer-2 NEP isolates mnemonic/container cryptography cleanly from both Layer-0/Layer-1 consensus and application-level dApp/hardware UX. Using length-prefixed flat `SHAKE256` (`neo-pq-seed/v1`) provides deterministic domain-separated generation across all PQ families without fragile elliptic-curve assumptions. Storing full expanded `sk` bytes for `Falcon-padded-512` (`06`) prevents cross-platform floating-point recovery loss, while canonical RFC 8785 JCS AAD guarantees header integrity without duplicating encryption wrappers.

## Backwards Compatibility

Existing NEP-2 (`6P`) strings, BIP32/SLIP-10 ECDSA accounts, and NEP-6 classic entries remain completely unaffected. Placing PQ keystore payloads under NEP-6 `accounts[].extra` maintains structural compatibility with existing NEP-6 parsers while clearly isolating PQ secrets from `6P` parsers. Zero consensus rules, transaction bytes, or `profileDigest` fields are modified.

## Test Cases

All KATs below match the reference test vectors verified across BIP39, `SHAKE256`, Argon2id, AES-256-GCM, and FIPS 204 `ML-DSA.KeyGen_internal`.

### TC-1: BIP39 and Flat `neo-pq-seed/v1` Derivation Vectors

Official BIP39 vector (`"abandon " * 11 + "about"`): passphrase `"TREZOR"` -> `rootSeed = c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04`; empty passphrase -> `5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4`.

Primary 24-word fixture (entropy `ff * 32`, empty passphrase):

```text
mnemonic = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote"
rootSeed = e28a37058c7f5112ec9e16a3437cf363a2572d70b6ceb3b6965447623d620f14
           d06bb321a26b33ec15fcd84a3b5ddfd5520e230c924c87aaa0d559749e044fef
```

Derived 32-byte `xi(schemeId, account, index)` outputs:

| `schemeId` | `account` | `index` | `xi` (32 B, hex) |
|---:|---:|---:|---|
| `03` | `0` | `0` | `a7a6c15ac481e1ae667e8dbd154b8103ad464a6ce8d066e765fb496cd7dce1fb` |
| `03` | `0` | `1` | `deabdf224ec1a3ee7fe3967268095db878689be4c724896b32622f691b9ba7a9` |
| `03` | `1` | `0` | `320ffa51ce6078cc882e9e353d2011ec1991f7c1201f3bbdd4dc5451f20f1985` |
| `03` | `1` | `1` | `cca09f2fe4b26be9e42d86d23413c7b69636a1b654d42e860a96e67aef8117f4` |
| `04` | `0` | `0` | `428a20b8daec6fd13d137668bbd6219a8d19b8b975d47a0bc4330e78161f78ab` |
| `04` | `0` | `1` | `5610501be6659e4b5423097c904a2e14f6c3608a75b1fe3a04c85e24cd4652e5` |
| `04` | `1` | `0` | `d7eb9c9122161513c89d5ff1e47255e1e1b4f92b87c000476a546f09e0a2fcf4` |
| `04` | `1` | `1` | `7aae689ea662045f5f62c4098c5c6a785299a39fcc45033fb12e62d8e1add445` |
| `06` | `0` | `0` | `a2c3843c3e4330f4e34a099075d8e12b6709e86d594aaa9b5a7fe368607df1c6` |
| `06` | `0` | `1` | `81d758ac3176f459fe271e2e21a36d228e873537a2499ee8fb4b8ad7d53ae44e` |
| `06` | `1` | `0` | `d00d18f5d2999e533e699f9b48cc3636d23abcb95905313b1a6e2130120140e8` |
| `06` | `1` | `1` | `5b4a6fb2fe9fe8b7b4e1a4aade06ae1e37e8a7468691e4b4fd06c8a9c96234f1` |
| `07` | `0` | `0` | `7d4004224400e22f0c97a82183f10f4a9a462c8fc2f6c482f59b1a2637c77ef2` |
| `07` | `0` | `1` | `934fa2505521251b2a97c7e0453adc53d34ee91f18caed7e8c9df4806ead75f0` |
| `07` | `1` | `0` | `1e50ea0823bb016da5d5132c91df39a6e41618616dae93adf6514ba43ae48187` |
| `07` | `1` | `1` | `1da7a9de600f753641c7901a9659ac9e6a1ad695700cf3ad38e9e8cfbb4a8486` |

Scheme `04` (`ML-DSA.KeyGen_internal`) from `xi(04, 0, 0)` produces a 1,952-byte public key with prefix `55a7128b697017918bdfc2430d8e5e292138abf0ea62c75f58938cafee5ae3d5`, `SHA256(pk) = 5ae25477e0a9fcae12f3785c58298a26678961d7ca3cc5f5e9633b90c51e3c61`, `keyHash = 67b8303b3b2d6d36a3a7a7d3ab39c4e35e575b1432d841a4990fb9f84f773fc7`, and Track A Base58Check address `NYu4LAN2eQexnjDUbVqMYLizhdqJjLhNt6`. Scheme `07` (`SLH-DSA-SHA2-128s-pure`) from `xi(07, 0, 0)` via `neo-pq-slh128s/v1` produces 32-byte public key `7952912b20e28324a404e7b198652dad6ed020dc88c065e8191a3aa40131a7bd`.

### TC-2: `neo-pq-keystore` v1 Container KATs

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

### TC-3: Negative Rejection Vectors

1. Reject `01`, `02`, or `05` in `neo-pq-seed/v1`; reject non-`0x0E` label lengths or preimages != `88` B.
2. Reject any attempt to rebuild `Falcon-padded-512` (`06`) keys from `xi` for account restore.
3. Reject PQ key/seed imports or exports inside NEP-2 `6P` strings (`profileDigest`: `66d442ce4b7a4ed554b69515413a15adbdc30da6840215094b4bc864777e36d6`).
4. Reject AAD tampering (mutating `addressHint`, `schemeId`, `params`, or ciphertext), KDF floors below `(m=19456, t=2, p=1)`, or compression markers before decryption.

## Implementations

This draft makes no deployment claim. Reference `neo-pq-seed/v1`, `neo-pq-slh128s/v1`, `neo-pq-keystore` v1 encryptor/decryptor, and NEP-2 exclusion tests are identified by local paths in `neo-os-aa` (`shared/pqKeystore.mjs`, `sdk/js/src/native/`, `tests/SmartAccount.Native.Tests/UT_SmartAccount_VectorsAndAbi.cs`).
