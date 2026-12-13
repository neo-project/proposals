```text
NEP: <to be assigned>
Title: Post-Quantum Wallet Key Derivation
Author: Jimmy Liao
Discussions-To: https://github.com/neo-project/proposals/issues/258
Status: Draft
Type: Standard
Created: 2026-12-12
```

## Abstract

This proposal standardizes deterministic post-quantum wallet key derivation from a BIP39 root, a scheme identifier and two unsigned indices. It defines which key types can be recovered from a seed and supplies fixed interoperability examples. An encrypted container or NEP-6 wallet is not required to reproduce the derivation.

## Motivation

Two implementations restoring the same mnemonic need the same byte order, domain label and key-generation inputs. A child public-key path from an elliptic-curve wallet does not specify those details for a post-quantum scheme. Scheme-specific recovery requirements must travel with the key.

## Specification

Related drafts pending NEP numbering: [Post-Quantum Signature Algorithms for Neo N3](https://github.com/neo-project/proposals/issues/246).

The terms MUST, MUST NOT, SHOULD and MAY have the meanings in RFC 2119. The reference parameter set has `profileDigest = 66d442ce4b7a4ed554b69515413a15adbdc30da6840215094b4bc864777e36d6`. A shared fingerprint does not couple the activation heights.

### 1. Scheme selection

Use the signature registry and the configured network status. Algorithms marked Reserved may appear in encoding and derivation test cases. They cannot be selected for live key creation. Scheme 05 is permanently excluded. Implementations MUST NOT fall back to a different algorithm if the requested family is unavailable.

### 2. Recovery formats

| `schemeId` | Scheme | Derivation Layer | Canonical Backup Mode | Expanded Secret Key (B) |
|---:|---|---|---|---:|
| `01` | `secp256r1-SHA256-prehashed` | BIP32/SLIP-10 | Classic ecosystem / NEP-2 | 32 |
| `02` | `secp256k1-SHA256-prehashed` | BIP32/SLIP-10 | Classic ecosystem / NEP-2 | 32 |
| `03` | `UOV-Is-pkc-OV16-160-64` | `neo-pq-seed/v1` | `seed` (32 B; or `ref` if `sk` cached) | 348,704 (32 B seed / 16 B salt) |
| `04` | `ML-DSA-65-pure` (FIPS 204) | `neo-pq-seed/v1` | `seed` (32 B, default PQC) | 4,032 |
| `05` | `FN-DSA-512-reserved` | Prohibited | Prohibited | — |
| `06` | `Falcon-padded-512` | `neo-pq-seed/v1` | **Mandatory `sk`** (`ref` allowed); MUST NOT rebuild from seed | 1,281 |
| `07` | `SLH-DSA-SHA2-128s-pure` (FIPS 205) | `neo-pq-seed/v1` | `seed` (32 B) or `sk` (48/64 B) | 48 / 64 |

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

### 4. Optional SmartAccount origin coordinates

The `neo-sa-origin/v1` wallet profile uses the existing `neo-pq-seed/v1` function with `schemeId = 04`, the unsigned account number and `index = 0xffffffff`. Derive the ML-DSA-65 public key using section 3.2. The profile fixes this child for initial registration only. It MUST NOT be selected as the daily signing child. Other wallets retain their existing coordinate semantics. Daily ML-DSA-65 indices under this profile start at zero. Keys derived from one mnemonic share its backup and loss risks.

For the English mnemonic consisting of 23 occurrences of `zoo` followed by `vote`, an empty passphrase and account zero, the SHA-256 digest of `0x04` followed by the origin public key is `6193e53011a1f0b911316ce808012fe29941de846c2bb7e8c4b5984d08a00b81`. Existing identities can be located offline using the historical public-key derivation even when new registrations are disabled. This does not permit signing with an unavailable scheme. See [client interoperability](https://github.com/neo-project/proposals/issues/249) for activation and authority checks.

## Rationale

The domain label and fixed-width scheme and index fields let independent wallets reproduce the same seed without an extended public-key scheme. An account identifier or a receiving address is separate metadata. In particular, restoring a key does not identify a SmartAccount after key rotation.

## Backwards Compatibility

The derivation does not change BIP39 or existing classical wallet paths. It does not introduce a WIF version. Keep mnemonic passphrases distinct from the encryption password used by the [private key record](https://github.com/neo-project/proposals/issues/248). Wallets must retain any required expanded key material in addition to the mnemonic.

## Test Cases

The public fixtures below are for conformance tests only. They must never be used to hold assets.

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

Scheme `04` (`ML-DSA.KeyGen_internal`) from `xi(04, 0, 0)` produces a 1,952-byte public key with prefix `55a7128b697017918bdfc2430d8e5e292138abf0ea62c75f58938cafee5ae3d5`, `SHA256(pk) = 5ae25477e0a9fcae12f3785c58298a26678961d7ca3cc5f5e9633b90c51e3c61`, `keyHash = 67b8303b3b2d6d36a3a7a7d3ab39c4e35e575b1432d841a4990fb9f84f773fc7`, and single-key SmartAccount Base58Check address `NVZMmbUbGAkf3MKEmWF7VroMPtNdCE2VLQ`. Scheme `07` (`SLH-DSA-SHA2-128s-pure`) from `xi(07, 0, 0)` via `neo-pq-slh128s/v1` produces 32-byte public key `7952912b20e28324a404e7b198652dad6ed020dc88c065e8191a3aa40131a7bd`.

### TC-2. Unsupported inputs and backup modes

1. Reject `01`, `02`, or `05` in `neo-pq-seed/v1`; reject non-`0x0E` label lengths or preimages != `88` B.
2. Reject any attempt to rebuild `Falcon-padded-512` (`06`) keys from `xi` for account restore.

## Implementations

The derivation functions in `shared/pqKeystore.mjs` and the SDK use the `neo-pq-seed/v1` and `neo-pq-slh128s/v1` labels. The reference corpus includes BIP39 and scheme-specific vectors in `protocol/vectors.json`. Reproducing a vector does not change a network's scheme status.
