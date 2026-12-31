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

This proposal standardizes deterministic post-quantum wallet key derivation from a BIP39 root seed, a canonical lowercase algorithm identifier, and two unsigned 32-bit indices. It defines which `HF_Iara` post-quantum algorithms support seed recovery, fixes the `SHAKE256` derivation preimage, and provides reproducible test vectors.

## Motivation

Two wallets restoring the same mnemonic need the same byte order, domain label, algorithm identifier, and output length. Classical BIP32/SLIP-10 child public-key derivation does not apply to post-quantum key generation, and each of Neo N3's three `HF_Iara` post-quantum algorithms has distinct key-generation inputs and backup requirements.

SmartAccount identity does not use a special origin key: under the two-script model ([SmartAccount Verification Script](https://github.com/neo-project/proposals/issues/256)), `accountId = Hash160(initialVerificationScript)` is derived directly from the initial controller script.

## Specification

Related draft pending NEP numbering: [Post-Quantum Signature Algorithms for Neo N3](https://github.com/neo-project/proposals/issues/246).

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in RFC 2119.

### 1. Algorithm Recovery Formats

Algorithm identifiers follow the canonical lowercase strings defined in [Post-Quantum Signature Algorithms for Neo N3](https://github.com/neo-project/proposals/issues/246):

| `algorithm` | Derivation Layer | Seed Output (`outLen`) | Canonical Backup Mode | Private Key Size |
|---|---|---:|---|---|
| `uov-is-pkc` | `neo-pq-seed/v1` | `32` B | `seed` (32 B) or `sk` / `ref` | `348,704` B expanded (from 32 B seed) |
| `falcon-padded-1024` | None (not standardized from seed) | — | **Mandatory `sk` / `ref`** (PKCS#8 DER) | Bouncy Castle Falcon-1024 PKCS#8 DER |
| `sqisign-i` | `neo-pq-seed/v1` (experimental) | `48` B | `sk` / `ref` recommended; 48 B `seed` experimental | `270` B (includes 83 B public key) |
| `secp256r1`, `secp256k1`, `ed25519` | BIP32 / SLIP-10 (existing) | — | Classical ecosystem / NEP-2 | `32` B |

- **`uov-is-pkc`:** The `32`-byte derived seed feeds `UovIsPkc.ExpandPrivateSeed` (`SHAKE256(seed)` -> `16`-byte `pkSeed` + `3,072`-byte oil space) to deterministically produce the `66,576`-byte public key and `348,704`-byte expanded secret key.
- **`falcon-padded-1024`:** Wallets MUST NOT claim cross-implementation deterministic Falcon-1024 recovery from `neo-pq-seed/v1`. Back up the full PKCS#8 DER private key (`sk` or `ref` mode in `neo-pq-keystore`).
- **`sqisign-i`:** Off-chain key generation and signing are experimental (`NEOEXP001`; constant-time execution is not established). When deriving deterministically, pass the `48`-byte output directly as the `entropy` input to the CTR-DRBG key generator and verify Neo's direct-hint rule (`publicKey[82] >= 2`). Back up the `270`-byte expanded secret key (`sk` or `ref`) for reliable recovery.

Implementations MUST NOT silently fall back to a classical algorithm if a requested post-quantum algorithm is unavailable.

### 2. Mnemonic Layer (`BIP39`)

1. **Wordlist:** Wallets MUST use the canonical 2,048-word BIP39 English wordlist pinned by SHA-256 `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`, verify the checksum strictly, and MUST NOT substitute alternate wordlists silently.
2. **Entropy floor:** Valid mnemonic lengths are `12`, `15`, `18`, `21`, and `24` words. Newly created wallets SHOULD default to `24` words (256 bits) and warn before creating `< 18`-word post-quantum wallets.
3. **`rootSeed`:**
   ```text
   rootSeed = PBKDF2-HMAC-SHA512(password = NFKD(mnemonic), salt = "mnemonic" + NFKD(passphrase), iterations = 2048, dkLen = 64)
   ```
4. **Passphrase isolation:** Wallets MUST NOT derive `rootSeed` from a keystore encryption password and MUST NOT silently reuse the `neo-pq-keystore` password as the BIP39 passphrase.

### 3. Flat Domain-Separated `SHAKE256` Derivation (`neo-pq-seed/v1`)

For supported post-quantum algorithms (`"uov-is-pkc"` with `outLen = 32`, and experimental `"sqisign-i"` with `outLen = 48`):

```text
seed(algorithm, account, index, outLen) =
  SHAKE256(
    U8(14) || UTF8("neo-pq-seed/v1")
    || U8(len(algorithm)) || UTF8(algorithm)
    || U32BE(account) || U32BE(index)
    || rootSeed(64 B),
    outLen
  )
```

| Field | Length | Constraint |
|---|---:|---|
| `labelLen` | `1` B | Exact `0x0E` (14) |
| `label` | `14` B | Exact ASCII `"neo-pq-seed/v1"` |
| `algLen` | `1` B | Byte length of UTF-8 `algorithm` |
| `algorithm` | `algLen` B | `"uov-is-pkc"` (`10` B) or `"sqisign-i"` (`9` B); reject classical, `"falcon-padded-1024"`, unknown, or uppercase strings |
| `account` | `4` B | Unsigned 32-bit big-endian |
| `index` | `4` B | Unsigned 32-bit big-endian |
| `rootSeed` | `64` B | BIP39 root seed output |

- **Exact output lengths:** Implementations MUST require `outLen = 32` for `"uov-is-pkc"` and `outLen = 48` for `"sqisign-i"`.
- **No post-quantum `xpub`:** Wallets MUST NOT expose extended public-key (`xpub`) derivation for post-quantum algorithms. Any path-like label is strictly a display alias for `(algorithm, account, index)`.
- **No origin key:** Wallets MUST NOT reserve `index = 0xffffffff` for an origin-key handover. SmartAccount identities are derived from `initialVerificationScript` and stored alongside encrypted keys or recovery backups.

### 4. Recovery Cross-Check

When restoring a `uov-is-pkc` (or experimental `sqisign-i`) key from `seed`, wallets MUST compare `SHA256(publicKey)` against `meta.publicKeyHash` (when stored) and verify the live controller script via `SmartAccount.getVerificationScript(accountId)` before treating the key as active authority. Restoring a rotated SmartAccount requires knowing `accountId` (or discovering it via indexed `AccountCreated` / `VerificationScriptUpdated` events) because replacing the controller script does not alter `accountId`.

## Rationale

Including the length-prefixed UTF-8 algorithm string directly in the `SHAKE256` preimage keeps derivation aligned with Neo N3's actual `CryptoLib` algorithms without maintaining a parallel numeric registry. Requiring `sk`/`ref` backup for `falcon-padded-1024` avoids false portability claims across implementations that sample Falcon trapdoors differently.

## Backwards Compatibility

Existing BIP39 mnemonics and BIP32/SLIP-10 classical derivation paths are unchanged. No new WIF prefix or NEP-2 flag is introduced.

## Test Cases

All fixtures below are public test vectors only. Never use them to hold assets.

### TC-1: BIP39 and `neo-pq-seed/v1` Vectors

Standard BIP39 reference vector (`"abandon " * 11 + "about"`):

- passphrase `"TREZOR"`: `c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04`
- empty passphrase: `5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4`

Primary 24-word fixture (entropy `0xff * 32`, empty passphrase):

```text
mnemonic = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote"
rootSeed = e28a37058c7f5112ec9e16a3437cf363a2572d70b6ceb3b6965447623d620f14
           d06bb321a26b33ec15fcd84a3b5ddfd5520e230c924c87aaa0d559749e044fef
```

Derived seeds:

| `algorithm` | `account` | `index` | `seed` (hex) |
|---|---:|---:|---|
| `uov-is-pkc` | `0` | `0` | `fd2001184f65539c270c1d7a17bf430944618b2376f5ebc70e7fe3a4de7b86aa` |
| `uov-is-pkc` | `0` | `1` | `e62cd03cdccaf4b5a64f25515b4989173a45f3a7f7306335bb212d497d8f1b1f` |
| `uov-is-pkc` | `1` | `0` | `1830234553790545319a42fdf2e1349f90dd045b7328f8e4a3e0ee44764751d7` |
| `uov-is-pkc` | `1` | `1` | `99950b5edbfb269d7b67e3d7f3cddc615a4c832aa75b6616b8768e4d6cc13b1c` |
| `sqisign-i` | `0` | `0` | `438c857c93dd73e151164c983ac8cc94b8e28c1173a1dac1c1c92dbea2d77565aa7d752470ce2464a541f8d5d9d4cc2c` |
| `sqisign-i` | `0` | `1` | `0bca8ff73a6fb8535288fb97234cd874511bd4dcf831aaf2a39f78bf9ce1eeb4a602eb611dbc1b1f42a47c74f49ded72` |
| `sqisign-i` | `1` | `0` | `0c290892d526e9229481d945b84204fa69fa127dbad2a215624953f1af544a0af15849cb5706dabb21c54d0f01d024f2` |
| `sqisign-i` | `1` | `1` | `d3ca510e0aa9026548da3d3200c218e84237988d9d86f4fb3ffb7be6c39b29ab8613ce43658f06e66f7aaccf751e7b3a` |

Expanding `seed("uov-is-pkc", 0, 0)` with `UovIsPkc.GenerateKeyPair(seed)` produces:

- `66,576`-byte public key: `SHA256(pk) = ac0fc0bb268623e5dd80f3ef68a2e957f6923df9d46520d35b574f7804af726e`
- `348,704`-byte private key: `SHA256(sk) = 6f29402d3d730d0483be320079ff88eebbacff2b619726762a47c7b769949823`
- Using this public key in the standard single-key `uov-is-pkc` template from [SmartAccount Native Account Protocol](https://github.com/neo-project/proposals/pull/265) produces a `66,651`-byte initial controller, `accountId = 0x79c2acd0c22b27fadf09a06a8493089f637ee062`, and receiving address `NQTbw6iSqzv1Ky4tH3RXJC43ss5x7ZSaCx`.

For reference on `sqisign-i` `p324_3` KAT #0 key generation (`UT_PostQuantumSigning` in `neo-project/neo`), `48`-byte entropy `7c9935a0b07694aa0c6d10e4db6b1add2fd81a25ccb148032dcd739936737f2db505d7cfad1b497499323c8686325e47` produces an `83`-byte public key (`SHA256 = 1b7556643abb56dcba1feb283e5975b1f08a0038cd16f26a266914c05b10b7e1`, last byte `0x05 >= 2`) and a `270`-byte private key (`SHA256 = 31cb4b6a164de5087c995f5a3a0761151215ddb815484bf89f52529be8030455`).

### TC-2: Rejected Inputs

1. Reject `"secp256r1"`, `"secp256k1"`, `"ed25519"`, `"falcon-padded-1024"`, unknown strings, and uppercase strings in `neo-pq-seed/v1`.
2. Reject `labelLen != 0x0E`, altered label bytes, or mismatched `outLen` (`!= 32` for `"uov-is-pkc"`, `!= 48` for `"sqisign-i"`).
3. Reject seed-only account restore requests for `"falcon-padded-1024"`.

## Implementations

The `uov-is-pkc` and `sqisign-i` test vectors above were generated and verified against `Neo.Cryptography.PostQuantum` in `neo-project/neo` ([PR #4929](https://github.com/neo-project/neo/pull/4929) and [PR #5015](https://github.com/neo-project/neo/pull/5015)).
