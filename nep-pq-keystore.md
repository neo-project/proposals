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

Related drafts pending NEP numbering: [Post-Quantum Signature Algorithms for Neo N3](https://github.com/neo-project/proposals/issues/246), [Post-Quantum Wallet Key Derivation](https://github.com/neo-project/proposals/issues/258).

The terms MUST, MUST NOT, SHOULD and MAY have the meanings in RFC 2119. The reference parameter set has `profileDigest = 66d442ce4b7a4ed554b69515413a15adbdc30da6840215094b4bc864777e36d6`. A shared fingerprint does not couple the activation heights.

An unbound key record MAY be stored offline with an empty `addressHint`. Bound records MUST include the original [SmartAccount](https://github.com/neo-project/proposals/issues/247) identifier. The related [client draft](https://github.com/neo-project/proposals/issues/249) describes account recovery after rotation.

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

#### 4.4 Watch-Only Records, Pinned `meta` Verification, and Account Binding

Watch-only records set `kdf: null`, `cipher: null`, `payload: null` and MUST include `meta.publicKey`. Readers MUST enforce strict path verification:

- **Unbound key:** Leave `addressHint` empty. A standalone key record cannot identify a rotated account.
- **SmartAccount custody:** `meta.publicKey` (hex), `meta.keyHash` (`SHA256(U8(schemeId) || pk)`, hex), and `meta.accountId` (`0x`-prefixed 20-byte display `UInt160`) are REQUIRED, and `meta.derivation = {"layer":"neo-pq-seed/v1","account":<uint32>,"index":<uint32>}` SHOULD be preserved alongside post-rotation backup records so deterministic mnemonic restoration avoids unbounded searches; decryptors MUST verify `addressHint == Base58Check(0x35 || ScriptHash(proxyScript(core20, meta.accountId)))` locally and verify active ownership via `getAccount(accountId)` (or `getstorage(core20, 0x11 || address20)` / `resolveAccountIdFromReceivingAddress` + bounded `(schemeId, account, index)` mnemonic scan when restoring from address-only backup) when online (`nep-smartaccount-client-interop`).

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
    "data": "nT_vpVD4fqT5RyU56aqIU4NJ78PR6_VT_0Vt2swUF4twgFawSFhpaLYRkHlAEt9D"
  },
  "addressHint": "NVZMmbUbGAkf3MKEmWF7VroMPtNdCE2VLQ",
  "meta": {
    "publicKey": "55a7128b697017918bdfc2430d8e5e292138abf0ea62c75f58938cafee5ae3d59871df9b1eb08ab617f38289e1ed011a736ada343b0f4ac803d76f3c2bd8737b1aae5564e68692ab135c9ab08d934155c2005599eb8d71a635dd2e5d502a2993b68238acbd83740c7b9497d9d02aef640284207baf5aec51120b6e0d91ef72193369dd0c077358f3214fb58b0a6144c86e0cd5e54dd27ab407f3ccc5bb5f72f8ae77a4c9aa51559f0d21d2532aabbf11042fac7f125afc9904148577421456cc57caabfc6cec0fabf08fc1c128e97758a2d5c5e266a43e9e21d1eef8aedc1f67ea7cae84acd4fecc69372af262dafe2cd80ff51efa5973502a8804230a7b94765c233a7008e8962db3fa53d0accb9ccd8c9ee41d7a535673c96aefd7383173a08da60c2c5016f6a2acad5d34b35830f8b6d7823b2baa8f8e883f24f9fb664976c1156fd60648e7cde1ef01fee523cba3068465158c3e7429d0f136c2b99734f173756a3fe272cc832c3e1a810db7c7afeeb389b6e2486f860689aab2faa11e48613b0ccf1e5008024233411ff782cf1914e71f94b1ffccc27a0da74d07316cc33e4b81814fba3b8a09045faa106ce7e81d4bd799e4cba50550c20589c7a29687d4a8cc7b043d91e91aa9e7a9045a0f582c741023a47cd90658aa46533fea494761764f586c21ba8df1cfdfa853d39ea58b052efae312dbcaa7153c5cd102f2f35d635811b8ef4bc3d837c42cec1d413dc7e4f72d5dec2416ab0c97b9140b1484072d9524bfeecc2770c694a77eaf4797531d31dfbf9b9d5e25465f29e32e748a143014c60cf30934a724a8e98ada49def2b358c88cb02df1b43e29452ff94e6e8965963c620d3580c458bf4c8e0b5a207a16d937cc455fc5c8d8583fedec2b5665218d6f02e8ed6757ca38cabd73c287077669be923c3f8d8cf42ddd9ba6bd7d6bb8c8a78368afbccd15a634ecea16a72378bf5f2b517984274ccf367411ea8744ea349e33cdd36f3d5c1c3c497572f4aa64f07a222cdb39fae1a0f56cf30e077158104e069984323f64e4a3922cb5287809cbbcf18b4fd5226736c3e29dd11eabafd414b1bf2e9557dd3eef6d66aa95ae11086c8a04a1aff3ac4d4d739e8e06755840782c1975e7de5804516b9340ba5a70f250410b7d95aa8d10b04fea6f31d94a2d7229ef63619b8ed179797fa4ef180ce60ebf793f9b5fbb828ecb39050acb59f886453f048a643b82620fef8e02303ecb2c4ff0303533b33245673468db4e15550954068549be3a1c7cc9382698707cce995e94d56cc30e49cf676c948f58885b8592360983e77a42f318813cff342c32a384059c3d49177798ec7cd5f2a21ce2f1ba0d6119002ace4c95e56ab6ea91c96e060b492df2f9303965158d1b33ef5969ed327a685c33a4cdb84746cbf36501fef0cc01bac1c5821689a3ae1eb40ece0ee727b241f7a47c0e440d0d9cdf2764f1c6e9e56772ec86e531ddd3d583e936d5d1334bae7e51c40256baa08c3492438cdced62367ad8e2240477dd0ca17dcd22fa05ec6e5b6b5ffbc0138326d787178c03ba71f510bb550277259b577763d23fe335dd570a5cc8a28d5d327bc6a62be5069df4268833fac2134daf39c649daf76235b0ee13f25311533c51d5f6b27390d1fc66c5554317e9990776bf06382bd5436ad2f68673a535e7bb3938a6c6fe920894e926a260ff3ef684792989dcd6c797140834a8b32cde9cb08a91acc00c148626df4bfbfcf759ba78362b80f99c241873dfd7535a5af853affb0789472e21f03c7c12e0767a9e0d51a788c97af87938769828de5c2a313ae03a4a41cf240fab6122e50d01eecf84f521fb111ad1795950989c49554faecc666ded1807acc0452204679cd4e6cb6b28995c8fcd143f4c7593417c383f7105600706f315787c9e6a67381438f545a38e91da2a6727027d46093abaed2bf4989db26d8cb48b9c7dc19897461ec34273b6f2500ffadd8df7dcdd0717ba21b75336a643ea9685a611e768ae845e9beed7b4fb58c5ebeb5f4f941d62ad3a23ff8dabdd341f737845cabcc5b3d7d46ed456bf574a408d316ac0f4e707e1d1034f9b555afdb441f25bbdf45b2d2cf2e34f2c9bbd071a1b7a83a3f67c24eb59899394f66b89055b9578d511f559aedbfabebfc2ead41211432eec109998d0538e263b29142c2fd8522ef172d578088844ee0afdcb5f30741a11acb94f08ff66c68d44e4ba9d5454a812df32fd3a9e21b6762ca505a2a3f44b3ae6f0a7108697581516f761eebbd546d387321e7188c5d422fc400816e2cbcc594019fa08566704f5f610603d035764b7c009eb4b18440b5f0f001e19edcfe1c244cc65e48089001e03a3a847275179ed459c9d50bb0936ada2e32b9e5c73fe7296f7e97c93b33603d87566a19d60ec7cfeb2f4ee5ba3b617301e139c5a190f6013a2af694ac2949b9d3e2b13c968cbe51160e856513829dc1f298f2ab58c2637377110942152029a57cd6720b50f779a676a9176fc4016a066a235361d24afeecd531be47e332845ab0b44451bcc788fd5ad2985863f31becfb320c88a71a0716f343b369ded1500017a731a8989cdce73a5bece83f14d7b7a82e146bf12d7fdedba577280826dc8cbdce22692abfb388015d3eb28faff50415eb6990cf340ae500d601dd286b17f880488f3b3ca7ea698fd630c28efa80b345144140723d0fb75522471c56f71a1382026eaa4183d3aeb3a997e93acce9bee2cd454",
    "keyHash": "67b8303b3b2d6d36a3a7a7d3ab39c4e35e575b1432d841a4990fb9f84f773fc7",
    "accountId": "0x145b575ee3c439abd3a7a7a3366d2d3b3b30b867",
    "label": "ML-DSA-65"
  }
}
```

- `sk` mode uses the 4,032-byte secret from the same public test seed, with identical KAT parameters and metadata. The 4,048-byte ciphertext has `SHA256 = 439da3e3b7f4466a7f584a57f8180d65339edd4227ad8698e1a08f6aca385836`. The test nonce is deterministic for reproducibility. Use fresh salt and nonce for every real encryption.
- `ref`-mode (`schemeId = 4`, `uri = "keystore://local/mldsa-sk.json"`): `sha256 = "d3f80fa6667dea342d5843052396cbad967574a6b48f4b13fbd067e7183041ce"` over RFC 8785 JCS UTF-8 bytes of the `sk`-mode record above.
- Large-record 348,704-byte UOV filler (`SHAKE256("neo-pq-test/uov-sk-filler", 348704)`, `schemeId = 3`, `addressHint = ""`, `meta = {"label": "uov-sk-mode KAT"}`): 348,720-byte ciphertext `SHA256 = 35a01cfc80d29d977c5fb8d538c2beefc17167ac4331de830fea4940e79b275f`.
- Watch-only KAT (`schemeId = 1`, `kdf: null`, `cipher: null`, `payload: null`, `addressHint = "NYrU65x2Tx8A1b8dduvvJ5R7953YQxpMKN"`, `meta.keyHash = "f20bb5a541b21aa3c05ed02573de2a7f40d16f3bd6cdc3cd6a5359b3de7dfc7a"`, `meta.publicKey = "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"`, `meta.accountId = "0x3b6fd1407f2ade7325d05ec0a31ab241a5b50bf2"`).

### TC-2. Rejection cases

1. Reject PQ key/seed imports or exports inside NEP-2 `6P` strings (`profileDigest`: `66d442ce4b7a4ed554b69515413a15adbdc30da6840215094b4bc864777e36d6`).
2. Reject AAD tampering (mutating `addressHint`, `schemeId`, `params`, or ciphertext), KDF floors below `(m=19456, t=2, p=1)`, or compression markers before decryption.

## Implementations

The reference tree provides the v1 record parser and encryption functions in `shared/pqKeystore.mjs` and wallet exports under `sdk/js/src/native/`. The stand-alone record and embedded example use the same test ciphertext.
