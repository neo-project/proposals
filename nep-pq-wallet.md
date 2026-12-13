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

This proposal extends [NEP-6](https://github.com/neo-project/proposals/blob/master/nep-6.mediawiki) with a scheme identifier and an encrypted key record for SmartAccount. The extension preserves the original account ID across changes of authority.

## Motivation

A key backup does not tell a wallet which address holds the assets after a rotation. Wallets need to preserve both the receiving address and the information used to reconstruct its verification script. Portable files must also allow existing classical accounts to coexist with these entries.

### Account examples (informative)

A traditional single-signature account embeds a P-256 key in 40 bytes. Every new post-quantum account uses the 60-byte SmartAccount proxy from opening onward. Switching algorithms changes the registered authority while the receiving address stays fixed.

## Specification

Related drafts pending NEP numbering: [Post-Quantum Signature Algorithms for Neo N3](https://github.com/neo-project/proposals/issues/246), [SmartAccount Verification Script](https://github.com/neo-project/proposals/issues/256), [SmartAccount Witness-First Native Account](https://github.com/neo-project/proposals/issues/247), [Post-Quantum Private Key Encryption](https://github.com/neo-project/proposals/issues/248).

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

For an N3 contract descriptor, encode the verification script using standard Base64 as in the N3 NEP-6 implementation. This field and the unpadded base64url fields of the encrypted record use different encodings. For this template the script is supplied by the witness and `deployed` is false. A supplied script MUST reproduce the entry's receiving script hash. The parameter descriptions below follow the invocation push order.

| Account | Verification script | Invocation items |
|---|---|---|
| SmartAccount | 60 bytes committing to the account ID and native service | One ByteArray proof |

For a bound account, save `meta.accountId` as 0x-prefixed display-order lowercase hex. Reconstruct the proxy from the original ID and compare its hash with the receiving address. Verify the current key against live state separately.

### 4. Import, export and recovery

1. Decode the wallet and validate the account extension, version and scheme. Report an inconsistent record as an import error for the affected account. Do not fall back to a classical signer.
2. Check the address and any available script and public-key bindings. Watch-only records have null KDF, cipher and payload and include the public key. A watch-only import does not confer signing authority.
3. For a SmartAccount, retain the original identifier and receiving address as a pair. Before presenting a restored key as current authority, follow the [client interoperability rules](https://github.com/neo-project/proposals/issues/249) for live account, roster and generation checks. An offline import alone cannot establish the current authority.
4. Preserve the complete encrypted record and any derivation coordinates when exporting. Never export a mnemonic or unencrypted secret as account metadata. One member's record does not represent a complete threshold quorum.

For accounts using `neo-sa-origin/v1`, preserve the original identity binding across every rotation. The optional profile in [client interoperability](https://github.com/neo-project/proposals/issues/249) allows a wallet to locate that identity from the original mnemonic and passphrase. The encrypted entry for a current signer MUST retain that signer's own scheme and key material. A wallet MUST NOT overwrite them with the origin coordinates or infer current authority from the origin key. This profile adds no mandatory fields to existing NEP-6 files.

### Example of a change of signer (informative)

A wallet opens a SmartAccount with key K1. After a confirmed rotation to K2 it keeps the original network, `meta.accountId` and receiving address together and selects the signing record for K2. It can continue to display the same account and receiving QR code. Retain the backup material necessary to recover K2. Possession of the K1 record alone cannot demonstrate present control.

### Example of a first payment (informative)

Import a bound ML-DSA-65 key and its account ID. The wallet constructs one ByteArray proof parameter. At opening the proof carries tag 01, scheme 04, the key and signature. After confirmed registration the parameter carries tag 00 and a signature. Both witnesses use the exact same contract script.

## Rationale

NEP-6 already provides an extension object and permits a null key for nonstandard addresses. A wallet can use the same account list for traditional and SmartAccount entries. The separate encryption record can be transferred independently of wallet presentation settings.

## Backwards Compatibility

Existing NEP-6 and NEP-2 entries need no conversion. Older clients may show a watch-only entry or ignore the extension. Confirm extension preservation before using an older client to re-export the only backup. The wallet extension changes no consensus parameter or address.

## Test Cases

### TC-1. Complete wallet file

This public, deterministic example embeds the encrypted-record test case from the private key encryption proposal. It is for interoperability tests only.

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
      "address": "NVZMmbUbGAkf3MKEmWF7VroMPtNdCE2VLQ",
      "label": "ML-DSA-65 public test fixture",
      "isDefault": true,
      "lock": false,
      "key": null,
      "contract": {
        "script": "DBRnuDA7Oy1tNqOnp9OrOcTjXldbFBLAFQwGdmVyaWZ5DBSEgBUMOTeZztU+U8X6fn0i8MONOUFifVtS",
        "parameters": [
          {
            "name": "proof",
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
      }
    }
  ],
  "extra": null
}
```

Expected result: one SmartAccount, scheme 4, a 60-byte verification script and receiving address `NVZMmbUbGAkf3MKEmWF7VroMPtNdCE2VLQ`.

### TC-2. Proxy and rotation

For wire ID `304ff3eefb36ed085b8f785dca5dc3afd7fcfe2c` the display value is `0x2cfefcd7afc35dca5d788f5b08ed36fbeef34f30`. The expected receiving address is `NcPhtxey1bKhrn31BFPXd8xnpFFQhuavov`. Replacing the custody key leaves this address and the stored identifier unchanged.

### TC-3. Inconsistent entries

Reject a different numeric scheme, an empty or mismatched embedded address hint, a non-null PQ `key`, or an `extra.curve` override. Preserve a traditional NEP-6 entry in a mixed wallet. The structural check alone does not decrypt a key or establish live authority.

## Implementations

The reference module `shared/pqKeystore.mjs` provides `validateNep6PqAccountEntry` for entry checks and `verifyKeystoreAddressBinding` for address binding. The SDK supplies the script builders. The example illustrates a full file, while these helpers cover individual entries and bindings.
