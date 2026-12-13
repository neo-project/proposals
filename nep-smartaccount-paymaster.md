```text
NEP: <to be assigned>
Title: SmartAccount Fee Sponsorship (Paymaster)
Author: Jimmy Liao
Discussions-To: https://github.com/neo-project/proposals/issues/262
Status: Draft
Type: Standard
Created: 2026-12-13
```

## Abstract

A SmartAccount owner can authorize a limited number of account openings and pay their fees without signing each transaction. The new account may start with no GAS. The user signs the opening and may move tokens from another account in the same transaction. The source account must authorize the transfer.

This proposal adds a fee witness and a block validity rule. A block containing a sponsored transaction is valid only if the opening and any requested transfer succeed. An unsuccessful migration consumes neither GAS nor a place in the sponsor's plan. The rule applies only to transactions using the new witness.

## Motivation

On Neo N3 the first signer pays the system and network fees. A payer can use witness scope `None` to withhold application authority, but must still authorize each transaction. A migration program would need a signer available for every applicant.

There is a second problem. N3 charges fees before application execution. A transfer can fail even after the wallet has simulated it successfully. A community that agrees to pay for completed migrations needs a way to decline that cost before the block is accepted.

## Specification

The key words MUST, MUST NOT, SHOULD and MAY follow RFC 2119. This proposal extends the [SmartAccount service](https://github.com/neo-project/proposals/pull/252) and its [verification script](https://github.com/neo-project/proposals/pull/259). Scheme identifiers and status follow the [signature registry](https://github.com/neo-project/proposals/pull/251).

### Activation

A network MAY configure an activation height `H_fee` at or after SmartAccount activation. Without this setting, or below that height, nodes MUST reject proof tag `0x05` and the plan methods are unavailable. At candidate height `H >= H_fee`, the methods and witness require the extension in the committed parent state. Installation during block `H_fee` therefore permits the first management transaction in the next block. A plan must itself be committed before use.

The underlying account profile has digest `66d442ce4b7a4ed554b69515413a15adbdc30da6840215094b4bc864777e36d6`. The digest alone does not signal support. Wallets MUST check the network's activation rules and the native manifest at the parent block.

### Fee plans

Each sponsor has at most one current plan. The following methods belong to the extension. All account IDs are nonzero, 20-byte SmartAccount identifiers. An empty byte string denotes absence where specified.

| Method | Result | Effect |
| --- | --- | --- |
| `setFeePlan(sponsorId, expectedId, terms)` | ByteArray | Install or replace the plan and return its 32-byte ID. |
| `revokeFeePlan(sponsorId, expectedId)` | Void | Remove the matching current plan. |
| `getFeePlan(sponsorId)` | Array | Return `[planId, terms, epoch, rosterGen, remainingFee, remainingCount]` or an empty array. |
| `hasUsedFeePlan(sponsorId, planId, accountId)` | Boolean | Return true if this current plan has paid for that account ID. |

The ID arguments named `sponsorId` and `accountId` have type Hash160. Other arguments have type ByteArray. The two queries are safe and require `ReadStates`. The two management calls require `All`. A mismatched or absent plan yields false for the usage query.

A management transaction MUST use version 0, no attributes and exactly one direct call to the requested method with call flags `All`. The sponsor signs with scope `CalledByEntry`. The sponsor MUST authorize it with its current single key or threshold quorum using the account service's transaction witness. Session and fee witnesses cannot manage a plan. The service checks authority again at execution. Invalid arguments, a stale plan ID or a failed authorization check MUST fault the call without changing the plan.

`expectedId` MUST match the current plan ID. Only creation accepts an empty value and requires no current plan. A plan expires when the block height exceeds `end`. Expired plans and plans whose recorded `epoch` or `rosterGen` differs from the sponsor's current record are absent. A future start height does not prevent revocation. An exhausted plan remains queryable until expiry, revocation or replacement. A replacement starts with its own budget and usage records.

The following fields form `terms` in wire order. Integers are unsigned and little-endian. One GAS equals 100,000,000 datoshi. Hashes use wire order throughout.

| Offset | Bytes | Field | Constraint |
| ---: | ---: | --- | --- |
| 0 | 1 | mode | 0 for opening only, 1 to allow an optional transfer |
| 1 | 4 | start | First eligible height, inclusive |
| 5 | 4 | end | Last eligible height, at least start and later than the management block |
| 9 | 8 | cap | Maximum total fee per transaction |
| 17 | 8 | budget | Maximum total fees for the plan |
| 25 | 4 | count | Number of sponsored openings |
| 29 | 20 | token | Nonzero NEP-17 contract hash, mode 1 only |
| 49 | 32 | minimum | Minimum transfer in the token's smallest unit, mode 1 only |
| 81 | 32 | maximum | Maximum transfer in the same unit, mode 1 only |

The service MUST reject other modes or lengths, zero counts, and values outside `1 <= cap, budget <= 2^63 - 1` or `1 <= minimum <= maximum <= 2^255 - 1`. Mode 0 is 29 bytes and mode 1 is 113 bytes. Set `remainingFee` to `budget` and `remainingCount` to `count` on installation. The budget authorizes spending from the sponsor's existing balance. It does not lock GAS.

Compute the plan ID once on creation or replacement. The input to SHA-256 is 106 bytes. The two authority counters use the account service's big-endian convention. `adminTxHash` is the N3 hash of the management transaction, which commits to the full terms.

```text
planId = SHA256(
    ASCII("NeoSA/FeePlan") || 01 || LE32(networkMagic) ||
    core20 || sponsorId20 || BE64(epoch) || BE64(rosterGen) || adminTxHash32
)
```

### Transaction and witness

A sponsored transaction MUST use version 0, have no attributes and have exactly the following distinct signers in order. The third signer is present if and only if the script includes a transfer.

| Index | Account | Scope | Witness |
| ---: | --- | --- | --- |
| 0 | Sponsor's SmartAccount script hash | None | Fee witness |
| 1 | New SmartAccount script hash | CalledByEntry | Single-key opening proof `0x01` with Active ML-DSA-65 (scheme `0x04`) |
| 2 | Token source | CalledByEntry | Valid N3 authorization for the source |

The sponsor uses its existing 60-byte verification script. Its invocation script is exactly `0C 01 05`, a minimal push of the single byte `05`. The serialized witness is `03 0C 01 05 3C` followed by the verification script, 65 bytes in all. The verifier MUST reject this proof in every other position and context. It conveys no application authority, including through `CheckWitness`, and cannot authorize a message or an account change.

The application script MUST consist of the following bytes. Offsets start at zero. Quoted names are ASCII. `core20` is the native SmartAccount hash in wire order.

```text
  0  0C 14 <accountId20> 11 C0 1F 0C 10 "bootstrapAccount" 0C 14 <core20> 41 62 7D 5B 52
 70  0C 20 <planId32> 45
105  [0B <amount> 0C 14 <newProxy20> 0C 14 <source20> 14 C0 1F
      0C 08 "transfer" 0C 14 <token20> 41 62 7D 5B 52 39]
```

The brackets denote the optional call `transfer(source, newProxy, amount, null)` followed by `ASSERT`. Encode the amount using `PUSH1` through `PUSH16` where possible, otherwise the shortest signed little-endian NeoVM integer push. The contract and inclusive amount range MUST match mode 1 terms. The destination is the script hash at index 1 and the source is the account at index 2. No other instructions are allowed.

The 35 bytes at offset 70 push the plan ID and drop it. This places the plan selection inside the signed transaction without changing the opening call or its stack result. The opening ID MUST match the witness and MUST be unregistered in the parent state. Nodes MUST validate every witness under the applicable N3 and SmartAccount rules.

### Admission and settlement

For each candidate block, use its height `H` and committed parent state. Management actions in the candidate cannot authorize or cancel sponsorship for that same block.

1. Check the sponsor, plan ID, authority counters and script. Require `start <= H <= ValidUntilBlock <= end`. Compute `fee = SystemFee + NetworkFee` with nonnegative operands and require `1 <= fee <= cap`. Reject overflow.
2. For each plan, reject an account ID already used or repeated in this block. The sum of fees and the number of openings MUST fit the remaining budget and count. For each sponsor, its GAS balance in the parent MUST cover every fee payable from that balance in this block, including ordinary transactions. Incoming transfers in the candidate cannot fund this check.
3. Before approving a proposal, the proposer and each validator MUST execute the candidate against an isolated copy of that parent state. Use the actual block context, ordinary N3 fee processing, transaction order, execution limits and state transitions. During fee processing, debit the plan by the fee, decrement its count and mark the account ID used once in the trial state. Each management call in the block sees the effects of preceding calls.
4. Each sponsored transaction MUST finish in `HALT` and create the requested account. The native service MUST emit `AccountCreated(accountId, newProxy, 0x04, keyHash)` for the opening key in that transaction. For a migration, the token call MUST return the NeoVM Boolean `true` before `ASSERT` consumes it. The assertion MUST pass. At least one `Transfer(source, newProxy, amount)` notification from the selected NEP-17 contract in that call MUST match all three arguments exactly.
5. A failed check invalidates the entire candidate. Discard its state and notifications. A proposer removing a transaction MUST validate the rebuilt candidate from the parent. A node MUST NOT silently omit a transaction from a received block.
6. Commit only the accepted block. Committing the trial state MUST NOT repeat the GAS debit or any plan update. A trial result may be reused only for the identical parent state and full candidate, including witnesses. Block import and replay MUST enforce the same rules.

Mempool reservations are local. Nodes SHOULD release them on eviction and recheck them when the parent changes. Wallets MUST show the sponsor, fee and any asset movement before signing. A wallet MUST obtain new consent before changing the payer or plan.

## Rationale

The transaction hash excludes witnesses. A plan reference carried only in the fee witness would leave the user unable to sign for a particular plan. The script commitment also distinguishes two plans with identical terms.

An application-level assertion rolls back the opening when a transfer fails. It cannot undo the ordinary fee debit. Making success a block validity condition allows a new account to start with zero GAS and requires no party to advance a fee. A wallet simulation alone cannot account for earlier transactions in the same block.

This choice adds work before consensus. Invalid candidates consume execution time even though they pay no fee. The fixed scripts bound the number of entry calls. The sponsor chooses the token contract and relies on its NEP-17 behavior. A matching event cannot establish the economic value of a token. The per-account limit also gives no assurance that applicants are distinct people.

## Backwards Compatibility

Activation changes block validity and requires a coordinated node upgrade. The extension adds four methods and one proof tag. It preserves existing account IDs, verification scripts, signing domains and the original discovery tuple. Existing payer witnesses retain their behavior. An ordinary transaction that faults after inclusion still pays its fees, even in a block containing sponsored openings.

## Test Cases

Use wire-order hex. The following mode 0 terms authorize heights 1,000,001 through 1,100,000, a 6 GAS cap, a 600 GAS budget and 100 openings.

```text
terms = 0041420f00e0c810000046c32300000000005847f80d00000064000000
```

For the following independent serialization vector, repeat the indicated byte to obtain the sponsor ID and management hash. The example management hash is a fixed input, independent of the preceding terms. Use one SHA-256 pass for each digest.

```text
networkMagic = 860833102
core20       = 8480150c393799ced53e53c5fa7e7d22f0c38d39
sponsorId20  = 53 repeated 20 times
epoch        = 2
rosterGen    = 1
adminTxHash  = 67 repeated 32 times
accountId20  = 5164dfb10849d7e275b05be7e4babec47c9f5cbb
planId       = 9e25c3d7c26a8e6aa0ab73b967a43e45d7b0243e4b14b51caf102d836c06a593
SHA256(script without transfer) = a549f6a04b221b0cdd4ed5e02a65b85f102bc127253d3a09ef5c4acfa6224d20
SHA256(serialized fee witness)  = a1eb29cc28c15acb23059d126ff8e756dc764f2a24a79a519bf249e1d0bce1bf
```

For the transfer form, append a transfer of one datoshi to the preceding script using the following wire values. The resulting script is 192 bytes. For comparison, amounts 16, 17 and 128 have the respective NeoVM encodings `20`, `00 11` and `01 80 00` in hex.

```text
token20    = cf76e28bd0062c4a478ee35561011319f3cfa4d2
source20   = 11b7272a59582d7ef17124d67e55b6b6e9e4a01b
newProxy20 = 82dca65891695c1d0681c76091a18ecfc4ab6382
SHA256(script with transfer) = 606294079a5158ff14f84eb66fa3c7a431918ed8fd0023f6d7812f8cc28836b7
```

Unless stated otherwise, assume valid signatures, a current plan, sufficient funds and a fresh account.

| Case | Expected result |
| --- | --- |
| Extension absent from the parent at activation | Reject the fee witness. |
| Plan creation and first use in the same block | Reject use of the new plan. |
| Opening at the last eligible height, fee equal to the cap | Accept if the transaction expires at that height. |
| Extra proof byte, different plan ID, unexpected signer or trailing instruction | Reject. |
| Two fees of 6 GAS each against 10 GAS remaining | Reject the candidate. Fees of 6 and 4 GAS fit. |
| Duplicate account ID, or reuse after a committed success | Reject. |
| Opening faults, transfer returns false or the matching event is absent | Reject the candidate. No charge or quota use. |
| A valid revocation and an opening under the old plan in the same block | Evaluate sponsorship against the parent. The next block cannot use that plan. |
| Ordinary application fault alongside a successful sponsored opening | Apply ordinary fault accounting and charge the plan for the opening only. |

For an ordering test, give one source 2 GAS and no other debits. Use two distinct new accounts and a mode 1 plan allowing GAS transfers of 1 and 2 GAS. Both transfers would pass individually. In that order, the second fails. Neither transaction may be committed from this candidate. Rebuild with the first alone at a fee of 4 GAS. On acceptance, the source has 1 GAS, the first new account has 1 GAS, the other remains unopened and a 600 GAS plan with 100 openings has 596 GAS and 99 openings left.

## Implementations

No consensus implementation is available. Before activation, clients need a common fee schedule for plan storage and verification, a bound on retained usage records, and measurements of candidate execution time under consensus limits.
