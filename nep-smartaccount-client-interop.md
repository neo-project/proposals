```text
NEP: <to be assigned>
Title: SmartAccount Wallet and dApp Interop
Author: Jimmy Liao
Discussions-To: https://github.com/neo-project/proposals/issues/249
Status: Draft
Type: Standard
Created: 2026-12-11
```

## Abstract

This proposal defines how wallets, dApps and indexers use a SmartAccount across creation, custody changes and recovery. A wallet retains the account identifier and receiving address. A login verifier checks the current account state for each challenge.

The proposal covers discovery, fee quotes, the four SmartAccount signing domains, wallet protection labels, delegated sessions and pre-activation interoperability tests. These client rules do not change consensus.

## Motivation

An invariant-address SmartAccount singleton creates subtle operational failure modes at the wallet, dApp, and indexer layers that consensus validation alone cannot solve:

1. **Invariant addresses hide rotations from naive verifiers and recovery flows:** Because `proxyAddress` never changes across `rotateCustody` or `finalizeRecovery` and `0x60 || keyHash32` has no reverse `keyHash -> accountId` index, restoring only a mnemonic on a spare device cannot locate rotated accounts without `(accountId, receivingAddress)` metadata, and dApp backends that cache initial login keys continue trusting retired keys.
2. **Classic members in mixed M-of-N thresholds enable quiet downgrade:** A `2-of-3` threshold with 2 ECDSA keys and 1 ML-DSA-65 key allows classic attackers to satisfy the `2-of-3` quorum alone unless UIs explicitly enforce `N_classic < M`.
3. **Out-of-band parameter tables drift:** Hardcoding scheme statuses, `H_SA`, or dynamic `storagePrice` values causes fee misquotes and silent downgrade attempts.
4. **AI agents need stateful spend controls without reentrant hooks:** dApps and wallets deploying AI-agent session keys require standardized coordination with external `AgentPolicyGuard` contracts using `scopeMode = 2` (`CalledByGuard`) and `getTxSessionKey(accountId)` rather than ad-hoc witness conventions.

### Account examples (informative)

A traditional single-signature account embeds a P-256 key in 40 bytes. Every new post-quantum account uses the 60-byte SmartAccount proxy from opening onward. Switching algorithms changes the registered authority while the receiving address stays fixed.

## Specification

Related drafts pending NEP numbering: [Post-Quantum Signature Algorithms for Neo N3](https://github.com/neo-project/proposals/issues/246), [SmartAccount Witness-First Native Account](https://github.com/neo-project/proposals/issues/247), [Post-Quantum Private Key Encryption](https://github.com/neo-project/proposals/issues/248), [NEP-6 Wallets for PQ and SmartAccount](https://github.com/neo-project/proposals/issues/257), [Post-Quantum Wallet Key Derivation](https://github.com/neo-project/proposals/issues/258).

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in RFC 2119. The NEP-6 wallet extension defines the persistent file. This document defines runtime discovery, login and restore behavior. It inherits all consensus rules from `nep-pq-native-witness` and `nep-smartaccount` (including `profileDigest = 66d442ce4b7a4ed554b69515413a15adbdc30da6840215094b4bc864777e36d6`, `core20 = 8480150c393799ced53e53c5fa7e7d22f0c38d39`, the four signing domains `DsaTx`/`DsaAdmin`/`DsaGuardian`/`DsaMsg`, and `REQ-SA-*` anchors) plus `neo-pq-keystore` from `nep-pq-keystore`. It alters zero consensus rules or `profileDigest` fields.

### 1. Live Protocol Discovery and Fee Quoting (`REQ-SA-ABI-007`, `REQ-SA-FEE-002`, `REQ-SA-ENC-005`)

1. **Mandatory `getProtocolInfo()` & extensible scheme discovery:** Before building or signing SmartAccount transactions or scoped-delegation/recovery admin payloads, clients MUST query read-only `SmartAccount.getProtocolInfo()`:
   `[protocolVersion, networkMagic, genesisHash, core20, profileDigest, activationHeight, schemeStatuses, storagePrice, baseCpuUnits]`.
   Clients MUST accept `schemeStatuses` lists containing `>= 7` ascending `[schemeId, status]` pairs (`0x01`–`0xFF`), resolve unknown or newly activated schemes (`>= 0x08`) on demand via read-only `SmartAccount.getSchemeInfo(schemeId)`, treat any unconfigured/unknown `schemeId > 7` fail-closed as `family = "Unknown"` (`isPostQuantum = false`) until explicitly backed by a validated client descriptor (never infer PQ trust from `schemeId > 7`), and fail closed if `protocolVersion != 1`, `core20` differs from `8480150c393799ced53e53c5fa7e7d22f0c38d39`, or `profileDigest` differs from `66d442ce4b7a4ed554b69515413a15adbdc30da6840215094b4bc864777e36d6`. Network/economic parameters (`activationHeight`, `storagePrice`, `Policy.GetMillisecondsPerBlock`) change dynamically without altering `profileDigest`.
2. **Never cache `storagePrice` or assume static block time:** Read `storagePrice` (index 7) from the current policy snapshot and `baseCpuUnits` (index 8) from the final field. The service obtains the storage price from `Policy.GetStoragePrice`. Clients MUST re-read it for the target inclusion height and MUST NOT embed `storagePrice` as a compile-time constant. For new threshold or recovery requests, clients MUST use the creation interval from `Policy.GetMillisecondsPerBlock` when available, with the core specification's fallback and independent per-parameter scaling. The current 40,320-block baselines yield `201,600` blocks at 3 s. Wallets MUST show BOTH exact `[readyHeight, endHeight]` heights and estimated wall-clock timestamps. For an existing record, keep the stored heights and refresh only the estimates when Policy changes.
   - For next-block timing, clients SHOULD read `LedgerContract.currentIndex()` in the same read-only invocation as the pending record. Check the account epoch and the relevant roster or guardian generation first. With configured guardians for recovery, the next block meets the time condition iff `h < endHeight && h + 1 >= readyHeight`. Check the upper bound before adding one. This indication does not promise inclusion or authorization. A confirmed tip at `endHeight` is inside the historical window but leaves no eligible future block.
3. **Activation and fees.** Before dispatch, check the configured network and `H_SA` against the next block. If the service is unavailable or inactive, stop and explain why. Use `CalculateNetworkFee` with a correctly sized witness and `invokescript` for Application costs. Never silently substitute a classical algorithm.

### 2. Off-Chain Authentication & Message Signing (`REQ-SA-WALLET-003`, `REQ-SA-ABI-008`)

#### 2.1 dApp Login & `SmartAccount.verifyMessage` (`REQ-SA-ABI-008`, `REQ-SA-WALLET-003`)

For any `SmartAccount` receiving address (`proxyAddress`), off-chain login and smart-contract signature authentication MUST follow three mandatory rules:

1. **No static public-key pinning:** Verifiers MUST NOT cache a SmartAccount's initial `publicKey` or `keyHash` from past logins.
2. **Live `getAccount` + `DsaMsg` binding:** Verifiers MUST resolve `accountId` (on-chain via `getAccountAddress(accountId) == proxyAddress` or `0x11` storage inspection; off-chain via `0x11` reverse lookup / `getscript` / `proxyScript` decoding) and query live `getAccount(accountId)` to confirm current `custodyKeyHash`, `mode`, `epoch`, and `rosterGen` at verification time. The challenge payload MUST commit to `(networkMagic, accountId, epoch, rosterGen)`, ensuring any `rotateCustody` (`epoch += 1`), `applyThreshold` (`rosterGen += 1, epoch += 1`), or `finalizeRecovery` immediately invalidates stale sessions.
3. **Contract verification via `verifyMessage`:** dApps and Neo N3 contracts SHOULD verify SmartAccount signatures by calling read-only `SmartAccount.verifyMessage(accountId, appDomain, payloadHash, proof)` (`DsaMsg` 134 B preimage), which enforces full custody/quorum authority under active `mode` (`0x00` in Mode 0, `0x02` in Mode 1), strictly rejects `0x01` bootstrap and `0x03` session keys, binds live `(epoch, rosterGen)`, and checks `1 <= len(appDomain) <= 256`.

### 3. Post-Rotation Backup, Spare-Device Rebinding, and Discovery (`REQ-SA-WALLET-002`)

1. **Mandatory non-secret identity backup:** Immediately after `bootstrapAccount` and `rotateCustody`, wallets MUST guide the user to export a secret-free identity binding record alongside their encrypted `neo-pq-keystore` / mnemonic backup:
   In the reference SDK format, `accountId` and `receivingAddress` are display-order UInt160 hex strings. The latter is the proxy script hash. Convert it to a network-specific Base58Check address for display. `accountIdWireHex` is the byte order used in the script. Preserve known derivation coordinates, including `memberDerivations` for threshold members. The following synthetic example has no derivation data.

   ```json
   {
     "schema": "neo-sa-backup/v1",
     "accountId": "0x2cfefcd7afc35dca5d788f5b08ed36fbeef34f30",
     "accountIdWireHex": "304ff3eefb36ed085b8f785dca5dc3afd7fcfe2c",
     "receivingAddress": "0xa6991f13ba7af9a3c7e9c13b589e79b178e5c0b4",
     "custodySchemeId": 4,
     "custodyKeyHash": "304ff3eefb36ed085b8f785dca5dc3afd7fcfe2cc80f7b1bbe2dfd4ccb7c5690",
     "networkMagic": 860833102,
     "epoch": "1",
     "derivation": null,
     "memberDerivations": []
   }
   ```

2. **Manual known-address spare-device restore (exact `0x11` & bounded scan):** Spare-device recovery MUST support restoring solely from BIP39 mnemonic (or `sk` blob for Falcon `06`) + user-provided `receivingAddress` (or `accountId`):
   - When only `receivingAddress` is provided without explicit `accountId`, resolve `accountId` natively via storage prefix `0x11 || address20` (`getstorage(core20, 0x11 || address20)` / `resolveAccountIdFromReceivingAddress`), verify `getAccountAddress(accountId) == receivingAddress`, and query live `getAccount(accountId)`.
   - Re-derive `(schemeId, pk)` using saved `derivation` / `memberDerivations` coordinates when available, or run a bounded deterministic `(schemeId, account, index)` scan over active PQ schemes when restoring solely from mnemonic + `receivingAddress`, compute `keyHash = SHA256(U8(schemeId) || pk)`, and verify fail-closed that `keyHash` equals `custodyKeyHash` (Mode 0) or an active entry in `members` (Mode 1). Refuse adoption on any mismatch.
3. **Event indexer discipline:** Indexers MAY index `AccountCreated`, `CustodyRotated`, `ThresholdApplied`, `GuardiansUpdated`, and `RecoveryFinalized` (`AccountCreated` & `CustodyRotated` are advisory hints only). Wallets MUST validate every discovered candidate against live `getAccount(accountId)` storage state and MUST NEVER trust indexer events alone.

#### 3.1 Algorithm discovery and optional stable identity

A tagged public key is `U8(schemeId) || rawPublicKey`, exactly the input to the existing key commitment. The registry determines the exact length. Reject unknown identifiers, slots without a key format, extra bytes and conflicting tags. This representation does not change the witness or keystore encoding. For untagged public keys, match against the commitments of current authorized keys using their registered identifiers. An ambiguous or missing match MUST NOT be resolved by length or by selecting a default curve. Matching public data alone does not prove possession.

For a new single-key SmartAccount the default workflow uses one Active key. Compute `accountId` from the first 20 bytes of SHA-256 of its tagged public key. Prefix the entry script with `bootstrapAccount(accountId)`, optionally followed by the requested calls. Use `DsaTx(0,0)` and a `0x01` proof. Confirm HALT and the resulting address and authority before showing success. Without further governance the account starts in Mode 0 at epoch 1 and rosterGen 0.

A wallet checking the default opening through an application log SHOULD match its transaction ID, Application HALT and a unique `AccountCreated` notification for the expected ID from SmartAccount. Check its receiving address, scheme and key commitment against the opening intent. Resolve the current authority independently. A missing receipt or a changed key requires reconciliation before presenting success. Check the outcomes of trailing calls separately. Confirmation of account creation alone does not establish a successful transfer.

For later Mode 0 payments use the saved ID, read `getAccount` and resolve `getKey(custodyKeyHash)`. Check the scheme, key commitment, current status and proxy. Sign with current counters. Push only `0x00 || rawSig`. An ML-DSA-65 invocation is 5,266 B at opening and 3,313 B afterwards. Missing or inconsistent state MUST stop signing. Do not infer a new account from the current key after rotation.

Wallets MAY implement `neo-sa-origin/v1` for new single-key accounts. Use the [derivation draft](https://github.com/neo-project/proposals/issues/258) with `(04, account, 0xffffffff)` for the origin. Use the first 20 wire bytes of the origin commitment as `accountId` and the standard 60-byte proxy for the receiving address. For the derivation draft's account-zero origin example the commitment is `6193e53011a1f0b911316ce808012fe29941de846c2bb7e8c4b5984d08a00b81` and the proxy hash in wire order is `76796aae2fa2987775ba13dec45c6bea838f605a`.

1. Verify network identity, SmartAccount availability, absence of the account and Active status of both schemes. Select a distinct daily key. Existing accounts MUST follow recovery, never automatic registration.
2. Sign the new key's `DsaAdmin(Rotate)` for `epoch=1, rosterGen=0` and a bounded expiry. Build a single transaction with `bootstrapAccount(accountId)` first, then `registerKey` for the daily key, `DROP` of the returned hash and direct `rotateCustody` with empty `oldAuth` and the new signature. The origin signs the final `DsaTx` at `epoch=0, rosterGen=0` with proof tag `0x01` and sufficient scope. Estimate both registrations and transaction costs before signing.
3. Require successful execution and confirm the same address, Mode 0, the daily commitment and epoch 2 before reporting activation and before displaying a receiving address for funding. If the origin loses trust before confirmation, suspend use of the identity and inspect live state. If state has changed or execution is uncertain, refresh live authority. The origin has no continuing recovery privilege.
4. Restore by locally deriving candidate origins in bounded pages (default accounts 0 through 3, at most 64 per page). Query account IDs only, verify each existing proxy address and use live custody or roster schemes for matching. Report an incomplete query separately from an empty page. Discovery grants no signing rights. Keep the backup required above. An independent signer requires its own recovery material. Deriving an old origin for identification does not authorize new registration under a Retiring scheme.

**Origin and scheme lifecycle.** After rotation the opening child has no implicit authority. Check any roles granted separately. Loss of the mnemonic or root affects other children derived from it. If ML-DSA-65 itself loses trust, wallets SHOULD suspend new openings and grants relying on it and review current custody, quorums, guardians and sessions. Rotating within the same scheme does not remove this dependency. Retiring is not an emergency freeze. Existing credentials can still verify under the network rules. This profile introduces no emergency override or guaranteed recovery.

#### 3.2 One account through the payment lifecycle (informative)

A wallet can offer one payment action for an account on a pinned network. A tagged initial key and the original account ID select different stages of that same account. The user need not switch accounts or remember the scheme number. Signing still requires the applicable authority and user consent.

```mermaid
flowchart TD
    A["Selected SmartAccount on a pinned network"] --> B["Check original ID, proxy and live state"]
    B --> C{"Confirmed state"}
    C -->|New local identity, no pending opening| D["Single-key opening proof 0x01"]
    C -->|Registered Mode 0| E["Resolve the current key and epoch"]
    C -->|Registered Mode 1| F["Collect the current roster quorum"]
    C -->|Unknown or inconsistent| G["Stop and reconcile"]
    D --> H["Open alone or include the first payment"]
    E --> I["Single-key proof 0x00"]
    F --> J["Threshold proof 0x02"]
    H --> K["Review fees and scope, sign and submit"]
    I --> K
    J --> K
    K --> L["Check execution and expected events at the same address"]
```

The diagram shows owner payments. Direct threshold creation (`0x04`) and session spending (`0x03`) have their own proof rules. A missing RPC response or an unresolved opening transaction does not establish absence. A known account that cannot be found requires reconciliation.

**Direct threshold opening cost (informative).** Check the recurring `0x02` quorum, the complete `0x04` witness and transaction limits, and the Application budget separately. For `N` members and the subset `U` missing from the key registry, fresh storage is `165 + 32*N + sum(38 + publicKeyLength[i] for i in U)` bytes. Multiply by the current storage price, then include execution, any trailing calls and a budget margin. Check the declared system fee against the target deployment's block policy. Verification gas and network fees have separate limits and pricing.

Ten new ML-DSA-65 members require 20.385 GAS for storage alone at 100,000 datoshi per byte. On a deployment with a 20 GAS block system fee limit, an existing payer can register a subset in an earlier transaction. Confirm each registered scheme and public key, then reprice before signing. Pre-registration alone creates no account and grants no authority. The opening still includes all N public keys and M signatures. The first payer and the number of prior registrations are deployment choices.

For a combined opening and GAS payment, append the transfer from the proxy with `ASSERT`. Display the fee payer, transfer amount and total declared fees, including the cost of first registration. For self-payment compare the proxy balance with the amount plus both fees. Verify the intended transaction's successful Application execution. Check the matching `AccountCreated` event, current authority and the expected native GAS `Transfer` from the proxy, including recipient and amount. The creation event alone cannot establish payment. Reconcile ambiguous results before retrying.

On rotation keep the identity binding, verify the new epoch and select the signer matching current authority. Do not derive an account from the replacement key. Requiring a new signature or a quorum can change the approval flow without a change of receiving address. A wallet may implement this routing locally. This example adds no consensus rule or required SDK method.

### 4. Client Transaction, Admin Governance & Confirmation UX (`REQ-SA-WALLET-004`, `REQ-SA-TX-002`)

#### 4.1 Post-Quantum Quorum Completeness Labeling (`REQ-SA-WALLET-004`)

Wallets and explorers MUST distinguish custody and recovery requirements from the algorithms used by scoped sessions. The reference SDK selects a summary value for `pqSecurityLevel` in the following order. The order resolves display precedence. It does not rank unlike properties by strength.

| Level | Meaning |
|---|---|
| `all_keys_pq` | Protected authority with active PQ custody, roster, guardians and all sessions included in the assessment. |
| `hybrid_co_auth` | Protected threshold authority where neither the active PQ group nor the remaining members alone reach M. |
| `pq_required` | Every effective custody quorum and every configured recovery quorum requires an active PQ key. |
| `pq_supported` | Active PQ participation is available but protected authority has not been established. |
| `classic_only` | No active PQ participation is established for the current authority. |

Report the active authority, recovery quorum, scoped delegations, pending changes and validator consensus separately. Where eligibility is known, let V count eligible signers and Q count confirmed active PQ signers among them. If V is below M report the quorum as unavailable. Otherwise `max(0, M - (V - Q))` is the minimum number of active PQ signatures in any such quorum. Apply the same calculation to confirmed active classical signers independently. Unknown families and retiring keys count towards neither confirmed group. This diagnostic MUST NOT relax the label requirements below.

The following rules govern the account label:

- **"Post-Quantum Protected" allowed ONLY when:**
  - Every committed custody/threshold/guardian key has been SHA-256-verified via `getKey(keyHash)`, AND
  - (`mode == 0` AND `custodySchemeId` is an `Active` post-quantum scheme (`04`, or future active `03`/`06`/`07`), **OR** `mode == 1` AND the count of non-`Active`-PQ members (classical `01`/`02` plus `Retiring` schemes) in `members` satisfies `N_classic < thresholdM`), **AND**
  - When `getRecovery(accountId)` reports configured guardians (`guardianThresholdM >= 1`), the count of non-`Active`-PQ guardians satisfies `N_classic,guardian < guardianThresholdM`.
- **Session scope:** A non-PQ session sets `allKeysPq = false` and requires a separate session warning. It does not change the custody and guardian quorum calculation (`pqProtected`). An incomplete session inventory cannot establish that every delegated key is PQ.
- **Mandatory classic-downgrade & live `guardianGen` visibility:** Whenever `mode == 0` holds a classical/retiring custody key, `mode == 1` has `N_classic >= thresholdM`, OR `0x5A` guardians have `N_classic,guardian >= guardianThresholdM` (allowing classical guardian recovery to bypass PQ custody), UIs MUST suppress "Post-Quantum Protected" and display an explicit downgrade exposure warning. Wallets preparing a fresh `SetGuardians (0x06)` call after clearing guardians (`guardianThresholdM = 0`) MUST read the live `guardianGen` directly from `getRecovery(accountId)` (which returns `[0, guardianGen, [], Null]` for an existing account with cleared guardians).

#### 4.2 Fee Sponsorship & Clear Governance Encoding

The first signer pays the fees. A fee-only sponsor uses `WitnessScope.None`. For self-payment, put the proxy first with the scope required for the intended calls. For sponsorship, place the payer first and include the proxy when the account authorizes the transaction (`REQ-SA-TX-001`, `REQ-SA-TX-002`).

**Two wallet examples (informative)**

| Wallet check | Sponsored NEP-17 payment | Relayed revocation of all sessions |
|---|---|---|
| Transaction signers | `[payer(None), proxy(CalledByEntry)]` | `[relayer(None)]` |
| Entry script | Call `transfer(proxy, to, amount, data)` directly and `ASSERT` success. | Call `revokeAllSessions(accountId, expiryBlock, authProof)`. |
| What the owner signs | `DsaTx` for the final transaction with the current `epoch` and `rosterGen`. The proxy witness carries the proof. | `DsaAdmin(RevokeAllSessions)` for the current `epoch`, `rosterGen`, `sessionEpoch` and chosen `expiryBlock`. Pass the nonempty proof as the method argument. |
| What the payer signs | The same transaction with its final nonce, fees, scopes and `ValidUntilBlock`. | The relayer signs the transaction. Its nonce and fees are independent of the owner's action proof. |
| Receipt to check | Application `HALT` and the expected token's matching `Transfer` event. | Application `HALT` and `AllSessionsRevoked(accountId, sessionEpoch + 1)` from SmartAccount, relative to the signed session epoch. |

**Direct governance.** Wallets SHOULD use `authProof = []` (zero bytes) by default for a self-paid direct management call when the proxy's primary authority signs the transaction and the direct entry call meets the account service's witness and scope rules. A separate fee payer also permits this path under the same conditions. Session witnesses and Oracle responses cannot use it. Rotation still requires the incoming key signature. If the proxy is absent as in the relayed example, provide the explicit action proof. Use a bounded `expiryBlock` for actions that include it, especially `ProposeThreshold` (`0x02`).

Wallets SHOULD combine atomic calls in one `tx.Script`, retaining the required `bootstrapAccount` prefix when opening an account. For example, a single opening witness can authorize direct calls to set guardians and grant a session in that transaction. Use `DROP` for discarded intermediate results and check any result on which success depends.

- **Canonical 8-action `DsaAdmin` (`0x01`–`0x08`) & `DsaGuardian` payload construction:** Wallets building detached `DsaAdmin` or `DsaGuardian` signatures MUST encode exact payloads per `nep-smartaccount` §3:

| Action Tag | Method | Exact `payloadHash32` Formula | Counter Bound |
|---:|---|---|---|
| `0x01` | `Rotate` | `SHA256(U8(newSchemeId) \|\| newKeyHash32 \|\| LE32(expiryBlock))` | `(epoch, rosterGen)` in outer prefix |
| `0x02` | `ProposeThreshold` | `SHA256(LE32(expiryBlock) \|\| U8(M) \|\| U8(N) \|\| memberKeyHash_0..N-1)` | `(epoch, rosterGen)` in outer prefix (`rid32 = DsaAdmin`) |
| `0x03` | `CancelThreshold` | `rid32` (verbatim pending proposal `rid32`, no `expiryBlock` field) | `(epoch, rosterGen)` + `rid32` |
| `0x04` | `GrantSession` | `SHA256(sessionKeyHash32 \|\| U8(scopeMode) \|\| allowedContract20 \|\| LE32(validUntilBlock) \|\| LE64(maxFeePerTx) \|\| LE32(expiryBlock) \|\| BE64(sessionEpoch))` | `(epoch, rosterGen, sessionEpoch)` |
| `0x05` | `RevokeSession` | `SHA256(sessionKeyHash32 \|\| LE32(expiryBlock))` | `(epoch, rosterGen)` |
| `0x06` | `SetGuardians` | `SHA256(LE32(expiryBlock) \|\| BE64(guardianGen) \|\| U8(guardianM) \|\| U8(N) \|\| guardianKeyHash_0..N-1)` | `(epoch, rosterGen, guardianGen)` |
| `0x07` | `CancelRecovery` | `rid32` (verbatim `DsaGuardian` recovery `rid32`, no `expiryBlock` or `guardianGen` field in `DsaAdmin`) | `(epoch, rosterGen)` + `rid32` |
| `0x08` | `RevokeAllSessions` | `SHA256(LE32(expiryBlock) \|\| BE64(sessionEpoch))` | `(epoch, rosterGen, sessionEpoch)` |
- **Explicit UX boundaries & legacy migration (`REQ-SA-TX-004`):**
  - Legacy classical ECDSA/Multisig N3 accounts carry **no** on-chain key rotation or original-address migration (`MUST NOT` preserve the old address); moving into SmartAccount (including `0x04` threshold genesis vaults) requires an atomic asset/vote transfer script with explicit confirmation.
  - SmartAccount accounts with `mode == 0` and unconfigured `0x5A` guardians have no independent recovery path if the sole custody key is lost; wallets MUST display `"No independent recovery: losing the only key may permanently lose access to the account."` without preselection.

#### Showing overlapping requests

Read `getAccount` and `getRecovery` at a common height. Show the proposed quorum and the recovery target separately, with their IDs, ready heights and end heights. If the snapshot changes during review, refresh the affected values and ask for confirmation again. A request past its end height can still occupy its slot.

- Before rotation, list both records that would be cancelled. In Mode 1 label the new key as fallback custody. The existing quorum continues to authorize payments.
- Before applying a proposal, show the recovery request that would be lost. Before finalizing recovery, show the pending proposal and the active quorum that would be removed.
- Cancelling just one request leaves the other in place. Cancelling a threshold proposal advances `rosterGen` and invalidates existing sessions. Cancelling recovery alone leaves those sessions unchanged.

Both execution calls take only `accountId`. They resolve the pending record at execution time. A preview cannot reserve a request ID. After confirmation, check the execution result and event IDs, then refresh both records, the active mode and the grants. If another operation took effect first, show the current state before offering a new action.

### 5. Layer-2 AI-Agent `AgentPolicyGuard` Interop Convention (`REQ-SA-SESSION-001` .. `002`)

External stateful policy contracts (daily GAS spend limits, token/DEX allowlists, recipient restrictions, slippage bounds) compose with `SmartAccount` without modifying Layer-1 core code or adding callbacks:

1. Account owner grants an AI-agent session key via `grantSessionKey` with `scopeMode = 2` (`CalledByGuard`), `allowedContract = guardHash` (`!= 00*20, != core20, != proxyAddress`), bounded `validUntilBlock`, and hard fee cap `maxFeePerTx`.
2. Agent constructs a `Transaction` placing the `AgentPolicyGuard` invocation before downstream asset transfers, setting the SmartAccount proxy signer scope to `WitnessScope.WitnessRules` enforcing `CalledByContract(guardHash)` on every `Allow` path—optionally tightened with per-transaction least-privilege conditions such as `[Deny(ScriptHash(NEO)), Allow(And(CalledByContract(guardHash), ScriptHash(GAS)))]` or `Group(...)` restrictions (`WitnessCondition` depth `< 3`, max `16` rules). Similarly, `scopeMode = 1` (`DirectContract`) agents MAY narrow `CustomContracts` using `WitnessRules` proving `ScriptHash(allowedContract)` on every `Allow` path (e.g., `Allow(And(ScriptHash(target), CalledByEntry))`).
3. `AgentPolicyGuard` calls read-only `SmartAccount.getTxSessionKey(accountId)` (which enforces live snapshot session liveness—faulting with `SA_SESSION_NOT_FOUND` if the `0x03` session was revoked mid-tx/mid-block—requires `CallingScriptHash == session.AllowedContract`, and charges `baseCpuUnits + verificationCpuUnits` to `SystemFee`) to retrieve the authenticated 32-byte `sessionKeyHash` for the current `tx`, rejects `Null`, atomically checks and updates its per-session policy state (daily spend quota, whitelist, slippage), and invokes target asset contracts triggering `Runtime.CheckWitness(proxyAddress)` (which independently re-checks live session liveness in the snapshot).
4. To end one delegation, call `revokeSessionKey`. This affects only that session. To end all delegations, call `revokeAllSessions`. It increments `sessionEpoch` in O(1). Neither operation changes the account address.

A client reading `getSessionKey` should distinguish the current record from permission to transact. Compare the planned inclusion height and the transaction's own expiry against the returned deadline. A null result can represent an occupied, revoked slot. For example, a grant through block 150 remains visible at block 151 until revoked or invalidated. Revoking it makes the query return null, but the same key cannot be granted again in that generation. Offer a different key to replace a single delegation. Explain the effect on other sessions before suggesting a global revocation.

For multiple session signers, compare the final transaction-wide network fee plus system fee against the smallest applicable cap. Equality is allowed. An estimate from an incomplete witness set cannot establish the final fee.

### 6. Pre-Mainnet Operational Drills (`REQ-SA-GATE-001`)

Prior to mainnet activation, wallet, SDK, indexer, and node teams MUST jointly pass three end-to-end drills across **Launch Baseline (`01`/`02`/`04`)**, reserving heavy alternative-scheme boundary stress for each scheme's coordinated activation gate (`REQ-SA-SCHEME-003`):

1. **Drill 1 (Old-key double rejection):** Execute `rotateCustody`, then submit both an on-chain transaction (`DsaTx` with prior `epoch`) and an off-chain dApp login challenge using the retired key; both MUST reject immediately with zero dual-active window.
2. **Drill 2 (Large-threshold full-stack stress):** Exercise `4-of-5` and launch-mandatory `10-of-10` ML-DSA-65 across the signer, RPC, mempool, consensus and indexer. For 10/10, measure the `0x02` payment invocation (33,096 B, 80,609,802 datoshi for verification at `F=300,000` under Huyao) separately from the `0x04` opening invocation (52,628 B). Quote opening execution and storage separately. The following registered-payment tests are mandatory before promotion of each corresponding Reserved scheme. In a configuration enabling that scheme, test `8-of-10` SLH-DSA-SHA2-128s (`07`), `9-of-10` UOV (`03`) or `9-of-10` Falcon (`06`). A 9/10 UOV direct opening exceeds the invocation limit and MUST be rejected.
3. **Drill 3 (Spare-device seed recovery):** Restore a rotated SmartAccount on a clean device solely from BIP39 mnemonic + non-secret `(accountId, receivingAddress)` (or `receivingAddress` -> `0x11` `resolveAccountIdFromReceivingAddress` + `meta.derivation` / bounded scan), verify via live `getAccount`, and authorize an on-chain spend to a whitelisted recipient.

### Returning to one controller

For `M=0, N=1` the proposed member array MUST contain exactly the incumbent `custodyKeyHash`. Show its scheme and full hash, the existing live quorum, and the execution window. Compare against current threshold-mode state at proposal and before execution. Reject the old empty target. To select a different key first rotate custody, then reload the new epoch and obtain fresh approval. Cancelling the return does not cancel the previous rotation. A single-key account has no active roster after execution. Clearing guardians continues to use an empty guardian array.

## Rationale

Wallets can recognize the proxy by its complete 60-byte template, including the read-only call, method, native target and argument order. The name `verify` alone does not identify a SmartAccount. For a fee estimate, include both the verification script and the expected proof push. The invocation lengths in this draft exclude the verification script and the two outer length prefixes. The transaction payer is the first signer and may differ from the account authorizing a call.

Separating ecosystem interoperability rules from key derivation (`nep-pq-key-derivation`), private key storage (`nep-pq-keystore`), wallet files (`nep-pq-wallet`) and Layer-1 native consensus (`nep-smartaccount`) lets wallet UIs, dApp SDKs, block explorers, and third-party `AgentPolicyGuard` contract authors implement one cohesive client contract without touching consensus invariants. Requiring live `getAccount` lookups, `(networkMagic, accountId, epoch, rosterGen)` binding, `(accountId, receivingAddress)` exports, and strict `N_classic < M` PQ completeness directly closes the real-world rotation, recovery, and quorum-downgrade gaps identified in cross-chain post-quantum deployments.

## Backwards Compatibility

Purely additive Layer-2 client and contract integration conventions. Classical ECDSA wallets and NEP-17/NEP-11 dApps remain compatible with zero changes; dApps accepting `SmartAccount` off-chain logins simply upgrade from static `CheckSig` address checks to `SmartAccount.verifyMessage` / live `getAccount` verification.

## Test Cases

All digests below match `protocol/vectors.json` and reference client tests.

### TC-1: Off-chain `DsaMsg` (134 B)

- **`DsaMsg` (`134` B preimage, `protocol/vectors.json`, mainnet `860833102`, `epoch = 1`, `rosterGen = 0`, `appDomain = "app.neo.org"`, `payloadHash = 00..1f`):**
  - `appDomainSha256Hex`: `48215797aa3414d2ce974cc4667c753819a88b1b6935f60a2c43caaccbfea1c2`
  - `DsaMsg.digestHex`: `76c92f62a557d6fa9d6b0869ae89bcdebb7761cb69badba86d68f460e90804ae`

### TC-2: Full `DsaAdmin` Governance & Session Client Vectors (`vectors.json`)

- `DsaAdminGrantSession` (`0x04`, `sessionKeyHash = sampleKeyHash04`, `scopeMode = 2`, `allowedContract = GAS`, `validUntilBlock = 1500000`, `maxFeePerTx = 100000000`, `sessionEpoch = 0`):
  `payloadHashHex = 1cb36c299cccf76d1645ad29fe33b5d5cf2444f34e880b3941e105a84783ce5e`,
  `digestHex = 517deebe314f21c55a671181c810b86c0dcb02c12df423d9d79cda00c472e69e`
- `DsaAdminSetGuardians` (`0x06`, `guardianGen = 0`): `payloadHashHex = 0174e5696d6415a247a8b2918a961c426978cb1631294caf274af5627348385f`, `digestHex = 50fedf2a04e2a1fbacbaf5ea0c035e6c12ca003022f1a5019b09614d1df746e6`
- `DsaAdminSetGuardiansGen3` (`0x06`, `guardianGen = 3`): `payloadHashHex = 3535726c11617cfca9cd6bbb409024b944bbea3b05dbe17e8fa87a4a51b024b2`, `digestHex = 4e7cee47db91a909509962232fcace66359f59d1932b53e35e083c40d047a621`
- `DsaAdminCancelRecovery` (`0x07`): `digestHex = 4fa2fca985345bd15ecdf4deae5b805b92c919fb614921109fd46d44252f8e55`
- `DsaAdminRevokeAllSessions` (`0x08`, `sessionEpoch = 0`): `payloadHashHex = da75bca7a4e482ce0f46ec72c3a0cac13ac94d65cdbec3a7967e085322669a31`, `digestHex = 6974e4b596bfcafc77b7dd1d4a0ede489bcbf14621966e1a85f3f317bfdf2baa`
- `DsaAdminRevokeAllSessionsEpoch7` (`0x08`, `sessionEpoch = 7`): `payloadHashHex = 67981f913ae6806a5f318f8eb59e129d314b4424f2fd5c82cc3a7fb6b745a9cc`, `digestHex = 10a674987f807068bcee4dddd8fe949554919c36a79307f73cc66e442f43f157`

### TC-3: Post-Quantum Quorum Completeness & Recovery Matrix

| Configuration | `M` | `N` | `N_classic` | `"Post-Quantum Protected"` Permitted? | Expected Behavior |
|---|---:|---:|---:|---|---|
| Mode 0 (`custody = 04`) | — | — | — | **Yes** | Permitted (`Active` PQ custody) |
| Mode 0 (`custody = 01`) | — | — | — | **No** | Mandatory classical warning |
| Mode 1 (`1 x 01`, `2 x 04`) | `2` | `3` | `1` (`< 2`) | **Yes** | At least 1 PQ signer always required |
| Mode 1 (`2 x 01`, `1 x 04`) | `2` | `3` | `2` (`>= 2`) | **No** | Downgrade warning (classic quorum bypass) |
| Mode 0 (`custody = 04`) + Guardians `1-of-1` (`01`) | `1` (guard) | `1` (guard) | `1` (`>= 1`) | **No** | Downgrade warning (classic guardian recovery bypass) |
| Spare-device restore (`wrong receivingAddress`) | — | — | — | N/A | Fail-closed rejection against `getAccount` |

### TC-4: `profileDigest` Pin & Operational Gate Readiness

All client verification harnesses MUST assert `profileDigest == 66d442ce4b7a4ed554b69515413a15adbdc30da6840215094b4bc864777e36d6` and pass all three `REQ-SA-GATE-001` drills prior to production use.

### TC-5. One address before and after rotation

Open a single-key account and transfer one unit of GAS in the same transaction. Verify both events, Mode 0 and epoch 1. Register a distinct eligible replacement key, execute an authorized rotation with its acceptance signature and verify epoch 2. Send a second payment. The original account ID, proxy bytes and receiving address match in all three transactions. The second payment uses the replacement key. A log containing only creation, a wrong recipient or two outgoing transfers cannot confirm the single payment in section 3.2. An unavailable state query cannot trigger another opening.

### TC-6. Two pending requests

Prepare a rotation while both records exist. Check that the confirmation lists both cancellations. Cancel recovery separately and refresh the preview. Only the threshold cancellation should remain. After rotation, confirm that the receiving address is unchanged and the wallet stops offering previous sessions.

## Implementations

This draft makes no deployment claim. Reference JS SDK client helpers (canonical transaction/session builders, `checkPqQuorumCompleteness`, spare-device Drill 3 recovery tests) and read-only explorer are identified by local paths in `neo-os-aa` (`sdk/js/src/native/`, `frontend/src/features/native/`).
