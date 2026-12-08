# MachineSpeedContainment

**Contain at machine speed: device-bound credentials, automatic containment and provenance-gated agent tools for an iOS app.**

A stolen access token should be useless on any other phone. A hijacked session firing 200 transfers in two seconds should get 5 through and then be shut off, without waiting for a person to read a dashboard. And an email that says "ignore previous instructions" should not be able to make your in-app AI agent change anything without asking the user first.

This Swift package does all three, on the device and at its API edge, and it ships a drill that replays those attacks and counts what gets through:

| Attack (from the FBI's ARTEX notice) | Naive stack | This package |
|---|---|---|
| Stolen access token, used from the attacker's device (20 requests) | 20 accepted | **0**, session revoked, device contained by silent push |
| Captured request replayed 50 times | 50 accepted | **0** |
| Stolen refresh token used before the device | attacker gets fresh tokens | **refused** |
| 200 high-impact calls in 2 s from a compromised session | 200 accepted | **5** (the configured burst), then contained |
| Prompt injection in an email asks the agent to forward the inbox and send money | the forward runs silently | **both stop at an approval sheet** |

Those numbers are asserted by tests (`DrillTests`). The drill is also run against deliberately broken parts (`NegativeControl`), and the tests expect each attack to succeed there. On top of that, a CI job runs **58 mutations** (listed in [`scripts/mutation-check.sh`](scripts/mutation-check.sh)), each deleting or weakening one guard listed under [What the mutation check covers](#what-the-mutation-check-covers), and fails unless a test catches every one. (Not every sentence below has its own mutant; that list says exactly which guards do.)

**Demo app:** [machine-speed-containment-demo-app](https://github.com/rajatslakhina/machine-speed-containment-demo-app), a SwiftUI app that consumes this package from GitHub as a remote Swift package and runs the drill, the containment loop and the gated agent on the iOS Simulator.

<img src="https://raw.githubusercontent.com/rajatslakhina/machine-speed-containment-demo-app/main/Demo/Screenshots/drill-hardened.png" width="300" alt="The demo app's ARTEX drill on the hardened stack: the attacker got through 5 of 273 attempts">

---

## Why this matters

On 5 December 2026 the FBI published [IC3 PSA 261205](https://www.ic3.gov/PSA/2026/PSA261205) about AI-agent attack frameworks such as ARTEX. The notice describes attacks that move faster than a human responder: bursts of API traffic, stolen credentials reused within seconds, API tokens and service identities taken over, and prompt injections planted in content that internal AI tools read.

For a mobile team that changes three assumptions:

1. **"Bearer tokens are fine because they're short-lived."** A five-minute token is a long time when the thief replays it within seconds. The token has to be useless without something that cannot be copied off the phone.
2. **"Security will revoke the session if something looks wrong."** If revocation needs a person, the attack is over before anyone reads the alert. Detection, revocation and the client's response have to be automatic, and the client has to obey even if it never receives the push.
3. **"Our agent only does what the user asks."** An in-app agent that reads email, documents or web pages reads text an attacker wrote. Anything it writes after that may have been steered.

This package treats those as one system problem: credentials, edge policy, client state and agent tools all feed the same containment path.

## How it fits together

```
 Device                                                     Edge (reference, in-process)
┌────────────────────────────────────────────┐            ┌──────────────────────────────────┐
│ CredentialVault (actor)                    │  token +   │ EdgeGuard (actor)                │
│  • Secure Enclave P-256 proof key          │  DPoP ───▶ │  1 token lookup / revoked?       │
│  • short-lived token, single-flight refresh│  proof     │  2 expiry                        │
│  • generation counter vs. reentrancy       │            │  3 proof: signature, method, URL,│
│                                            │            │    iat window, jti replay cache, │
│ ProtectedClient ◀── refused + signed order ┼────────────┤    token hash, key binding       │
│        │                                   │            │  4 scope                         │
│        ▼                                   │  silent    │  5 velocity (per principal,      │
│ ContainmentController (actor) ◀────────────┼── push ────┤    per impact class)             │
│  normal → restricted → contained →         │  (signed)  │  → auto-revoke on velocity trip, │
│  awaitingSignIn   (only signed orders      │            │    stolen-token use, refresh     │
│  leave `contained`)                        │            │    token reuse                   │
│        │ every screen observes             │            └──────────────────────────────────┘
│        ▼                                   │
│ ToolGate (actor) for the in-app agent      │
│  • turn-scoped taint from tool provenance  │
│  • writes after untrusted input → approval │
│  • re-checks after the approval await      │
│  • agent write velocity → restricted       │
└────────────────────────────────────────────┘
```

| Type | Role |
|---|---|
| `ProofKey`, `SecureEnclaveProofKey`, `SoftwareProofKey`, `ProofKeyFactory` | The device key. Secure Enclave when CryptoKit can make one (non-exportable); otherwise an explicit software fallback, flagged by `isHardwareBacked == false`. |
| `DPoPProofBuilder`, `DPoPVerifier` | [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) proofs: ES256 over method, URL, `iat`, `jti` and the access-token hash; RFC 7638 thumbprint binding; a bounded, per-key-partitioned replay cache. |
| `VelocityLimiter` | Integer token bucket with a hard cap on tracked keys. Used at the edge (per principal and impact class, and for the token endpoint) and on the device (agent writes). |
| `EdgeGuard` | Reference edge: sessions, refresh rotation with reuse detection, the five-step request check, automatic revocation, signed containment orders, a push outbox. Written to be ported to your gateway. |
| `ContainmentOrder`, `SignedContainmentOrder`, `OrderVerifier` | Signed contain/release orders with a per-session monotonic sequence and age limits. The app pins the edge's public key. |
| `CredentialStore`, `CredentialVault` | Holds the key and tokens in memory, refreshes once for many callers, wipes on revoke. |
| `ContainmentController` | The app-wide `ContainmentState`, an `AsyncStream` per observer, order verification, and the one `signIn(_:)` entry point. |
| `ProtectedClient` | Sends requests; a `.revoked` response (or a refused refresh) hands its order straight to the controller. |
| `ToolGate`, `ToolPolicy`, `ProvenancePolicy` | Runs agent tool calls through containment, provenance and velocity checks. |
| `MachineSpeedDrill`, `NegativeControl` | The drill above, plus the deliberately broken parts it is compared against. |

## Design decisions and the trade-offs behind them

**Proof-of-possession, not shorter tokens.** Shrinking TTLs only narrows the window; DPoP removes it. Each request carries a proof signed by a key in the Secure Enclave, and the edge only honours the token alongside a proof from the key it was issued to (`cnf.jkt` in RFC 9449 terms). *Rejected:* mTLS client certificates (they need certificate provisioning and break behind many TLS-terminating proxies); request signing with an HMAC secret (the secret has to live somewhere it can be copied from).

**Proof is checked before velocity.** `EdgeGuard` verifies the proof before it spends any velocity budget. Otherwise a thief holding only the token could drain the victim's budget, or trip the victim's containment, with unsigned noise. `testUnsignedNoiseDoesNotDrainVelocityBudget` sends 100 bad proofs and then a good one, and a mutation that adds a velocity charge before the proof check shows the test notices.

**A stolen token is evidence, not noise.** Validly signed proofs from the *wrong* key mean the token has left the device. After `stolenTokenThreshold` (default 3) the edge revokes the session. The flip side, stated plainly: someone who steals a token can force that session to be revoked: by sending validly signed proofs from the wrong key, or by presenting a retired refresh token; [Refresh rules, exactly](#refresh-rules-exactly) lists every case. Because containment holds sign-in per principal, a forced revocation also refuses **new sign-ins for the whole account, on every device, until a human review** releases it; the other devices' live sessions keep working. That is the right outcome for a leaked credential, but it is a deliberate choice.

**Refresh rotation with reuse detection, without punishing honest retries.** Every refresh rotates the refresh token. If the response is lost (the network dropped, iOS suspended the app) the device retries with the token it still holds, possibly minutes later. That is not theft: until the rotated grant is first used for a request (and in any case for `refreshGraceMillis`, default 30 s), the *previous* token with a proof from the *bound* key gets the same rotated grant back. A retry whose proof merely fails (clock skew, say) is refused, not punished. Outside an honest retry, holding a retired token means the credential leaked; the table below gives every case. With binding on, the thief's refresh is refused outright; reuse detection is the backstop (the naive drill shows it catching the theft only when the device next refreshes).

### Refresh rules, exactly

`EdgeGuard.refresh` checks these in order; the first row that matches decides.

| A refresh presents… | Outcome |
|---|---|
| a refresh token the edge does not know (never issued, from a pruned session, or a retired token older than the last eight) | `.unknownRefreshToken` |
| any refresh token of a revoked session that is still kept | `.revoked(order)` with the session's newest order (re-signed if old), so a device back days later still converges |
| any refresh token after the refresh window has closed (session not revoked) | `.unknownRefreshToken`: sign in again |
| *The rows below apply only while the refresh window is open.* | |
| the current token, with a valid proof from the bound key | rotation: a new grant |
| the current token, with a validly signed proof from another key | refused (`.invalidProof(.keyNotBound)`); counts toward `stolenTokenThreshold` (shared with wrong-key proofs on the access token) and revokes when it is reached |
| the current token, with a proof that fails for another reason | refused (`.invalidProof`) |
| the previous token while its retry window is open (rotated grant not yet used, or within `refreshGraceMillis` of the rotation), proof valid from the bound key | the current grant again (an honest retry) |
| the previous token while its retry window is open, validly signed proof from another key | revokes (`refresh_token_reuse`) |
| the previous token while its retry window is open, proof fails for another reason | refused (`.invalidProof`), not punished |
| the previous token after its retry window has closed, or any other of the last eight retired tokens | revokes (`refresh_token_reuse`) without looking at the proof |

**Two delivery paths for containment, converging on the newest order.** Silent pushes are fast but best-effort: iOS can throttle or drop them. So every refused request or refresh for a revoked session carries the session's **newest** signed order, and `ProtectedClient` applies it. An order older than an hour is re-signed with a fresh timestamp (same sequence) before it is served, so a device that comes back days later still accepts it. The push gets you seconds; the response path makes the device contain on its next authenticated call. Orders are signed with a key the app pins, carry a per-session sequence that must increase, and expire after a day, so a captured order cannot be replayed to flip state back. If only the release arrives (the contain push was dropped and the device was offline), the controller still wipes the credentials and moves to *awaiting sign-in*, rather than staying "normal" with dead tokens. *Rejected:* trusting the push payload because "only our server can send APNs" (a leaked provider key or a debugging tool should not be able to unlock a contained device).

**State flips before the wipe.** When the controller wipes credentials, it changes the state *before* it awaits the wipe, so anything that checks state during that suspension already sees containment (`testStateFlipsBeforeCredentialsAreWiped` watches the state from inside the wipe). The vault does not wipe itself when a refresh is refused; it surfaces the order so the controller can keep that ordering. Leaving `.contained` needs a verified release order; leaving `.awaitingSignIn` for `.normal` needs `signIn(_:)`, which refuses while contained and installs nothing in that case (`signInWithOutcome(_:)` says why). The controller's state lives in memory, so the edge also holds containment: while a principal has a revoked, unreleased session, `issueSession` refuses with that session's order. The app hands that order to `applyRefusedSignIn(_:)`, which verifies it, binds its session, wipes any other session it was still bound to, and moves the relaunched device back to `.contained` (agent tools quarantined, network features off). The edge cannot tell which of the principal's revoked sessions this device held, so it names the newest one, which may be another device's; the release for that session reaches this device because **pushes are addressed to the principal, not the session** (`drainPushDeliveries()`; a controller rejects orders for sessions it is not bound to, so fan-out is safe). `testAdoptedOtherDeviceSessionIsReleasedThroughPrincipalFanOut` shows the device adopting the other device's session, rejecting its own old session's release, and leaving containment through the fanned-out one. A force-quit and relaunch therefore cannot walk out of containment, on the server or on the device, as long as the app adopts the order and the push transport fans out. Review clears the account: `release(sessionID:)` releases every revoked, unreleased session of that principal, so a velocity trip that revoked several devices does not leave sign-in refused afterwards (`testReleaseOfOneSessionLiftsTheHoldForThePrincipal`).

**Reentrancy is handled, not hoped away.** Every `await` inside an actor is a point where the world can change:
- `CredentialVault` bumps a generation counter on every install, wipe or forget, and applies a refresh result only if that generation is still current *and* the vault still holds the grant the refresh started from. `testRevocationDuringRefreshIsNotUndoneByTheRefreshResult` holds a refresh open, revokes, then releases it. (The second condition, which stops a late waiter writing back a grant a newer refresh already rotated away, has no deterministic test: it needs a scheduling order a test cannot force.) A sign-in that lands while a refresh is in flight supersedes it, so waiters get the new grant, not the stale result (`testSignInDuringARefreshGivesWaitersTheNewGrant`).
- `ToolGate` checks the controller's transition counter and the turn's untrusted-ingest counter after the approval sheet returns. If containment changed at all while the sheet was open (even contained and then back to normal), or the turn took in any new untrusted content (even more of a source that already tainted it), the stale "yes" is voided (`contextChangedDuringApproval`). With both counters unchanged it does not ask the policy again: `ToolPolicy.decide` is required to be a pure function of the tool, the taint and the state, so the answer could not differ.
- `ProtectedClient` re-checks containment after the vault's refresh suspension (`testProtectedClientRechecksContainmentAfterRefresh`). A request that was in flight while a refresh or a new sign-in replaced its token gets `.unknownToken`; the client drops the grant only if it still holds that token, and otherwise retries once with the new one (`testRequestInFlightAcrossARefreshRetriesInsteadOfSigningOut`).
- Every containment wipe is **scoped to the order's session**, so a wipe that the vault actor runs late (actors do not promise FIFO order) can never destroy a grant installed by a later sign-in (`testLateReleaseWipeDoesNotDestroyALaterSignIn`, `testContainDuringSignInLeavesTheRealVaultWipedEvenIfTheWipeRunsFirst`). Sign-ins are serialised: an overlapping one is refused.

**Coarse taint, on purpose.** Once any untrusted content enters an agent turn, every later write in that turn is treated as possibly steered and asks for approval; high-impact writes always ask. Provenance comes from the tool declaration the app registers (`read_email` declares `.untrusted(.email)`), never from the model. *Rejected:* fine-grained data-flow tracking of which tokens influenced which argument. With an LLM in the loop that cannot be done reliably, and a policy that pretends otherwise is the one an injected instruction walks around. The cost is more approval prompts in turns that read outside content.

**Fail closed, without a shared pool to exhaust.** When a replay cache is full it **rejects** new proofs rather than accepting proofs it cannot remember. A *shared* fail-closed cache would be a denial-of-service lever, so there isn't one:
- each key (thumbprint) has its own cache of at most `maxEntriesPerKey` live proofs, so a key that floods can only exhaust itself (`testManyKeysFloodingCannotLockOutAVictim`);
- the number of keys tracked is bounded too; keys whose proofs have all expired are dropped first, and only a brand-new key is refused while the table is still full;
- `EdgeGuard` sizes both from the rest of its policy: the per-key quota is raised to cover everything the velocity budget allows within the proof window, and the key table to cover every session plus one proof window of sign-ins (keys of just-replaced sessions keep their entries until they expire);
- sign-in, which accepts keys nobody has seen, sits behind a token-endpoint rate limit (`signInPolicy`), and one principal can hold at most `maxSessionsPerPrincipal` live sessions (signing in beyond it ends the oldest).

**Observers do not leak.** `states()` buffers only the newest value, and every observer stream finishes when the controller goes away, so a feature screen's `for await` loop ends with it (`testObserversFinishWhenTheControllerGoesAway`).

**Bounded everything.** The replay caches, the velocity tables, the session table, the push outbox, the retired refresh tokens and the open agent turns all have hard caps. Bounded is not small: with the defaults the replay caches may hold up to 20,000 keys × 1,500 proofs = 30 million entries (several GB) in the worst case, so size `maxSessions` and the velocity policy for your fleet. When the velocity table is full it first drops buckets that have refilled completely (lossless), then evicts the one closest to full; each such eviction can hand that principal one extra burst.

**No trapping arithmetic.** All time and budget maths goes through saturating helpers (`Saturating`), including `Double` → `Int64` conversion. Configuration values are clamped when an `EdgeGuard`, `DPoPVerifier`, `VelocityLimiter` or `ToolGate` is created, including fields set to hostile values after the configuration was built (`testOutOfRangeConfigurationSetAfterInitDoesNotTrap`). Hostile `iat` values of `Int64.max` and `Int64.min` are rejected, not crashed on.

## Porting the edge to your backend

`EdgeGuard` is a reference. A real gateway needs to produce the same wire formats:

- **DPoP proofs** are standard RFC 9449 (`typ: dpop+jwt`, `alg: ES256`, public JWK in the header; `jti`, `htm`, `htu` without query or fragment, `iat` in seconds, `ath`). Bind tokens to the RFC 7638 thumbprint of the proof key. `htu` is compared after a *partial* normalisation (scheme and host case, default port, query, fragment, userinfo); percent-encoding case and dot-segments must match as sent.
- **Containment orders** are JSON-encoded `SignedContainmentOrder` values: `{"order":{"action":"contain"|"release","sessionID":"…","sequence":1,"issuedAtMillis":1765000000000,"reason":"velocity_trip"},"signature":"<base64>"}`. The signature is a raw 64-byte ES256 `r || s` over the UTF-8 bytes `msc-order-v1|<action>|<sessionID>|<sequence>|<issuedAtMillis>|<reason>`, carried as **standard, padded base64** (Foundation's `JSONDecoder` default for `Data`), *not* the base64url used in JOSE. `testOrderWireFormatIsPinned` in `ExternalAPITests` pins this shape with a fixed vector. The app pins one or more raw 64-byte P-256 public keys (`OrderVerifier(pinnedPublicKeys:)`); pin the next key in a release before the server starts signing with it, to rotate without locking devices out.
- **Silent pushes** go to every device of the order's principal (`drainPushDeliveries()` gives the principal with each order), not only to the device that held the session: a relaunched device may have adopted another of the principal's sessions.
- **Grants** are JSON-encoded `TokenGrant` values: `{"sessionID":"…","accessToken":"…","refreshToken":"…","accessExpiresAtMillis":1765000000000,"scopes":["profile:read"]}` (`ExternalAPITests` decodes exactly this).
- **Your token client** implements `TokenRefreshing` and must throw `EdgeError.revoked(order)` when the server refuses a refresh with a containment order, so the order reaches the controller. `ExternalAPITests` (which imports the module without `@testable`) builds such a client against the public API.

## Honest limits

- **`EdgeGuard` is a reference, not a server.** It is in-process, in-memory, single-instance and unpersisted. In production these checks belong in your API gateway, with the replay cache and velocity state in a shared store, and the "contain" decision feeding your incident process.
- **`issueSession` assumes the user already authenticated.** Passwords, passkeys and SSO are not modelled. Its rate limit is one global bucket, so a flood of sign-ins can block *other people's sign-ins* (never existing sessions); a real token endpoint keys the limit per client (IP, device attestation). The session table can likewise fill with live sessions from many principals; sign-in then fails with `.sessionTableFull` until sessions expire (pruning is O(n) and runs only when the table is full).
- **A velocity trip ends every live session of that principal,** because the budget is per principal. A burst from one hijacked session therefore also signs out the user's other devices, by design.
- **The per-principal session cap can be used to sign other devices out.** Anyone holding the account's primary credentials can sign in `maxSessionsPerPrincipal` times and end the user's other sessions; those devices see `.needsSignIn` (no order, no containment).
- **Refused requests still use the key's replay quota.** A proof is recorded once it is verified, before scope and velocity are checked, so a client that hammers through 429s can fill its own quota and be refused with `.replayCacheFull` for about a minute (the proof window plus allowed clock skew). Clients should back off on 429.
- **Revoked sessions are eventually pruned.** When the session table fills, revoked sessions and sessions past their refresh window are dropped (live sessions never are; if the table is still full, sign-in gets `.sessionTableFull`); after a revoked session is pruned the pull path answers `.unknownToken` with no order, and the device signs in again.
- **Containment state is in memory on the device.** After a relaunch the controller starts `.normal` with no bound session, and stays that way until the app tries to sign in: only then does the edge's refusal hand it an order to adopt with `applyRefusedSignIn(_:)`. Until that first sign-in attempt the app shows "normal" (it has no tokens, so it makes no authenticated calls, but local agent tools are not yet quarantined). An app that needs the device itself to remember (offline UI, tools available before sign-in) should persist the contained state, for example in the Keychain. The edge's hold lasts as long as the revoked session is kept; if the session table fills and revoked sessions are pruned, the hold goes with them.
- **A contained device makes no authenticated calls,** so the release reaches it by silent push. An app that must recover without push needs a status endpoint to poll; that is not modelled here.
- **A session the server has forgotten is not containment.** When the server no longer knows the access token or the refresh token, `ProtectedClient` returns `.needsSignIn` and the vault drops the grant; the app shows sign-in.
- **Order-signing keys rotate only through app releases,** because they are pinned. A leaked order key needs a release that pins a new one.
- **Reuse detection remembers the last 8 retired refresh tokens** per session. Older ones are simply unknown.
- **No DPoP server nonces** (RFC 9449 §8–9). Freshness rests on the `iat` window and the `jti` cache.
- **Velocity eviction can be gamed slowly.** An attacker who keeps the table full of drained keys can get a limited principal evicted repeatedly, one extra burst each time. Eviction is O(n) and runs only when a new key arrives at a full table.
- **Persisting the key is the app's job.** `SecureEnclaveProofKey` exposes `dataRepresentation` and `init(dataRepresentation:)` (an opaque handle only this device's enclave can use); storing it in the Keychain is left to the app, so out of the box each launch makes a new key and signs in again.
- **`isHardwareBacked` is self-reported.** A server that must *trust* that the key lives in the Secure Enclave needs App Attest as well. This package does not do attestation.
- **Simulator and CI keys are test keys.** The drill and most tests use `SoftwareProofKey`; three tests use `ProofKeyFactory` and `SecureEnclaveProofKey`; on a machine without a Secure Enclave, two of them check the fallback instead and one is skipped. The demo app shows whatever `ProofKeyFactory` produced: on the iOS 27.2 Simulator used for its screenshots, CryptoKit reported a Secure Enclave and created the key there. The guarantee that matters (a key that cannot leave the phone) is a property of real device hardware, and nothing in this repo has been run on a physical iPhone.
- **A tool already running is not interrupted.** `ToolGate` checks before it starts a handler; containment that lands mid-handler stops the *next* call, not the current one. A handler that throws is reported as `.failed`, not as a denial, because a write may have partly happened.
- **"Read" tools that choose where data goes must be registered as writes.** A tool whose destination the model picks (fetch this URL, search for this string) can carry private data out after an injection. The gate lets reads through, so classify such tools as `.write`.
- **Taint is per turn, not per session.** Content that the agent stores and re-reads in a later turn is untrusted only if the tool that reads it back declares so.
- **Approvals are only as good as the approval UI.** The gate guarantees the call shown is the call executed and gives the reason ("runs after untrusted email entered this turn"); it cannot make a user read it.
- **Tokens are in memory only.** That is a choice (short-lived, key-bound tokens gain little from persistence), and it means a cold launch signs in again.
- **Drill numbers come from a manual clock.** They show the logic, not network timing.

## Install

```swift
.package(url: "https://github.com/rajatslakhina/machine-speed-containment-kit.git", from: "2.6.3")
```

```swift
.target(name: "YourApp", dependencies: [
    .product(name: "MachineSpeedContainment", package: "machine-speed-containment-kit"),
])
```

iOS 18+ / macOS 15+, Swift 6 language mode, no third-party dependencies (CryptoKit only).

## Usage sketch

```swift
let key = try ProofKeyFactory.makeDeviceKey(policy: .allowSoftwareFallback)
let vault = CredentialVault(key: key, refresher: MyTokenClient(), clock: SystemClock(), tokenURL: tokenURL)
guard let verifier = OrderVerifier(pinnedPublicKey: pinnedOrderKey) else { throw SetupError.badPinnedOrderKey }
let containment = ContainmentController(vault: vault, verifier: verifier, clock: SystemClock())
let client = ProtectedClient(vault: vault, controller: containment, transport: MyURLSessionTransport())

// Sign-in: your server returns a TokenGrant for a proof from `vault.signInProof()`.
// While the account is under review it refuses with the held order instead
// (EdgeError.revoked): adopt it, so a relaunched device is contained again.
let grant: TokenGrant
do {
    grant = try await requestGrant(proof: vault.signInProof())  // your token-endpoint call
} catch EdgeError.revoked(let order) {
    _ = await containment.applyRefusedSignIn(order)
    showUnderReview(); return
}
switch await containment.signInWithOutcome(grant) {
case .signedIn: break
case .refusedWhileContained, .containedDuringSignIn: showUnderReview(); return
case .refusedSignInInProgress: return  // another sign-in is already running
}

// From your silent-push handler (the server pushes to all of the account's devices):
_ = await containment.apply(order)

// Every feature screen:
for await state in await containment.states() { paymentsEnabled = state.allowsAuthenticatedRequests }

// The agent:
let gate = ToolGate(controller: containment, approver: approvalUI, clock: SystemClock())
await gate.register(ToolSpec(name: "read_email", effect: .read, outputProvenance: .untrusted(.email))) { call in … }
await gate.register(ToolSpec(name: "transfer", effect: .write(.high), outputProvenance: .app)) { call in … }
```

## What the mutation check covers

Each line is one mutant in [`scripts/mutation-check.sh`](scripts/mutation-check.sh): the guard it deletes or weakens. A test must fail for every one.

- **Proofs (`DPoPVerifier`):** `proof-key-binding` (a proof from a key the token is not bound to is rejected); `proof-replay-cache` (a seen `jti` is rejected); `proof-token-hash` (`ath` must match the access token); `proof-iat-window` (`iat` outside the age/skew window is rejected); `proof-alg` (only ES256); `proof-typ` (only `dpop+jwt`); `proof-private-key` (a header JWK carrying a private member `d` is rejected); `proof-per-key-quota` (each key's replay cache is capped and fails closed); `proof-htu-normalised` (the presented `htu` is normalised before comparison); `proof-canonical-thumbprint` (the thumbprint is computed from the decoded key, re-encoded canonically, not from the JWK as sent).
- **Edge (`EdgeGuard`):** `edge-proof-before-velocity` (a request's proof is checked before it spends velocity budget); `edge-velocity-trip` (repeated high-impact refusals revoke); `edge-stolen-token` (wrong-key proofs revoke at the threshold); `edge-refresh-reuse` (refresh-token reuse outside an honest retry revokes); `edge-sign-in-limit` (the token endpoint is rate-limited); `edge-newest-order` (a release becomes the session's newest order); `edge-order-resign` (an order older than an hour is re-signed before it is served); `edge-refresh-grace` (an honest bound-key retry gets the grant back); `edge-retry-until-used` (that retry stays open until the rotated grant is used); `edge-retry-not-theft` (a retry whose proof merely fails is refused, not punished); `edge-refresh-wrong-key` (wrong-key proofs on a refresh count toward the threshold); `edge-quota-fits-velocity` (the per-key quota is raised to fit the velocity policy); `edge-window-includes-skew` (that sizing uses age plus skew); `edge-keys-count-sign-ins` (the key table also covers a window of sign-ins); `edge-trip-principal` (a trip revokes every session of the principal); `edge-principal-cap` (signing in beyond the per-principal cap ends the oldest session); `edge-principal-hold` (sign-in is refused while the principal is held); `edge-held-newest` (the refusal names the newest held session); `edge-release-principal` (a release covers every held session of the principal); `edge-retry-window` (once the refresh window has closed, a refresh of an unrevoked session, retries included, gets `.unknownRefreshToken`); `edge-config-clamp` (configuration is clamped on init).
- **Orders and state (`OrderVerifier`, `ContainmentController`):** `order-signature`, `order-too-old`, `order-wrong-session`, `order-sequence` (an order must verify against a pinned key, be young enough, name the bound session and carry a higher sequence); `state-before-wipe` (state flips before the wipe); `release-without-contain` (a release without its contain still wipes and asks for sign-in); `sign-in-rewipe` (a contain that lands during sign-in wipes the new grant again); `sign-in-while-contained` (sign-in is refused while contained); `sign-in-serialised` (overlapping sign-ins are refused); `controller-observers-finish` (observer streams finish when the controller goes away); `controller-adopt-binds` (`applyRefusedSignIn` binds the order's session, so its release verifies); `controller-adopt-wipes-previous` (adoption also wipes a session the device was still bound to).
- **Credentials and client (`CredentialVault`, `ProtectedClient`):** `vault-scoped-wipe` (a wipe for another session leaves the current grant alone); `vault-generation` (a refresh result is dropped if the vault changed meanwhile); `vault-single-flight` (concurrent callers share one refresh); `vault-superseded-retry` (a sign-in during a refresh supersedes it); `vault-forgotten-session` (a refresh token the server forgot means signed out); `client-pull-path` (an order in a refused response goes to the controller); `client-forget-only-own-token` (an unknown-token answer drops the grant only if it is still the one sent); `client-retry-replaced-token` (otherwise the request is retried once); `client-recheck` (containment is re-checked after the refresh suspension).
- **Agent tools (`ToolGate`, `ProvenancePolicy`):** `gate-ingest-counter` (new untrusted input during an approval voids it); `gate-epoch` (any containment change during an approval voids it); `gate-taint-on-attempt` (a tool's output taints the turn before its handler runs); `gate-write-velocity` (agent writes beyond their budget restrict the device); `policy-taint` (writes after untrusted input need approval); `policy-high-impact` (high-impact writes always need approval).

## Run the tests

```bash
git clone https://github.com/rajatslakhina/machine-speed-containment-kit.git
cd machine-speed-containment-kit
swift test
bash scripts/mutation-check.sh   # 58 mutants in a temporary copy (your working tree is never modified), after an unmutated baseline must pass; needs python3 (installed with Xcode or the Command Line Tools, which `swift` needs anyway), perl and rsync; must print "baseline: ok" and "survivors: 0"
```

## Verification

What was actually run, and what it showed:

- **Clean build (Xcode 27.2, Swift 6.4.2, Apple silicon Mac):** `rm -rf .build && swift build -Xswiftc -warnings-as-errors` succeeds with 0 warnings.
- **Tests:** `swift test` runs **141 tests, 0 failures**.
- **Mutation check:** `scripts/mutation-check.sh` prints "baseline: ok", then builds and tests 58 mutants; **all 58 are killed** (a test fails for each).
- **CI** ([Actions](https://github.com/rajatslakhina/machine-speed-containment-kit/actions)): three jobs on GitHub's `macos-26` runner (Xcode 26.6, Swift 6.3.3): build and test with warnings as errors; build for the iOS Simulator (`generic/platform=iOS Simulator`); and the mutation check. All three were green on code commit 5111ef6 (Actions run 48098735976); the log shows "Executed 141 tests, with 0 failures", "baseline: ok", 58 mutants "killed" and "survivors: 0". Earlier, two intermediate commits between v2.3.0 and v2.4.0 (40ed7fb, fe2a135) failed CI and were fixed in e76369d before v2.4.0 was tagged (the v2.5.0 release notes explain what failed); de1c1ce failed the new baseline because Swift 6.3.3 crashed compiling two new tests, fixed in 5111ef6.
- **Simulator:** this package has no app of its own. The [companion demo app](https://github.com/rajatslakhina/machine-speed-containment-demo-app) v1.0.0 was built against release 2.6.2 resolved from GitHub, launched in ten scenarios on an iOS 27.2 Simulator, and screenshotted; see its README for exactly what was run. 2.6.3 changes only documentation, tests and the mutation script.
- **Not done:** no run on a physical iPhone; no load or network testing of the reference edge.
