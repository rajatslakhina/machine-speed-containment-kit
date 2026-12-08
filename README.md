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
| Prompt injection in an email asks the agent to forward the inbox and send money | forward runs silently | **both stop at an approval sheet** |

Those numbers are asserted by tests (`DrillTests`), and every defence in the right-hand column is also tested the other way round: swap it for a deliberately broken one and the test expects the attack to succeed. A CI job deletes each defence in turn and fails if no test notices.

Demo app: (added after the companion repo is pushed — see below)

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
│ ProtectedClient ── refused + signed order ◀┼────────────┤    token hash, key binding       │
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
│  • re-decides after the approval await     │
│  • agent write velocity → restricted       │
└────────────────────────────────────────────┘
```

| Type | Role |
|---|---|
| `ProofKey`, `SecureEnclaveProofKey`, `SoftwareProofKey`, `ProofKeyFactory` | The device key. Secure Enclave when CryptoKit can make one (non-exportable); otherwise an explicit software fallback, flagged by `isHardwareBacked == false`. |
| `DPoPProofBuilder`, `DPoPVerifier` | [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) proofs: ES256 over method, URL, `iat`, `jti` and the access-token hash; RFC 7638 thumbprint binding; a bounded replay cache. |
| `VelocityLimiter` | Integer token bucket with a hard cap on tracked keys. Used at the edge (per principal and impact class) and on the device (agent writes). |
| `EdgeGuard` | Reference edge: sessions, refresh rotation with reuse detection, the five-step request check, automatic revocation, signed containment orders, a push outbox. Written to be ported to your gateway. |
| `ContainmentOrder`, `OrderVerifier` | Signed contain/release orders with per-session monotonic sequence and age limits. The app pins the edge's public key. |
| `CredentialVault` | Holds the key and tokens in memory, refreshes once for many callers, wipes on revoke. |
| `ContainmentController` | The app-wide `ContainmentState`, an `AsyncStream` per observer, order verification. |
| `ProtectedClient` | Sends requests; a `.revoked` response hands its order straight to the controller. |
| `ToolGate`, `ToolPolicy`, `ProvenancePolicy` | Runs agent tool calls through containment, provenance and velocity checks. |
| `MachineSpeedDrill`, `NegativeControl` | The drill above, plus the deliberately broken parts it is compared against. |

## Design decisions and the trade-offs behind them

**Proof-of-possession, not shorter tokens.** Shrinking TTLs only narrows the window; DPoP removes it. Each request carries a proof signed by a key in the Secure Enclave, and the edge only honours the token alongside a proof from the key it was issued to (`cnf.jkt` in RFC 9449 terms). *Rejected:* mTLS client certificates (needs certificate provisioning and breaks behind many TLS-terminating proxies); request signing with an HMAC secret (the secret has to live somewhere copyable).

**Proof is checked before velocity.** `EdgeGuard` verifies the proof before it spends any velocity budget. Otherwise a thief holding only the token could drain the victim's budget, or trip the victim's containment, with unsigned noise. `testUnsignedNoiseDoesNotDrainVelocityBudget` sends 100 bad proofs and then a good one, and the CI mutation job moves a velocity check in front of the proof check to show that test notices.

**A stolen token is evidence, not noise.** Validly signed proofs from the *wrong* key mean the token has left the device. After `stolenTokenThreshold` (default 3) the edge revokes the session. The flip side, stated plainly: someone who steals a token can force that session to be revoked. That is the right outcome for a leaked credential, but it is a deliberate choice.

**Refresh rotation with reuse detection, checked before the proof.** Presenting a retired refresh token revokes the session whichever key signed the request, because holding one at all means the credential leaked. With binding on, the thief's refresh is refused outright; reuse detection is the backstop (the naive drill shows it catching the theft only when the device next refreshes).

**Two delivery paths for containment.** Silent pushes are fast but best-effort: iOS can throttle or drop them. So every refused request for a revoked session carries the same signed order, and `ProtectedClient` applies it. The push gets you seconds; the response path guarantees containment on the device's next call. Orders are signed with a key the app pins, carry a per-session sequence that must increase, and expire after a day, so a captured order cannot be replayed to flip state back. *Rejected:* trusting the push payload because "only our server can send APNs" (a leaked provider key or a debugging tool should not be able to unlock a contained device).

**State flips before the wipe.** On a contain order, `ContainmentController` sets `.contained` *before* it awaits the vault wipe, so anything that checks state during that suspension already sees containment. Leaving `.contained` needs a verified release order; leaving `.awaitingSignIn` needs a new sign-in. `restrict` and `liftRestriction` can never override server containment.

**Reentrancy is handled, not hoped away.** Every `await` inside an actor is a point where the world can change:
- `CredentialVault` bumps a generation counter on every phase change and only applies a refresh result if the generation it started under is still current. `testRevocationDuringRefreshIsNotUndoneByTheRefreshResult` holds a refresh open, revokes, then releases it.
- `ToolGate` decides again after the approval sheet returns. If the device was contained, restricted, or the turn took in new untrusted content while the sheet was open, the stale "yes" is voided (`contextChangedDuringApproval`).
- `ProtectedClient` re-checks containment after the vault's refresh suspension.

**Coarse taint, on purpose.** Once any untrusted content enters an agent turn, every later write in that turn is treated as possibly steered and asks for approval. Provenance comes from the tool declaration the app registers (`read_email` declares `.untrusted(.email)`), never from the model. *Rejected:* fine-grained data-flow tracking of which tokens influenced which argument; with an LLM in the loop that cannot be done reliably, and a policy that pretends otherwise is the one an injected instruction walks around. The cost is more approval prompts in turns that read outside content.

**Bounded everything.** The replay cache, the velocity tables, the session table, the push outbox, the retired refresh tokens and the open agent turns all have hard caps. When the replay cache is full of live entries it **fails closed** (rejects new proofs) rather than accepting proofs it cannot remember. When the velocity table is full it first drops buckets that have refilled completely (lossless), then evicts the one closest to full; under a sustained flood of distinct principals, an evicted principal can regain at most one burst.

**No trapping arithmetic.** All time and budget maths goes through saturating helpers (`Saturating`), including `Double` → `Int64` conversion. Hostile `iat` values of `Int64.max` and `Int64.min` are rejected, not crashed on (`testHostileIatValuesDoNotTrap`).

## Honest limits

- **`EdgeGuard` is a reference, not a server.** It is in-process, in-memory, single-instance and unpersisted. In production these checks belong in your API gateway, with the replay cache and velocity state in a shared store, and the "contain" decision feeding your incident process.
- **The Secure Enclave key is per process.** `SecureEnclaveProofKey` creates a new key each launch and does not persist the enclave's key blob, so each launch needs a sign-in. Persisting it (in the Keychain) is left to the app.
- **`isHardwareBacked` is self-reported.** A server that must *trust* that the key lives in the Secure Enclave needs App Attest as well. This package does not do attestation.
- **Simulator and CI keys are test keys.** The drill and the tests use `SoftwareProofKey` (one test also exercises `ProofKeyFactory`). The demo app shows whatever `ProofKeyFactory` produced: on the iOS 27.2 Simulator used for its screenshots, CryptoKit reported a Secure Enclave and created the key there. The guarantee that matters (a key that cannot leave the phone) is a property of real device hardware, and nothing in this repo has been run on a physical iPhone.
- **A tool already running is not interrupted.** `ToolGate` checks before it starts a handler; containment that lands mid-handler stops the *next* call, not the current one.
- **Taint is per turn, not per session.** Content that the agent stores and re-reads in a later turn is untrusted only if the tool that reads it back declares so.
- **Approvals are only as good as the approval UI.** The gate guarantees the call shown is the call executed and gives the reason ("runs after untrusted email entered this turn"); it cannot make a user read it.
- **Tokens are in memory only.** That is a choice (short-lived, key-bound tokens gain little from persistence), and it means a cold launch signs in again.
- **Drill numbers come from a manual clock.** They show the logic, not network timing.

## Install

```swift
.package(url: "https://github.com/rajatslakhina/machine-speed-containment-kit.git", from: "1.0.0")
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
let vault = CredentialVault(key: key, refresher: MyTokenAPI(), clock: SystemClock(), tokenURL: tokenURL)
guard let verifier = OrderVerifier(pinnedPublicKey: pinnedOrderKey) else { throw SetupError.badPinnedOrderKey }
let containment = ContainmentController(vault: vault, verifier: verifier, clock: SystemClock())
let client = ProtectedClient(vault: vault, controller: containment, transport: MyURLSessionTransport())

// After sign-in:
await vault.install(grant)
await containment.bind(sessionID: grant.sessionID)

// From your silent-push handler:
_ = await containment.apply(order)

// Every feature screen:
for await state in await containment.states() { paymentsEnabled = state.allowsAuthenticatedRequests }

// The agent:
let gate = ToolGate(controller: containment, approver: approvalUI, clock: SystemClock())
await gate.register(ToolSpec(name: "read_email", effect: .read, outputProvenance: .untrusted(.email))) { call in … }
await gate.register(ToolSpec(name: "transfer", effect: .write(.high), outputProvenance: .app)) { call in … }
```

## Run the tests

```bash
git clone https://github.com/rajatslakhina/machine-speed-containment-kit.git
cd machine-speed-containment-kit
swift test
bash scripts/mutation-check.sh   # each credited defence removed in turn; must print "survivors: 0"
```

## Verification

- Verification details are filled in after CI reports (see below).
