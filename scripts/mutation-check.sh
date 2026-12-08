#!/usr/bin/env bash
# Mutation check: each `run` line deletes or weakens one defence the README
# credits, rebuilds, runs the tests, and restores the file. Every mutant
# must be "killed" (a test fails). A mutant that does not compile, or a
# pattern that no longer matches the source, counts as a failure too.
# Exit code = number of mutants that were not killed, so CI enforces it.
set -u
cd "$(dirname "$0")/.."
SURVIVORS=0
BACKUP="$(mktemp)"
CURRENT=""
# Restore the mutated file even if the script is interrupted.
restore() { if [ -n "$CURRENT" ]; then cp "$BACKUP" "$CURRENT"; CURRENT=""; fi; }
trap 'restore; rm -f "$BACKUP"; exit 130' INT TERM
S=Sources/MachineSpeedContainment
run() {
  local name=$1 file=$2 old=$3 new=$4
  cp "$file" "$BACKUP"
  CURRENT="$file"
  if ! python3 -c "import sys;p=sys.argv[1];s=open(p).read();o=sys.argv[2];n=sys.argv[3];assert o in s;open(p,'w').write(s.replace(o,n,1))" "$file" "$old" "$new" 2>/dev/null; then
    echo "$name: PATTERN MISSING"; SURVIVORS=$((SURVIVORS+1)); restore; return
  fi
  if ! swift build --build-tests > /dev/null 2>&1; then
    echo "$name: DID NOT COMPILE"; SURVIVORS=$((SURVIVORS+1))
  elif swift test --skip-build > /dev/null 2>&1; then
    echo "$name: SURVIVED"; SURVIVORS=$((SURVIVORS+1))
  else
    echo "$name: killed"
  fi
  restore
}

# Proof of possession (DPoPVerifier)
run proof-key-binding     $S/Proof/DPoPVerifier.swift 'if let boundThumbprint, thumbprint != boundThumbprint { return .rejected(.keyNotBound) }' ''
run proof-replay-cache    $S/Proof/DPoPVerifier.swift 'if let entry = seen[cacheKey], entry.expiresAt > nowMillis { return .rejected(.replayed) }' ''
run proof-token-hash      $S/Proof/DPoPVerifier.swift 'guard claims.ath == accessTokenHash(accessToken) else { return .rejected(.tokenHashMismatch) }' ''
run proof-iat-window      $S/Proof/DPoPVerifier.swift 'guard iatMillis >= oldest, iatMillis <= newest else { return .rejected(.outsideTimeWindow) }' ''
run proof-alg             $S/Proof/DPoPVerifier.swift 'guard header.alg == "ES256" else { return .rejected(.unsupportedAlgorithm) }' ''
run proof-typ             $S/Proof/DPoPVerifier.swift 'guard header.typ == "dpop+jwt" else { return .rejected(.wrongType) }' ''
run proof-private-key     $S/Proof/DPoPVerifier.swift 'guard rawJWK["d"] == nil else { return .rejected(.privateKeyInHeader) }' ''
run proof-per-key-quota   $S/Proof/DPoPVerifier.swift '              perKey[thumbprint, default: 0] < configuration.maxEntriesPerKey
        else' '              true
        else'

# Edge (EdgeGuard)
run edge-proof-before-velocity $S/Edge/EdgeGuard.swift 'let verdict = verifier.verify(proof, method: endpoint.method' '_ = highImpactLimiter.consume(VelocityKey(principal: session.principal, impact: endpoint.impact), now: now)
        let verdict = verifier.verify(proof, method: endpoint.method'
run edge-velocity-trip    $S/Edge/EdgeGuard.swift 'return revoke(sessionID: sessionID, reason: "velocity_trip")' 'return nil'
run edge-stolen-token     $S/Edge/EdgeGuard.swift 'return revoke(sessionID: sessionID, reason: "stolen_token_use")' 'return nil'
run edge-refresh-reuse    $S/Edge/EdgeGuard.swift 'if let order = revoke(sessionID: id, reason: "refresh_token_reuse") { throw .revoked(order) }' ''
run edge-sign-in-limit    $S/Edge/EdgeGuard.swift 'guard signInLimiter.consume("token-endpoint", now: now) else { throw .rateLimited }' ''
run edge-sign-in-cache    $S/Edge/EdgeGuard.swift 'let verdict = signInVerifier.verify(proof,' 'let verdict = verifier.verify(proof,'
run edge-newest-order     $S/Edge/EdgeGuard.swift 'if session.revocation != nil, let order = session.latestOrder { return .revoked(order) }' 'if let order = session.revocation { return .revoked(order) }'
run edge-config-clamp     $S/Edge/EdgeGuard.swift 'let configuration = configuration.clamped
        self.configuration = configuration' 'self.configuration = configuration'

# Containment orders and state (ContainmentOrder, ContainmentController)
run order-signature       $S/Edge/ContainmentOrder.swift 'guard publicKey.isValidSignature(signature, for: order.canonicalBytes) else { return .badSignature }' ''
run order-sequence        $S/Edge/ContainmentOrder.swift 'guard order.sequence > lastAppliedSequence else { return .staleSequence }' ''
run state-before-wipe     $S/Device/ContainmentController.swift 'transition(to: .contained(reason: signed.order.reason, sinceMillis: clock.nowMillis()))
            await vault.revoke(reason: signed.order.reason)' 'await vault.revoke(reason: signed.order.reason)
            transition(to: .contained(reason: signed.order.reason, sinceMillis: clock.nowMillis()))'
run release-without-contain $S/Device/ContainmentController.swift 'transition(to: .awaitingSignIn)
                await vault.revoke(reason: signed.order.reason)' 'break'
run sign-in-while-contained $S/Device/ContainmentController.swift 'if case .contained = state { return false }' ''

# Device credentials and client (CredentialVault, ProtectedClient)
run vault-generation      $S/Device/CredentialVault.swift 'guard generation == startedUnder else {' 'guard true else {'
run client-pull-path      $S/Device/ProtectedClient.swift 'if case let .revoked(order) = response {
            _ = await controller.apply(order)
        }' ''
run client-recheck        $S/Device/ProtectedClient.swift '// the vault was refreshing.
        if let reason = Self.blockReason(await controller.state) { return .blockedLocally(reason) }' '// the vault was refreshing.'

# Agent tools (ToolGate)
run gate-redecide         $S/Agent/ToolGate.swift 'guard second == first else { return .denied(.contextChangedDuringApproval) }' '_ = second'
run gate-taint-from-output $S/Agent/ToolGate.swift 'ingest(tool.spec.outputProvenance, into: turnID)
        return' 'return'

run gate-write-velocity   $S/Agent/ToolGate.swift 'await controller.restrict(reason: "agent_write_velocity")' ''
run policy-taint          $S/Agent/ToolPolicy.swift 'if !taint.isEmpty { reasons.append(.writeAfterUntrustedInput(taint)) }' ''
run policy-high-impact    $S/Agent/ToolPolicy.swift 'if impact == .high { reasons.append(.highImpactWrite) }' ''

restore
rm -f "$BACKUP"
echo "survivors: $SURVIVORS"
exit $SURVIVORS
