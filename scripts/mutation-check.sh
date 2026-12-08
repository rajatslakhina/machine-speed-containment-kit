#!/usr/bin/env bash
# Mutation check: each line below deletes or weakens one defence the README
# credits, runs the tests that are supposed to guard it, and restores the
# file. Every mutation must be "killed" (a test fails). Exit code is non-zero
# if any mutation survives, so CI enforces it.
set -u
cd "$(dirname "$0")/.."
SURVIVORS=0
BACKUP="$(mktemp)"
S=Sources/MachineSpeedContainment
run() {
  local name=$1 file=$2 old=$3 new=$4 filter=$5
  cp "$file" "$BACKUP"
  python3 -c "import sys;p=sys.argv[1];s=open(p).read();o=sys.argv[2];n=sys.argv[3];assert o in s, 'pattern missing';open(p,'w').write(s.replace(o,n,1))" "$file" "$old" "$new" || { echo "$name: PATTERN MISSING"; SURVIVORS=$((SURVIVORS+1)); cp "$BACKUP" "$file"; return; }
  # A mutant that does not compile proves nothing, so it counts against us.
  if ! swift build --build-tests > /dev/null 2>&1; then
    echo "$name: DID NOT COMPILE"; SURVIVORS=$((SURVIVORS+1))
  elif swift test --skip-build --filter "$filter" > /dev/null 2>&1; then
    echo "$name: SURVIVED"; SURVIVORS=$((SURVIVORS+1))
  else
    echo "$name: killed"
  fi
  cp "$BACKUP" "$file"
}
run vault-generation $S/Device/CredentialVault.swift "guard generation == startedUnder else {" "guard true else {" "CredentialVaultTests/testRevocationDuringRefreshIsNotUndoneByTheRefreshResult"
run gate-redecide $S/Agent/ToolGate.swift "guard second == first else { return .denied(.contextChangedDuringApproval) }" "_ = second" "ToolGateTests/testContainmentDuringApprovalVoidsTheApproval"
run verifier-binding $S/Proof/DPoPVerifier.swift "if let boundThumbprint, thumbprint != boundThumbprint { return .rejected(.keyNotBound) }" "" "DPoPTests"
run verifier-replay $S/Proof/DPoPVerifier.swift "if let expiry = seen[cacheKey], expiry > nowMillis { return .rejected(.replayed) }" "" "DPoPTests"
run order-seq $S/Edge/ContainmentOrder.swift "guard order.sequence > lastAppliedSequence else { return .staleSequence }" "" "ContainmentControllerTests"
run order-sig $S/Edge/ContainmentOrder.swift "guard publicKey.isValidSignature(signature, for: order.canonicalBytes) else { return .badSignature }" "" "ContainmentControllerTests"
run taint-ingest $S/Agent/ToolGate.swift "ingest(tool.spec.outputProvenance, into: turnID)
        return" "return" "ToolGateTests"
run reuse-detect $S/Edge/EdgeGuard.swift "if let order = revoke(sessionID: id, reason: \"refresh_token_reuse\") { throw .revoked(order) }" "" "EdgeGuardTests"
run bind-while-contained $S/Device/ContainmentController.swift "if case .contained = state { return false }" "" "ContainmentControllerTests"
run velocity-before-proof $S/Edge/EdgeGuard.swift "let verdict = verifier.verify(proof, method: endpoint.method" "_ = highImpactLimiter.consume(VelocityKey(principal: session.principal, impact: endpoint.impact), now: now)
        let verdict = verifier.verify(proof, method: endpoint.method" "EdgeGuardTests/testUnsignedNoiseDoesNotDrainVelocityBudget"

rm -f "$BACKUP"
echo "survivors: $SURVIVORS"
exit $SURVIVORS
