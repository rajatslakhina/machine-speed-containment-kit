#!/usr/bin/env bash
# Mutation check: each `run` line deletes or weakens one guard listed in the
# README under "What the mutation check covers", rebuilds, runs the tests,
# and restores the file. Every mutant must
# be "killed" (a test fails, or the run exceeds 10 minutes). A mutant that
# does not compile, or a pattern that does not match the source exactly
# once, counts as a failure too. Needs python3 (installed with Xcode or the
# Command Line Tools, which swift needs anyway), perl and rsync.
# Exit code = number of mutants that were not killed, so CI enforces it;
# 255 if the setup or the unmutated baseline fails (then nothing is counted).
#
# Every mutant is applied to a temporary copy of the package, never to the
# working tree, so an interrupted run (even SIGKILL) or a concurrent
# `git add` cannot capture a mutant.
set -u
for tool in swift python3 perl rsync; do
  command -v "$tool" > /dev/null 2>&1 || { echo "$tool is required"; exit 255; }
done
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)" || { echo "cannot find the package root"; exit 255; }
WORK="$(mktemp -d)" || { echo "mktemp -d failed"; exit 255; }
[ -n "$WORK" ] && [ -d "$WORK" ] || { echo "no temporary directory"; exit 255; }
WORK="$(cd "$WORK" && pwd -P)" || { echo "cannot resolve $WORK"; exit 255; }
BACKUP=""
CURRENT=""
# Restore the mutated file and remove the copy even if the script is
# interrupted (installed before the copy is made).
restore() { if [ -n "$CURRENT" ]; then cp "$BACKUP" "$CURRENT"; CURRENT=""; fi; }
trap 'restore; [ -n "$BACKUP" ] && rm -f "$BACKUP"; rm -rf "$WORK"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# A temporary directory inside the package (TMPDIR pointing into it) would
# put the mutants in the working tree after all: refuse.
case "$WORK/" in "$ROOT"/*) WORK_INSIDE=1 ;; *) WORK_INSIDE=0 ;; esac
if [ "$WORK_INSIDE" = 1 ]; then rmdir "$WORK"; WORK=""; echo "the temporary directory is inside the package; set TMPDIR elsewhere"; exit 255; fi
rsync -a --exclude .build --exclude .git --exclude .swiftpm "$ROOT/" "$WORK/" || { echo "copying the package failed"; exit 255; }
cd "$WORK" || { echo "cannot enter $WORK"; exit 255; }
BACKUP="$(mktemp)" || { echo "mktemp failed"; exit 255; }
SURVIVORS=0
# Runs the tests with a 10-minute limit. The test run gets its own process
# group, and on timeout the whole group is killed, so a hung xctest child is
# not left running while later mutants build. Exit 142 means timed out.
# Ctrl-C or TERM kills the test group too, before the script removes the copy.
run_tests() {
  perl -e '
    my $limit = shift;
    my $pid = fork // die "fork: $!";
    if ($pid == 0) { setpgrp(0, 0); exec @ARGV or exit 127; }
    local $SIG{ALRM} = sub { kill "KILL", -$pid; waitpid($pid, 0); exit 142; };
    local $SIG{INT}  = sub { kill "KILL", -$pid; waitpid($pid, 0); exit 130; };
    local $SIG{TERM} = sub { kill "KILL", -$pid; waitpid($pid, 0); exit 143; };
    alarm $limit;
    waitpid($pid, 0);
    exit($? & 127 ? 128 + ($? & 127) : $? >> 8);
  ' 600 swift test --skip-build > "${1:-/dev/null}" 2>&1
}
# Baseline: the unmutated copy must build and pass, or "killed" means nothing.
if ! swift build --build-tests > baseline-build.log 2>&1; then
  echo "baseline failed: the unmutated package does not build"; tail -n 60 baseline-build.log; exit 255
fi
if ! run_tests baseline-test.log; then
  echo "baseline failed: the unmutated tests fail"; grep -E "error|failed|Executed" baseline-test.log | tail -n 40; exit 255
fi
rm -f baseline-build.log baseline-test.log
echo "baseline: ok"
S=Sources/MachineSpeedContainment
run() {
  local name=$1 file=$2 old=$3 new=$4
  cp "$file" "$BACKUP"
  CURRENT="$file"
  if ! python3 -I -c "import sys;p=sys.argv[1];s=open(p).read();o=sys.argv[2];n=sys.argv[3];sys.exit(1) if s.count(o)!=1 else open(p,'w').write(s.replace(o,n,1))" "$file" "$old" "$new" 2>/dev/null; then
    echo "$name: PATTERN MISSING"; SURVIVORS=$((SURVIVORS+1)); restore; return
  fi
  if ! swift build --build-tests > /dev/null 2>&1; then
    echo "$name: DID NOT COMPILE"; SURVIVORS=$((SURVIVORS+1))
  # run_tests bounds a mutant that makes a test hang (10 minutes).
  elif run_tests; then
    echo "$name: SURVIVED"; SURVIVORS=$((SURVIVORS+1))
  else
    echo "$name: killed"
  fi
  restore
}

# Proof of possession (DPoPVerifier)
run proof-key-binding     $S/Proof/DPoPVerifier.swift 'if let boundThumbprint, thumbprint != boundThumbprint { return .rejected(.keyNotBound) }' ''
run proof-replay-cache    $S/Proof/DPoPVerifier.swift 'if let seenUntil = cache.entries[claims.jti], seenUntil > nowMillis { return .rejected(.replayed) }' ''
run proof-token-hash      $S/Proof/DPoPVerifier.swift 'guard claims.ath == accessTokenHash(accessToken) else { return .rejected(.tokenHashMismatch) }' ''
run proof-iat-window      $S/Proof/DPoPVerifier.swift 'guard iatMillis >= oldest, iatMillis <= newest else { return .rejected(.outsideTimeWindow) }' ''
run proof-alg             $S/Proof/DPoPVerifier.swift 'guard header.alg == "ES256" else { return .rejected(.unsupportedAlgorithm) }' ''
run proof-typ             $S/Proof/DPoPVerifier.swift 'guard header.typ == "dpop+jwt" else { return .rejected(.wrongType) }' ''
run proof-private-key     $S/Proof/DPoPVerifier.swift 'guard rawJWK["d"] == nil else { return .rejected(.privateKeyInHeader) }' ''
run proof-per-key-quota   $S/Proof/DPoPVerifier.swift 'guard cache.entries.count < configuration.maxEntriesPerKey else {' 'guard true else {'
run proof-htu-normalised  $S/Proof/DPoPVerifier.swift 'let presentedHTU = normalizedHTU(claims.htu),' 'let presentedHTU = Optional(claims.htu),'
run proof-canonical-thumbprint $S/Proof/DPoPVerifier.swift 'let thumbprint = canonicalJWK.thumbprint' 'let thumbprint = header.jwk.thumbprint'

# Edge (EdgeGuard)
run edge-proof-before-velocity $S/Edge/EdgeGuard.swift 'let verdict = verifier.verify(proof, method: endpoint.method' '_ = highImpactLimiter.consume(VelocityKey(principal: session.principal, impact: endpoint.impact), now: now)
        let verdict = verifier.verify(proof, method: endpoint.method'
run edge-velocity-trip    $S/Edge/EdgeGuard.swift 'return revoke(sessionID: sessionID, reason: "velocity_trip")' 'return nil'
run edge-stolen-token     $S/Edge/EdgeGuard.swift 'return revoke(sessionID: sessionID, reason: "stolen_token_use")' 'return nil'
run edge-refresh-reuse    $S/Edge/EdgeGuard.swift 'if let order = revoke(sessionID: id, reason: "refresh_token_reuse") { throw .revoked(order) }' ''
run edge-sign-in-limit    $S/Edge/EdgeGuard.swift 'guard signInLimiter.consume("token-endpoint", now: now) else { throw .rateLimited }' ''
run edge-newest-order     $S/Edge/EdgeGuard.swift '            session.latestOrder = order
            sessions[id] = session' '            sessions[id] = session'
run edge-order-resign     $S/Edge/EdgeGuard.swift 'guard now >= Saturating.add(stored.order.issuedAtMillis, configuration.orderRefreshAfterMillis) else {' 'guard false else {'
run edge-refresh-grace    $S/Edge/EdgeGuard.swift 'case .valid:
                    return grant(for: session)' 'case .valid:
                    break'
run edge-retry-until-used $S/Edge/EdgeGuard.swift 'let retryWindowOpen = !session.rotationConfirmed
                ||' 'let retryWindowOpen = false
                ||'
run edge-retry-not-theft  $S/Edge/EdgeGuard.swift 'throw .invalidProof(reason)  // clock skew' 'break  // clock skew'
run edge-refresh-wrong-key $S/Edge/EdgeGuard.swift 'if reason == .keyNotBound, let order = noteWrongKeyProof(sessionID: id) { throw .revoked(order) }' ''
run edge-quota-fits-velocity $S/Edge/EdgeGuard.swift 'result.verifier.maxEntriesPerKey = max(result.verifier.maxEntriesPerKey, Int(clamping: needed))' ''
run edge-window-includes-skew $S/Edge/EdgeGuard.swift 'let windowMillis = Saturating.add(result.verifier.maxAgeMillis, result.verifier.maxSkewMillis)' 'let windowMillis = result.verifier.maxAgeMillis'
run edge-keys-count-sign-ins $S/Edge/EdgeGuard.swift 'let keys = Saturating.add(Saturating.add(Int64(result.maxSessions), 1), signIns)' 'let keys = Saturating.add(Int64(result.maxSessions), 1)'
run edge-trip-principal   $S/Edge/EdgeGuard.swift 'revoke(sessionID: other, reason: "velocity_trip")' '_ = other'
run edge-principal-cap    $S/Edge/EdgeGuard.swift 'removeSession(oldest.id)' '_ = oldest'
run edge-principal-hold   $S/Edge/EdgeGuard.swift 'if let held = heldOrder(principal: principal) { throw .revoked(held) }' ''
run edge-held-newest      $S/Edge/EdgeGuard.swift 'guard let newest = held.max(by: { $0.issueNumber < $1.issueNumber }) else { return nil }' 'guard let newest = held.min(by: { $0.issueNumber < $1.issueNumber }) else { return nil }'
run edge-release-principal $S/Edge/EdgeGuard.swift 'for id in (sessionsByPrincipal[target.principal] ?? []).sorted() {' 'for id in [sessionID] {'
run edge-retry-window     $S/Edge/EdgeGuard.swift 'guard now < Saturating.add(session.accessExpiresAt, configuration.refreshWindowMillis) else {
            throw .unknownRefreshToken' 'guard true else {
            throw .unknownRefreshToken'
run edge-config-clamp     $S/Edge/EdgeGuard.swift 'let configuration = configuration.clamped
        self.configuration = configuration' 'self.configuration = configuration'

# Containment orders and state (ContainmentOrder, ContainmentController)
run order-signature       $S/Edge/ContainmentOrder.swift 'guard publicKeys.contains(where: { $0.isValidSignature(signature, for: order.canonicalBytes) }) else {
            return .badSignature
        }' ''
run order-too-old         $S/Edge/ContainmentOrder.swift 'guard order.issuedAtMillis >= Saturating.subtract(nowMillis, maxAgeMillis) else { return .tooOld }' ''
run order-wrong-session   $S/Edge/ContainmentOrder.swift 'guard let expectedSessionID, order.sessionID == expectedSessionID else { return .wrongSession }' 'guard true else { return .wrongSession }'
run order-sequence        $S/Edge/ContainmentOrder.swift 'guard order.sequence > lastAppliedSequence else { return .staleSequence }' ''
run state-before-wipe     $S/Device/ContainmentController.swift 'transition(to: .contained(reason: signed.order.reason, sinceMillis: clock.nowMillis()))
            await vault.revoke(sessionID: signed.order.sessionID, reason: signed.order.reason)' 'await vault.revoke(sessionID: signed.order.sessionID, reason: signed.order.reason)
            transition(to: .contained(reason: signed.order.reason, sinceMillis: clock.nowMillis()))'
run release-without-contain $S/Device/ContainmentController.swift 'transition(to: .awaitingSignIn)
                await vault.revoke(sessionID: signed.order.sessionID, reason: signed.order.reason)' 'break'
run sign-in-rewipe        $S/Device/ContainmentController.swift 'if case let .contained(reason, _) = state {
            await vault.revoke(sessionID: grant.sessionID, reason: reason)' 'if case let .contained(reason, _) = state {
            _ = reason'
run sign-in-while-contained $S/Device/ContainmentController.swift 'if case .contained = state { return .refusedWhileContained }' ''
run controller-observers-finish $S/Device/ContainmentController.swift 'for continuation in observers.values { continuation.finish() }' ''
run controller-adopt-binds $S/Device/ContainmentController.swift '        boundSessionID = sessionID
' ''
run controller-adopt-wipes-previous $S/Device/ContainmentController.swift 'await vault.revoke(sessionID: previous, reason: signed.order.reason)' ''

# Device credentials and client (CredentialVault, ProtectedClient)
run vault-scoped-wipe     $S/Device/CredentialVault.swift 'if let current = grant, current.sessionID != sessionID { return }' ''
run sign-in-serialised    $S/Device/ContainmentController.swift 'guard !signInInProgress else { return .refusedSignInInProgress }' ''
run vault-generation      $S/Device/CredentialVault.swift 'guard generation == startedUnder else {' 'guard true else {'
run vault-single-flight   $S/Device/CredentialVault.swift 'if let inFlight = refreshTask, refreshTaskGeneration == startedUnder {' 'if false, let inFlight = refreshTask, refreshTaskGeneration == startedUnder {'
run vault-superseded-retry $S/Device/CredentialVault.swift 'if grant != nil { throw GrantSuperseded() }' ''
run vault-forgotten-session $S/Device/CredentialVault.swift 'if case EdgeError.unknownRefreshToken = error {' 'if case EdgeError.unknownRefreshToken = error, false {'
run client-pull-path      $S/Device/ProtectedClient.swift 'if case let .revoked(order) = response {
            _ = await controller.apply(order)
        }' ''
run client-forget-only-own-token $S/Device/ProtectedClient.swift 'if await vault.forget(ifAccessToken: authorization.accessToken) { return .needsSignIn }' 'await vault.forget(); return .needsSignIn'
run client-retry-replaced-token $S/Device/ProtectedClient.swift 'return retryOnce ? await call(endpoint, retryOnce: false) : .refused(response)' 'return .refused(response)'
run client-recheck        $S/Device/ProtectedClient.swift '// the vault was refreshing.
        if let reason = Self.blockReason(await controller.state) { return .blockedLocally(reason) }' '// the vault was refreshing.'

# Agent tools (ToolGate)
run gate-ingest-counter   $S/Agent/ToolGate.swift 'guard turnAfter.untrustedIngests == turnBefore.untrustedIngests else {' 'guard true else {'
run gate-epoch            $S/Agent/ToolGate.swift 'guard after.epoch == before.epoch else { return .denied(.contextChangedDuringApproval) }' ''
run gate-taint-on-attempt $S/Agent/ToolGate.swift 'ingest(tool.spec.outputProvenance, into: turnID)
        let output: String
        do {
            output = try await tool.handler(call)' 'let output: String
        do {
            output = try await tool.handler(call)
            ingest(tool.spec.outputProvenance, into: turnID)'

run gate-write-velocity   $S/Agent/ToolGate.swift 'await controller.restrict(reason: "agent_write_velocity")' ''
run policy-taint          $S/Agent/ToolPolicy.swift 'if !taint.isEmpty { reasons.append(.writeAfterUntrustedInput(taint)) }' ''
run policy-high-impact    $S/Agent/ToolPolicy.swift 'if impact == .high { reasons.append(.highImpactWrite) }' ''

echo "survivors: $SURVIVORS"
exit $SURVIVORS
