'use strict';
// One shape for the authority, whichever side of the seam it is on.
//
// The agent used to call the kernel object directly. It now calls this: the same method names, all
// async, so a call site does not care whether the answer came from an object in this process or
// from the authority process over a socket. The read-only facts that a call site needs to build a
// statement (the public key, the policy version, the human fingerprint, the clock) stay synchronous
// properties, because they are not secrets and a signature needs them before it can be built.
//
// Two kinds:
//   in-process - a kernel object here. Used by the tests and by the demo, and by nothing the node
//                build ships once stage 3 lands.
//   socket     - an authority client handed in by the caller. Every method is one op, and every
//                failure is a refusal. Nothing here opens a socket: the client is injected, so this
//                file stays part of the runtime-agnostic core.
const port = require('./crypto-port');

function inProcess(kernel, aocs, ledger) {
  const call = (name) => async (...args) => kernel[name](...args);
  return {
    kind: 'in-process',
    publicKey: kernel.publicKey,
    publicKeyPem: kernel.publicKeyPem,
    policyVersion: kernel.policyVersion,
    humanKeyFingerprint: kernel.humanKeyFingerprint,

    now: kernel.now,
    assessPlan: call('assessPlan'),
    authorize: call('authorize'),
    permit: call('permit'),
    grantApproval: call('grantApproval'),
    rejectApproval: call('rejectApproval'),
    grantStandingGrant: call('grantStandingGrant'),
    revokeStandingGrant: call('revokeStandingGrant'),
    listStandingGrants: call('listStandingGrants'),
    standingCoverage: call('standingCoverage'),
    setAgentState: call('setAgentState'),
    agentState: call('agentState'),
    isAgentQuarantined: call('isAgentQuarantined'),
    isRevoked: call('isRevoked'),
    recheckApproval: call('recheckApproval'),
    restored: async () => ({ grants: kernel.restoredGrants || null, authority: kernel.restoredAuthority || null }),
    attest: call('attest'),
    listApprovals: call('listApprovals'),
    getCapsule: call('getCapsule'),
    revoke: call('revoke'),
    // The chain is the authority's, so its checkpoint is too: this asks, it does not write.
    checkpoint: async () => kernel.checkpoint(),
    clearState: (input) => kernel.clearState(input),
    // AOCS, in the same shape over either side: a review is a question to whoever holds the chain
    // and the agent states.
    aocs: aocs || null,
    // The authority's chain, when it is in this process: there is one record of what happened, and
    // the agent-side views read it instead of keeping a second one.
    ledger: ledger || null,
    // The kernel itself, for the in-process case only: the demo and the tests use it. The node build
    // never gets one, because it never has an in-process kernel to put here.
    kernel
  };
}

function overSocket(client, facts) {
  const aocs = {
    review: (input) => client.callOrThrow('review', { agentId: (input || {}).agentId }),
    scan: async () => (await client.callOrThrow('scan', {})).signals,
    killSwitch: (agentId, reason) => client.callOrThrow('kill-switch', { agentId, reason }),
    release: (agentId, input) => client.callOrThrow('release-agent', Object.assign({}, input || {}, { agentId }))
  };
  const call = (op, pick) => async (...args) => {
    const payload = pick ? pick(...args) : args[0];
    return client.callOrThrow(op, payload);
  };
  return {
    kind: 'socket',
    client,
    aocs,
    // Over the seam the chain is the authority's alone; the agent keeps its own record of task
    // state until the ledger moves with it (docs/isolation-design.md, section 7).
    ledger: null,
    publicKey: port.publicKeyFromPem(facts.publicKeyPem),
    publicKeyPem: facts.publicKeyPem,
    policyVersion: facts.policyVersion,
    humanKeyFingerprint: facts.humanKeyFingerprint,

    now: facts.now || (() => new Date()),
    assessPlan: call('assess'),
    authorize: call('authorize'),
    permit: call('permit'),
    grantApproval: call('approve'),
    rejectApproval: call('reject'),
    grantStandingGrant: call('grant-standing'),
    revokeStandingGrant: call('revoke-standing'),
    // The op answers with a named field; the in-process kernel answers with the array. The facade
    // hands back the same shape either way, which is the whole point of having one.
    listStandingGrants: async () => (await client.callOrThrow('standing-grants', {})).grants,
    standingCoverage: async (input) => (await client.callOrThrow('standing-coverage', input || {})).rows,
    setAgentState: (agentId, state, input) => client.callOrThrow('set-agent-state', Object.assign({}, input || {}, { agentId, state })),
    agentState: async (agentId) => (await client.callOrThrow('agent-state', { agentId })).state,
    isAgentQuarantined: async (agentId) => (await client.callOrThrow('agent-state', { agentId })).quarantined,
    isRevoked: async (capsuleId) => (await client.callOrThrow('revoked', { capsuleId })).revoked,
    recheckApproval: (ref, action, params) => client.callOrThrow('recheck-approval', { ref, action, params }),
    // What the authority restored when it started. A method, not a property, because the answer
    // lives in the other process: a grant that was refused on load is absent from the grant list,
    // and absent is not the same as never written.
    restored: async () => {
      const pong = await client.callOrThrow('ping', {});
      return { grants: pong.restoredGrants || null, authority: pong.restoredAuthority || null };
    },
    attest: call('attest'),
    listApprovals: async () => (await client.callOrThrow('approvals', {})).approvals,
    getCapsule: async (capsuleId) => (await client.callOrThrow('capsule', { capsuleId })).capsule,
    checkpoint: async () => (await client.callOrThrow('checkpoint', {})).checkpoint,
    clearState: (input) => client.callOrThrow('clear-state', input || {}),
    revoke: (capsuleId, input) => client.callOrThrow('revoke', Object.assign({}, input || {}, { capsuleId })),
    kernel: null
  };
}

// facts: {publicKeyPem, policyVersion, humanKeyFingerprint, now} - read once from the authority at
// connect time (the ping op carries the public key) so a call site can build a statement.
function createAuthorityFacade(opts) {
  const options = opts || {};
  if (options.kernel) return inProcess(options.kernel, options.aocs, options.ledger);
  if (options.client) return overSocket(options.client, options.facts || {});
  throw new Error('createAuthorityFacade: a kernel or a client is required');
}

module.exports = { createAuthorityFacade };
