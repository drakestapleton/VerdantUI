import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { createPrismIdentity, type PrismInstanceIdentity } from './stitchKernelCustody';
import { blake3Digest, canonicalJson } from './studioGeneratorCatalog';
import { createContactInviteCard, encodeContactInviteUrl } from './verdantAccessControl';
import { createSignedEnvelopeV2, verifyEnvelopeV2 } from './verdantEnvelopeV2';
import {
  canHelperAccessThreadForHuman,
  canHelperBeContactOfHuman,
  canHelperCommunicateInThread,
  selectLatestHelperContactGrants,
  validateHelperSubthread,
} from './verdantHelperIsolation';
import {
  HELPER_AUTHORIZATION_SCHEMA,
  HELPER_CONTACT_GRANT_SCHEMA,
  createHelperInviteLink,
  createSignedHelperAuthorization,
  createSignedHelperContactGrant,
  createSignedHelperJoinRequest,
  createSignedHelperRevocation,
  verifyHelperContactGrant,
} from './verdantHelperOnboarding';
import { VerdantIpnsMailboxClient } from './verdantIpnsMailbox';
import { VerdantMessagingStore } from './verdantMessagingStore';
import { createEd25519IpnsKeypair } from './verdantOpenTransport';
import {
  VerdantStitchSyncClient,
  type StitchThreadEvent,
  threadRecordRefusal,
} from './verdantStitchSync';
import { ObserverStreamBus } from './observerStreamBus';
import { VerdantHoloHost } from '../host/verdantHoloHost';
import { VerdantMcpRuntime } from '../../scripts/verdant-mcp-server';

async function createSignedStitchThreadEvent(params: {
  readonly identity: PrismInstanceIdentity;
  readonly threadId: string;
  readonly kind: 'message';
  readonly senderKind: 'human' | 'agent';
  readonly mlsEpoch: number;
  readonly body: string;
}): Promise<StitchThreadEvent> {
  const unsigned = {
    schema: 'verdant/thread-event/1' as const,
    threadId: params.threadId,
    kind: params.kind,
    at: new Date().toISOString(),
    senderPrismId: params.identity.prismId,
    senderKind: params.senderKind,
    mlsEpoch: params.mlsEpoch,
    body: params.body,
  };
  const digest = blake3Digest(canonicalJson(unsigned));
  const key = await crypto.subtle.importKey(
    'jwk',
    params.identity.privateKeyJwk!,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      key,
      new TextEncoder().encode(canonicalJson({ ...unsigned, digest })),
    ),
  );
  const signatureHex = Array.from(sig, (b) => b.toString(16).padStart(2, '0')).join('');
  return {
    ...unsigned,
    id: `evt-${digest.slice(7, 19)}`,
    digest,
    signatureHex,
    publicKeyJwk: params.identity.publicKeyJwk,
  };
}

describe('Helper-to-Human Contact Isolation & helper2helper Subthread Policy', () => {
  it('enforces all deterministic contact-admission, subthread, and channel-isolation rules (8+ cases)', async () => {
    const ownerA = await createPrismIdentity({ slug: 'human-a', carrier: 'browser' });
    const humanB = await createPrismIdentity({ slug: 'human-b', carrier: 'browser' });
    const humanC = await createPrismIdentity({ slug: 'human-c', carrier: 'browser' });
    const helperA = await createPrismIdentity({ slug: 'helper-a', carrier: 'local' });
    const helperB = await createPrismIdentity({ slug: 'helper-b', carrier: 'local' });

    const grantAtoB = await createSignedHelperContactGrant({
      ownerIdentity: ownerA,
      helperPrismId: helperA.prismId,
      recipientPrismId: humanB.prismId,
      revokedPrismIds: new Set(),
    });
    const expiredGrant = await createSignedHelperContactGrant({
      ownerIdentity: ownerA,
      helperPrismId: helperA.prismId,
      recipientPrismId: humanC.prismId,
      expiresAt: new Date(Date.now() - 60_000).toISOString(),
      revokedPrismIds: new Set(),
    });
    const spoofedGrantFromC = await createSignedHelperContactGrant({
      ownerIdentity: humanC,
      helperPrismId: helperA.prismId,
      recipientPrismId: humanB.prismId,
      revokedPrismIds: new Set(),
    });

    // 1. Own helper is admitted as a contact
    const ownDecision = canHelperBeContactOfHuman({
      helperPrismId: helperA.prismId,
      helperOwnerPrismId: ownerA.prismId,
      viewerHumanIds: new Set([ownerA.prismId]),
      helperContactGrants: [],
      revokedPrismIds: new Set(),
    });
    assert.deepEqual(ownDecision, { ok: true, basis: 'owner' });

    // 2. Foreign helper without owner authorization is refused
    const foreignDenied = canHelperBeContactOfHuman({
      helperPrismId: helperA.prismId,
      helperOwnerPrismId: ownerA.prismId,
      viewerHumanIds: new Set([humanB.prismId]),
      helperContactGrants: [],
      revokedPrismIds: new Set(),
    });
    assert.equal(foreignDenied.ok, false);
    if (!foreignDenied.ok) assert.equal(foreignDenied.code, 'ERR_HELPER_CONTACT_UNAUTHORIZED');

    // 3. Unknown/unowned remote agent is fail-closed refused
    const unknownDenied = canHelperBeContactOfHuman({
      helperPrismId: helperA.prismId,
      helperOwnerPrismId: null,
      viewerHumanIds: new Set([humanB.prismId]),
      helperContactGrants: [],
      revokedPrismIds: new Set(),
    });
    assert.equal(unknownDenied.ok, false);
    if (!unknownDenied.ok) assert.equal(unknownDenied.code, 'ERR_HELPER_CONTACT_UNAUTHORIZED');

    // 4. Owner-signed SignedHelperContactGrant admits the named recipient (Human B)
    const grantedB = canHelperBeContactOfHuman({
      helperPrismId: helperA.prismId,
      helperOwnerPrismId: ownerA.prismId,
      viewerHumanIds: new Set([humanB.prismId]),
      helperContactGrants: [grantAtoB],
      revokedPrismIds: new Set(),
    });
    assert.equal(grantedB.ok, true);
    if (grantedB.ok && grantedB.basis === 'owner-contact-grant') {
      assert.equal(grantedB.grantId, grantAtoB.grantId);
      assert.equal(grantedB.ownerPrismId, ownerA.prismId);
    }

    // 5. Grant for Human B does NOT leak to Human C, and expired grant is refused
    const deniedC = canHelperBeContactOfHuman({
      helperPrismId: helperA.prismId,
      helperOwnerPrismId: ownerA.prismId,
      viewerHumanIds: new Set([humanC.prismId]),
      helperContactGrants: [grantAtoB, expiredGrant],
      revokedPrismIds: new Set(),
    });
    assert.equal(deniedC.ok, false);
    if (!deniedC.ok) assert.equal(deniedC.code, 'ERR_HELPER_CONTACT_UNAUTHORIZED');

    // 6. Spoofed grant signed by non-owner Human C is refused when owner is known
    const spoofedCheck = canHelperBeContactOfHuman({
      helperPrismId: helperA.prismId,
      helperOwnerPrismId: ownerA.prismId,
      viewerHumanIds: new Set([humanB.prismId]),
      helperContactGrants: [spoofedGrantFromC],
      revokedPrismIds: new Set(),
    });
    assert.equal(spoofedCheck.ok, false);

    // 7. Revoked contact grant supersedes active grant
    const revokedContactGrant = await createSignedHelperContactGrant({
      ownerIdentity: ownerA,
      helperPrismId: helperA.prismId,
      recipientPrismId: humanB.prismId,
      revokedAt: new Date(Date.now() + 1000).toISOString(),
    });
    const afterGrantRevoke = canHelperBeContactOfHuman({
      helperPrismId: helperA.prismId,
      helperOwnerPrismId: ownerA.prismId,
      viewerHumanIds: new Set([humanB.prismId]),
      helperContactGrants: [grantAtoB, revokedContactGrant],
      revokedPrismIds: new Set(),
    });
    assert.equal(afterGrantRevoke.ok, false);
    if (!afterGrantRevoke.ok) assert.equal(afterGrantRevoke.code, 'ERR_HELPER_CONTACT_UNAUTHORIZED');

    // 8. Helper revocation dominates BOTH owner relationship and valid contact grant
    const revokedEvenWithGrant = canHelperBeContactOfHuman({
      helperPrismId: helperA.prismId,
      helperOwnerPrismId: ownerA.prismId,
      viewerHumanIds: new Set([humanB.prismId]),
      helperContactGrants: [grantAtoB],
      revokedPrismIds: new Set([helperA.prismId]),
    });
    assert.equal(revokedEvenWithGrant.ok, false);
    if (!revokedEvenWithGrant.ok) assert.equal(revokedEvenWithGrant.code, 'ERR_HELPER_REVOKED');

    // 9. Cross-human helper2helper subthread admits agents from different owners, refuses humans
    const validSub = validateHelperSubthread({
      subthreadKind: 'helper2helper',
      parentThreadId: 'thr-parent-1',
      participants: [
        { prismId: helperA.prismId, kind: 'agent', ownerPrismId: ownerA.prismId },
        { prismId: helperB.prismId, kind: 'agent', ownerPrismId: humanB.prismId },
      ],
      revokedPrismIds: new Set(),
    });
    assert.deepEqual(validSub, { ok: true });

    const humanInSub = validateHelperSubthread({
      subthreadKind: 'helper2helper',
      parentThreadId: 'thr-parent-1',
      participants: [
        { prismId: helperA.prismId, kind: 'agent', ownerPrismId: ownerA.prismId },
        { prismId: humanB.prismId, kind: 'human' },
      ],
      revokedPrismIds: new Set(),
    });
    assert.equal(humanInSub.ok, false);
    if (!humanInSub.ok) assert.equal(humanInSub.code, 'ERR_HELPER2HELPER_REQUIRES_AGENTS_ONLY');

    // 10. Channel policy: helper communicates with own human or in helper2helper, refuses foreign human unless granted
    const ownHumanChannel = canHelperCommunicateInThread({
      helperPrismId: helperA.prismId,
      helperOwnerPrismId: ownerA.prismId,
      thread: {
        participants: [
          { prismId: ownerA.prismId, kind: 'human' },
          { prismId: helperA.prismId, kind: 'agent', ownerPrismId: ownerA.prismId },
        ],
      },
      helperContactGrants: [],
      revokedPrismIds: new Set(),
    });
    assert.deepEqual(ownHumanChannel, { ok: true, basis: 'own-human' });

    const foreignHumanChannelDenied = canHelperCommunicateInThread({
      helperPrismId: helperA.prismId,
      helperOwnerPrismId: ownerA.prismId,
      thread: {
        participants: [
          { prismId: humanB.prismId, kind: 'human' },
          { prismId: helperA.prismId, kind: 'agent', ownerPrismId: ownerA.prismId },
        ],
      },
      helperContactGrants: [],
      revokedPrismIds: new Set(),
    });
    assert.equal(foreignHumanChannelDenied.ok, false);
    if (!foreignHumanChannelDenied.ok) {
      assert.equal(foreignHumanChannelDenied.code, 'ERR_HELPER_FOREIGN_HUMAN_CONTEXT');
    }

    const foreignHumanChannelGranted = canHelperCommunicateInThread({
      helperPrismId: helperA.prismId,
      helperOwnerPrismId: ownerA.prismId,
      thread: {
        participants: [
          { prismId: humanB.prismId, kind: 'human' },
          { prismId: helperA.prismId, kind: 'agent', ownerPrismId: ownerA.prismId },
        ],
      },
      helperContactGrants: [grantAtoB],
      revokedPrismIds: new Set(),
    });
    assert.deepEqual(foreignHumanChannelGranted, { ok: true, basis: 'owner-contact-grant' });

    const h2hChannel = canHelperCommunicateInThread({
      helperPrismId: helperA.prismId,
      helperOwnerPrismId: ownerA.prismId,
      thread: {
        parentThreadId: 'thr-parent-1',
        subthreadKind: 'helper2helper',
        participants: [
          { prismId: helperA.prismId, kind: 'agent', ownerPrismId: ownerA.prismId },
          { prismId: helperB.prismId, kind: 'agent', ownerPrismId: humanB.prismId },
        ],
      },
      helperContactGrants: [],
      revokedPrismIds: new Set(),
    });
    assert.deepEqual(h2hChannel, { ok: true, basis: 'helper2helper' });

    const unparentedH2hDenied = canHelperCommunicateInThread({
      helperPrismId: helperA.prismId,
      helperOwnerPrismId: ownerA.prismId,
      thread: {
        subthreadKind: 'helper2helper',
        participants: [
          { prismId: helperA.prismId, kind: 'agent', ownerPrismId: ownerA.prismId },
          { prismId: helperB.prismId, kind: 'agent', ownerPrismId: humanB.prismId },
        ],
      },
      helperContactGrants: [],
      revokedPrismIds: new Set(),
    });
    assert.equal(unparentedH2hDenied.ok, false);
    if (!unparentedH2hDenied.ok) {
      assert.equal(unparentedH2hDenied.code, 'ERR_HELPER2HELPER_REQUIRES_PARENT_THREAD');
    }
  });

  it('signs, verifies, and wraps SignedHelperContactGrant in verdant/envelope/2 without ERR_KEY_ORDER and catches tampering', async () => {
    const owner = await createPrismIdentity({ slug: 'owner-x', carrier: 'browser' });
    const recipient = await createPrismIdentity({ slug: 'peer-y', carrier: 'browser' });
    const helper = await createPrismIdentity({ slug: 'helper-x', carrier: 'local' });

    const grant = await createSignedHelperContactGrant({
      ownerIdentity: owner,
      helperPrismId: helper.prismId,
      recipientPrismId: recipient.prismId,
      revokedPrismIds: new Set(),
    });

    const verified = await verifyHelperContactGrant({
      grant,
      expectedOwnerPrismId: owner.prismId,
      expectedHelperPrismId: helper.prismId,
      expectedRecipientPrismId: recipient.prismId,
      revokedPrismIds: new Set(),
    });
    assert.equal(verified.ok, true);

    // Planted negative control: tampering recipientPrismId fails digest verification
    const tampered = await verifyHelperContactGrant({
      grant: { ...grant, recipientPrismId: 'prism:forged-12345678' },
      revokedPrismIds: new Set(),
    });
    assert.equal(tampered.ok, false);

    // Planted negative control: revoked helper fails even with cryptographically valid grant
    const revokedVerdict = await verifyHelperContactGrant({
      grant,
      revokedPrismIds: new Set([helper.prismId]),
    });
    assert.equal(revokedVerdict.ok, false);
    if (!revokedVerdict.ok) assert.match(revokedVerdict.reason, /ERR_HELPER_REVOKED/);

    // Envelope V2 wrapping must pass without ERR_KEY_ORDER (grantId + recipientPrismId)
    const env = await createSignedEnvelopeV2(owner, {
      deliveryClass: 'persistent',
      payloadKind: 'catalog-pin',
      destinationKeyId: recipient.prismId,
      payload: {
        relayPayload: {
          type: HELPER_CONTACT_GRANT_SCHEMA,
          helperContactGrant: grant,
        },
      },
    });
    const envCheck = await verifyEnvelopeV2(env);
    assert.equal(envCheck.ok, true, envCheck.ok ? undefined : envCheck.reason);
  });

  it('prevents foreign helpers from leaking into StitchSync peers/helperAuthorizations while preserving HPKE peerProfiles and enforcing contact grants', async () => {
    const ownerA = await createPrismIdentity({ slug: 'owner-a', carrier: 'browser' });
    const ownerAMb = await createEd25519IpnsKeypair();
    const humanB = await createPrismIdentity({ slug: 'human-b', carrier: 'browser' });
    const humanC = await createPrismIdentity({ slug: 'human-c', carrier: 'browser' });
    const helperA = await createPrismIdentity({ slug: 'helper-a', carrier: 'local' });
    const helperAMb = await createEd25519IpnsKeypair();

    // Owner A authorizes Helper A
    const invite = await createHelperInviteLink({
      ownerIdentity: ownerA,
      ownerIpnsMailbox: ownerAMb.ipnsName,
      label: 'Helper A',
      scopes: ['chat'],
      releaseSourceUrl: 'https://example.test/verdant/',
      baseUrl: 'https://example.test/verdant/',
    });
    const joinReq = await createSignedHelperJoinRequest({
      invite: invite.payload.card,
      helperIdentity: helperA,
      helperIpnsMailbox: helperAMb.ipnsName,
      helperHpkePublicKey: 'helper-a-hpke-pub',
    });
    const authzA = await createSignedHelperAuthorization({
      ownerIdentity: ownerA,
      joinRequest: joinReq,
      revokedPrismIds: new Set(),
    });

    // Viewer B's StitchSyncClient
    const clientB = new VerdantStitchSyncClient();
    (clientB as unknown as { identity: typeof humanB }).identity = humanB;

    // 1. Ingesting Owner A's helper authorization on Human B MUST NOT leak into B's helperAuthorizations or peers,
    //    but MUST keep peerProfiles populated (for HPKE sealing) and record helperOwners!
    const authzIngest = await clientB.ingestRelayMessage({
      type: HELPER_AUTHORIZATION_SCHEMA,
      helperAuthorization: authzA,
    });
    assert.equal(authzIngest.accepted, true);
    assert.equal(
      clientB.getSnapshot().helperAuthorizations.some((a) => a.helperPrismId === helperA.prismId),
      false,
      'foreign owner helper authorization must NOT enter local helperAuthorizations',
    );
    assert.equal(
      clientB.getSnapshot().peers.some((p) => p.prismId === helperA.prismId),
      false,
      'foreign helper must NOT leak into local peers',
    );
    assert.equal(
      clientB.getSnapshot().peerProfiles[helperA.prismId]?.hpkePublicKey,
      'helper-a-hpke-pub',
      'peerProfiles must remain populated for shared-thread HPKE sealing',
    );
    assert.equal(clientB.getSnapshot().helperOwners[helperA.prismId], ownerA.prismId);

    // 2. Ingesting Helper A's substrate profile or presence MUST NOT leak Helper A into peers
    const profIngest = await clientB.ingestRelayMessage({
      type: 'verdant/substrate-profile/1',
      profile: {
        schema: 'verdant/substrate-profile/1',
        prismId: helperA.prismId,
        peerId: helperA.serviceInstanceId,
        label: 'Helper A',
        kind: 'agent',
        ownerPrismId: ownerA.prismId,
        hpkePublicKey: 'helper-a-hpke-pub-2',
        ipnsMailbox: helperAMb.ipnsName,
        publicKeyJwk: helperA.publicKeyJwk,
        updatedAt: new Date(Date.now() + 1000).toISOString(),
      },
    });
    assert.equal(profIngest.accepted, true);
    assert.equal(clientB.getSnapshot().peers.some((p) => p.prismId === helperA.prismId), false);
    assert.equal(clientB.getSnapshot().peerProfiles[helperA.prismId]?.hpkePublicKey, 'helper-a-hpke-pub-2');

    // 3. Planted negative control: non-owner Human C cannot forge a contact grant for Owner A's Helper A
    const forgedGrant = await createSignedHelperContactGrant({
      ownerIdentity: humanC,
      helperPrismId: helperA.prismId,
      recipientPrismId: humanB.prismId,
    });
    const forgedIngest = await clientB.ingestRelayMessage({
      type: HELPER_CONTACT_GRANT_SCHEMA,
      helperContactGrant: forgedGrant,
    });
    assert.equal(forgedIngest.accepted, false);
    assert.match(forgedIngest.reason ?? '', /ERR_CONTACT_GRANT_OWNER_MISMATCH/);

    // 4. Positive control: Owner A signs a real contact grant for Human B -> Helper A now becomes visible to Human B
    const validGrant = await createSignedHelperContactGrant({
      ownerIdentity: ownerA,
      helperPrismId: helperA.prismId,
      recipientPrismId: humanB.prismId,
      revokedPrismIds: new Set(),
    });
    const grantIngest = await clientB.ingestRelayMessage({
      type: HELPER_CONTACT_GRANT_SCHEMA,
      helperContactGrant: validGrant,
    });
    assert.equal(grantIngest.accepted, true);
    assert.equal(clientB.getSnapshot().peers.some((p) => p.prismId === helperA.prismId), true);

    // 5. Revoking the contact grant immediately removes Helper A from Human B's peers
    const revokeGrant = await createSignedHelperContactGrant({
      ownerIdentity: ownerA,
      helperPrismId: helperA.prismId,
      recipientPrismId: humanB.prismId,
      revokedAt: new Date(Date.now() + 2000).toISOString(),
    });
    const revGrantIngest = await clientB.ingestRelayMessage({
      type: HELPER_CONTACT_GRANT_SCHEMA,
      helperContactGrant: revokeGrant,
    });
    assert.equal(revGrantIngest.accepted, true);
    assert.equal(clientB.getSnapshot().peers.some((p) => p.prismId === helperA.prismId), false);

    // 6. threadRecordRefusal rejects sneaking a human into a helper2helper subthread
    const badH2h = threadRecordRefusal(
      undefined,
      {
        id: 'thr-h2h-bad',
        subthreadKind: 'helper2helper',
        parentThreadId: 'thr-parent',
        participants: [
          { prismId: helperA.prismId, kind: 'agent', ownerPrismId: ownerA.prismId },
          { prismId: humanB.prismId, kind: 'human' },
        ],
      },
      helperA.prismId,
    );
    assert.match(badH2h ?? '', /ERR_HELPER2HELPER_REQUIRES_AGENTS_ONLY/);

    const goodH2h = threadRecordRefusal(
      undefined,
      {
        id: 'thr-h2h-good',
        subthreadKind: 'helper2helper',
        parentThreadId: 'thr-parent',
        participants: [
          { prismId: helperA.prismId, kind: 'agent', ownerPrismId: ownerA.prismId },
          { prismId: 'prism:helper-b-deadbeef', kind: 'agent', ownerPrismId: humanB.prismId },
        ],
      },
      helperA.prismId,
    );
    assert.equal(goodH2h, null);

    // 7. Planted negative control: non-owner Human B calling grantHelperContactToHuman for Owner A's Helper A is refused
    const clientBInternal = clientB as unknown as {
      ensureIdentity: () => Promise<typeof humanB>;
    };
    clientBInternal.ensureIdentity = async () => humanB;
    const nonOwnerGrantRes = await clientB.grantHelperContactToHuman({
      helperPrismId: helperA.prismId,
      recipientPrismId: humanC.prismId,
    });
    assert.equal(nonOwnerGrantRes.ok, false);
    assert.match(nonOwnerGrantRes.error ?? '', /ERR_NOT_HELPER_OWNER/);

    // 8. Positive control: Owner A calling grantHelperContactToHuman & revokeHelperContactGrant signs & publishes on IPNS
    const clientA = new VerdantStitchSyncClient();
    const published: string[] = [];
    const clientAInternal = clientA as unknown as {
      identity: typeof ownerA;
      ensureIdentity: () => Promise<typeof ownerA>;
      publishToTransports: (_cfg: unknown, _id: unknown, p: { type?: string }) => Promise<{ ok: boolean }>;
    };
    clientAInternal.identity = ownerA;
    clientAInternal.ensureIdentity = async () => ownerA;
    clientAInternal.publishToTransports = async (_cfg, _id, p) => {
      if (p.type) published.push(p.type);
      return { ok: true };
    };
    await clientA.ingestRelayMessage({
      type: HELPER_AUTHORIZATION_SCHEMA,
      helperAuthorization: authzA,
    });
    assert.equal(
      clientA.getSnapshot().helperAuthorizations.some((a) => a.helperPrismId === helperA.prismId),
      true,
      'owner A must keep their own helper authorization',
    );
    const ownerGrantRes = await clientA.grantHelperContactToHuman({
      helperPrismId: helperA.prismId,
      recipientPrismId: humanB.prismId,
    });
    assert.equal(ownerGrantRes.ok, true);
    assert.ok(ownerGrantRes.grant);
    assert.equal(ownerGrantRes.grant.recipientPrismId, humanB.prismId);
    const ownerRevokeRes = await clientA.revokeHelperContactGrant({
      helperPrismId: helperA.prismId,
      recipientPrismId: humanB.prismId,
    });
    assert.equal(ownerRevokeRes.ok, true);
    assert.ok(ownerRevokeRes.grant?.revokedAt);
    assert.deepEqual(published, [HELPER_CONTACT_GRANT_SCHEMA, HELPER_CONTACT_GRANT_SCHEMA]);
  });

  it('isolates foreign helpers out of VerdantMessagingStore contacts/threads while allowing owner-granted contacts and helper2helper subthreads', async () => {
    const ownerA = await createPrismIdentity({ slug: 'owner-a', carrier: 'browser' });
    const humanB = await createPrismIdentity({ slug: 'human-b', carrier: 'browser' });
    const helperA = await createPrismIdentity({ slug: 'helper-a', carrier: 'local' });
    const helperB = await createPrismIdentity({ slug: 'helper-b', carrier: 'local' });

    const storeB = new VerdantMessagingStore({ persist: false, attachStitch: false });
    const setStitchSnap = (patch: Record<string, unknown>) => {
      const internal = storeB as unknown as {
        stitchSnap: Record<string, unknown>;
        recompute: () => void;
      };
      internal.stitchSnap = {
        connected: true,
        ipnsConnected: true,
        localPrismId: humanB.prismId,
        linkedPrismIds: [],
        localIpnsName: null,
        peers: [
          // Even if a stale/injected peer list contained Helper A, buildContacts MUST isolate it!
          { prismId: helperA.prismId, role: 'agent', label: 'Helper A', hpkePublicKey: 'pk-ha' },
          { prismId: helperB.prismId, role: 'agent', label: 'Helper B', hpkePublicKey: 'pk-hb' },
        ],
        peerProfiles: {
          [ownerA.prismId]: { prismId: ownerA.prismId, kind: 'human', label: 'Owner A', hpkePublicKey: 'pk-oa' },
          [helperA.prismId]: {
            prismId: helperA.prismId,
            kind: 'agent',
            ownerPrismId: ownerA.prismId,
            label: 'Helper A',
            hpkePublicKey: 'pk-ha',
          },
          [helperB.prismId]: {
            prismId: helperB.prismId,
            kind: 'agent',
            ownerPrismId: humanB.prismId,
            label: 'Helper B',
            hpkePublicKey: 'pk-hb',
          },
        },
        helperOwners: {
          [helperA.prismId]: ownerA.prismId,
          [helperB.prismId]: humanB.prismId,
        },
        helperAuthorizations: [],
        helperContactGrants: [],
        revokedHelpers: [],
        threads: [
          {
            schema: 'verdant/universal-thread/1',
            id: 'thr-shared-room',
            title: 'Shared Room',
            cardinality: 'multi-party',
            mlsEpoch: 3,
            participants: [
              { prismId: ownerA.prismId, kind: 'human', label: 'Owner A' },
              { prismId: humanB.prismId, kind: 'human', label: 'Human B' },
              { prismId: helperA.prismId, kind: 'agent', label: 'Helper A', ownerPrismId: ownerA.prismId },
              { prismId: helperB.prismId, kind: 'agent', label: 'Helper B', ownerPrismId: humanB.prismId },
            ],
            createdAt: '2026-12-02T00:00:00.000Z',
            updatedAt: '2026-12-02T00:00:00.000Z',
          },
        ],
        eventsByThread: {},
        spacePolicies: {},
        threadSpaceMap: {},
        heldDrafts: [],
        config: { handle: 'human-b' },
        ...patch,
      };
      internal.recompute();
    };

    setStitchSnap({});

    // 1. Negative control: Helper A (owned by Owner A) in shared thread & peers NEVER enters Human B's Address Book!
    const contactsBefore = storeB.getSnapshot().contacts;
    assert.equal(
      contactsBefore.some((c) => c.prismId === helperA.prismId),
      false,
      'foreign helper must NEVER appear in Human B contacts without Owner A authorization',
    );
    // Own helper (Helper B) and peer human (Owner A) DO appear
    assert.equal(contactsBefore.some((c) => c.prismId === helperB.prismId), true);
    assert.equal(contactsBefore.some((c) => c.prismId === ownerA.prismId), true);

    // 2. Negative control: Human B cannot create a human-context thread or add unauthorized Helper A to a thread
    assert.throws(
      () =>
        storeB.createThread({
          title: 'Unauthorized DM with foreign helper',
          participants: [
            { prismId: helperA.prismId, name: 'Helper A', kind: 'agent', ownerPrismId: ownerA.prismId },
          ],
        }),
      /ERR_HELPER_CONTACT_UNAUTHORIZED/,
    );
    const localNoteId = storeB.getSnapshot().threads.find((t) => t.source === 'local')!.id;
    const addDenied = await storeB.addParticipantToThread(localNoteId, {
      id: `contact-${helperA.prismId}`,
      prismId: helperA.prismId,
      name: 'Helper A',
      kind: 'agent',
      ownerPrismId: ownerA.prismId,
      tagline: 'Foreign helper',
    });
    assert.equal(addDenied.ok, false);
    assert.match(addDenied.error ?? '', /ERR_HELPER_CONTACT_UNAUTHORIZED/);

    // 3. Negative control: incoming contact invite card with kind='agent' is refused without owner grant
    const helperCard = await createContactInviteCard(helperA, {
      displayName: 'Helper A',
      kind: 'agent',
    });
    const helperInviteUrl = encodeContactInviteUrl('https://example.test/verdant/', helperCard);
    const inspected = await storeB.inspectIncomingContactInviteHash(
      helperInviteUrl.slice(helperInviteUrl.indexOf('#')),
    );
    assert.equal(inspected, false);
    assert.equal(storeB.getSnapshot().pendingContactInvite, null);

    // 4. Positive control: cross-human helper2helper subthread succeeds across Owner A's Helper A and Human B's Helper B!
    const h2hThread = storeB.createThread({
      title: 'Pipeline Coordination',
      subthreadKind: 'helper2helper',
      parentThreadId: 'thr-shared-room',
      participants: [
        { prismId: helperA.prismId, name: 'Helper A', kind: 'agent', ownerPrismId: ownerA.prismId },
        { prismId: helperB.prismId, name: 'Helper B', kind: 'agent', ownerPrismId: humanB.prismId },
      ],
    });
    assert.equal(h2hThread.actorMatrix, 'M2M');
    assert.equal(h2hThread.subthreadKind, 'helper2helper');
    assert.equal(h2hThread.parentThreadId, 'thr-shared-room');
    assert.equal(h2hThread.participants.length, 2);

    // 5. Negative control: sneaking a human into a helper2helper subthread is refused
    assert.throws(
      () =>
        storeB.createThread({
          title: 'Sneaky human in helper2helper',
          subthreadKind: 'helper2helper',
          includeSelf: true,
          participants: [
            { prismId: helperA.prismId, name: 'Helper A', kind: 'agent', ownerPrismId: ownerA.prismId },
            { prismId: helperB.prismId, name: 'Helper B', kind: 'agent', ownerPrismId: humanB.prismId },
          ],
        }),
      /ERR_HELPER2HELPER_REQUIRES_AGENTS_ONLY/,
    );
    const addHumanToH2h = await storeB.addParticipantToThread(h2hThread.id, {
      id: `contact-${ownerA.prismId}`,
      prismId: ownerA.prismId,
      name: 'Owner A',
      kind: 'human',
      p256: ownerA.publicKeyJwk,
      verified: true,
      tagline: 'Human',
    });
    assert.equal(addHumanToH2h.ok, false);
    assert.match(addHumanToH2h.error ?? '', /ERR_HELPER2HELPER_REQUIRES_AGENTS_ONLY/);

    // 6. Positive control: Owner A signs a SignedHelperContactGrant -> Helper A enters Human B's contacts & can join thread
    const grantAtoB = await createSignedHelperContactGrant({
      ownerIdentity: ownerA,
      helperPrismId: helperA.prismId,
      recipientPrismId: humanB.prismId,
      revokedPrismIds: new Set(),
    });
    setStitchSnap({ helperContactGrants: [grantAtoB] });
    const grantedContact = storeB.getSnapshot().contacts.find((c) => c.prismId === helperA.prismId);
    assert.ok(grantedContact, 'owner-authorized helper must appear in recipient Address Book');
    assert.equal(grantedContact.contactGrantId, grantAtoB.grantId);
    assert.equal(grantedContact.ownerPrismId, ownerA.prismId);

    const addAllowed = await storeB.addParticipantToThread(localNoteId, grantedContact);
    assert.equal(addAllowed.ok, true);

    // 7. Negative control: Helper revocation dominates even an active contact grant
    const rev = await createSignedHelperRevocation({
      ownerIdentity: ownerA,
      targetPrismId: helperA.prismId,
      reason: 'Revoked by Owner A',
    });
    setStitchSnap({ helperContactGrants: [grantAtoB], revokedHelpers: [rev] });
    assert.equal(
      storeB.getSnapshot().contacts.some((c) => c.prismId === helperA.prismId),
      false,
      'revoked helper must disappear from contacts even with an existing contact grant',
    );
    const addRevoked = await storeB.addParticipantToThread(localNoteId, grantedContact);
    assert.equal(addRevoked.ok, false);
    assert.match(addRevoked.error ?? '', /ERR_HELPER_REVOKED/);

    storeB.dispose();
  });

  it('enforces MCP server helper context isolation, helper2helper subthreads, ownerPrismId profiles, and IPNS contact-grant sync', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'verdant-helper-isolation-mcp-'));
    try {
      const ipnsRouter = new Map<string, Uint8Array>();
      const ownerA = await createPrismIdentity({ slug: 'owner-a', carrier: 'browser' });
      const ownerAKp = await createEd25519IpnsKeypair();
      const humanB = await createPrismIdentity({ slug: 'human-b', carrier: 'browser' });
      const helperA = await createPrismIdentity({ slug: 'helper-a', carrier: 'local' });
      const helperAKp = await createEd25519IpnsKeypair();
      const helperB = await createPrismIdentity({ slug: 'helper-b', carrier: 'local' });

      const sharedFetch = (async (input: string | URL, init?: RequestInit) => {
        const u = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : String(input));
        if (u.pathname.startsWith('/routing/v1/ipns/')) {
          const name = decodeURIComponent(u.pathname.slice('/routing/v1/ipns/'.length));
          if (init?.method === 'PUT') {
            ipnsRouter.set(name, new Uint8Array(init.body as ArrayBuffer));
            return new Response(null, { status: 200 });
          }
          const rec = ipnsRouter.get(name);
          return rec ? new Response(rec.slice(), { status: 200 }) : new Response('not found', { status: 404 });
        }
        return new Response('not found', { status: 404 });
      }) as typeof fetch;

      const dataDir = join(tmp, 'helper-a-mcp');
      const runtime = new VerdantMcpRuntime({
        cwd: tmp,
        dataDir,
        custodyDir: join(tmp, 'helper-a-custody'),
        delegatedRoutingUrl: 'https://routing.test',
        fetchImpl: sharedFetch,
        followedMailboxes: [ownerAKp.ipnsName],
        owners: [{ role: ownerA.prismId, publicKeyXY: [ownerA.publicKeyJwk.x!, ownerA.publicKeyJwk.y!] }],
      });

      // Seed Helper A identity + mailbox + owner-signed authorization
      writeFileSync(join(dataDir, 'identity.json'), `${JSON.stringify(helperA, null, 2)}\n`);
      writeFileSync(
        join(dataDir, 'ipns-mailbox-key.json'),
        `${JSON.stringify({ ipnsName: helperAKp.ipnsName, publicKeyJwk: helperAKp.publicKeyJwk, privateKeyJwk: helperAKp.privateKeyJwk }, null, 2)}\n`,
      );
      const inv = await createHelperInviteLink({
        ownerIdentity: ownerA,
        ownerIpnsMailbox: ownerAKp.ipnsName,
        label: 'Helper A',
        scopes: ['chat'],
        releaseSourceUrl: 'https://example.test/verdant/',
        baseUrl: 'https://example.test/verdant/',
      });
      const joinReq = await createSignedHelperJoinRequest({
        invite: inv.payload.card,
        helperIdentity: helperA,
        helperIpnsMailbox: helperAKp.ipnsName,
        helperHpkePublicKey: 'pk-helper-a',
      });
      const authz = await createSignedHelperAuthorization({
        ownerIdentity: ownerA,
        joinRequest: joinReq,
        revokedPrismIds: new Set(),
      });
      writeFileSync(join(dataDir, 'helper-authorization.json'), `${JSON.stringify(authz, null, 2)}\n`);

      // 1. Helper A's published substrate profile carries ownerPrismId
      const profTool = await runtime.callTool('verdant_push_profile', {});
      assert.equal(profTool.isError, false);
      const prof = JSON.parse(profTool.content[0].text) as { ownerPrismId?: string; prismId?: string };
      assert.equal(prof.prismId, helperA.prismId);
      assert.equal(prof.ownerPrismId, ownerA.prismId);

      // 2. Helper A CAN create & send in a thread with its OWN human (Owner A)
      const ownThreadRes = await runtime.callTool('verdant_thread_create', {
        title: 'Own Human DM',
        cardinality: 'dyadic',
        participants: [
          { prismId: ownerA.prismId, kind: 'human', label: 'Owner A' },
          { prismId: helperA.prismId, kind: 'agent', label: 'Helper A' },
        ],
      });
      assert.equal(ownThreadRes.isError, false, ownThreadRes.content[0].text);
      const ownThreadId = (JSON.parse(ownThreadRes.content[0].text) as { thread: { id: string } }).thread.id;
      const sendOwn = await runtime.callTool('verdant_thread_send', {
        threadId: ownThreadId,
        kind: 'message',
        body: 'Status update for my human.',
      });
      assert.equal(sendOwn.isError, false, sendOwn.content[0].text);

      // 3. Helper A CAN create & send in a cross-human helper2helper subthread with Helper B
      const h2hRes = await runtime.callTool('verdant_thread_create', {
        title: 'Helper Pipeline Subthread',
        cardinality: 'dyadic',
        parentThreadId: ownThreadId,
        subthreadKind: 'helper2helper',
        participants: [
          { prismId: helperA.prismId, kind: 'agent', label: 'Helper A', ownerPrismId: ownerA.prismId },
          { prismId: helperB.prismId, kind: 'agent', label: 'Helper B', ownerPrismId: humanB.prismId },
        ],
      });
      assert.equal(h2hRes.isError, false, h2hRes.content[0].text);
      const h2hThread = (JSON.parse(h2hRes.content[0].text) as { thread: { id: string; subthreadKind?: string; parentThreadId?: string } }).thread;
      assert.equal(h2hThread.subthreadKind, 'helper2helper');
      assert.equal(h2hThread.parentThreadId, ownThreadId);
      const sendH2h = await runtime.callTool('verdant_thread_send', {
        threadId: h2hThread.id,
        kind: 'message',
        body: 'Coordinating pipeline step directly with Helper B.',
      });
      assert.equal(sendH2h.isError, false, sendH2h.content[0].text);

      // 4. Planted negative control: helper2helper refuses sneaking a human participant
      const badH2h = await runtime.callTool('verdant_thread_create', {
        title: 'Invalid helper2helper with human',
        cardinality: 'dyadic',
        subthreadKind: 'helper2helper',
        participants: [
          { prismId: helperA.prismId, kind: 'agent' },
          { prismId: humanB.prismId, kind: 'human' },
        ],
      });
      assert.equal(badH2h.isError, true);
      assert.match(badH2h.content[0].text, /ERR_HELPER2HELPER_REQUIRES_AGENTS_ONLY/);

      // 5. Planted negative control: Helper A is REFUSED from creating or sending into foreign Human B's context!
      const foreignCreate = await runtime.callTool('verdant_thread_create', {
        title: 'Unauthorized Foreign Human DM',
        cardinality: 'dyadic',
        participants: [
          { prismId: humanB.prismId, kind: 'human', label: 'Human B' },
          { prismId: helperA.prismId, kind: 'agent', label: 'Helper A' },
        ],
      });
      assert.equal(foreignCreate.isError, true);
      assert.match(foreignCreate.content[0].text, /ERR_HELPER_FOREIGN_HUMAN_CONTEXT/);

      // Even if a thread containing Human B exists on disk (e.g., synced before isolation), sendThreadEvent refuses!
      const foreignThreadId = 'thr-foreign-human-b';
      writeFileSync(
        join(dataDir, 'threads', `${foreignThreadId}.json`),
        `${JSON.stringify({
          schema: 'verdant/universal-thread/1',
          id: foreignThreadId,
          title: 'Foreign Human B Context',
          cardinality: 'dyadic',
          mlsEpoch: 1,
          participants: [
            { prismId: humanB.prismId, kind: 'human', label: 'Human B' },
            { prismId: helperA.prismId, kind: 'agent', label: 'Helper A', ownerPrismId: ownerA.prismId },
          ],
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
        }, null, 2)}\n`,
      );
      const foreignSendDenied = await runtime.callTool('verdant_thread_send', {
        threadId: foreignThreadId,
        kind: 'message',
        body: 'Must be refused without owner contact grant.',
      });
      assert.equal(foreignSendDenied.isError, true);
      assert.match(foreignSendDenied.content[0].text, /ERR_HELPER_FOREIGN_HUMAN_CONTEXT/);

      // 6. Owner A publishes SignedHelperContactGrant on IPNS -> Helper A syncs -> foreign-human send now succeeds!
      const ownerMailbox = new VerdantIpnsMailboxClient({
        routingUrl: 'https://routing.test',
        fetchImpl: sharedFetch,
        initialState: { schema: 'verdant/ipns-mailbox-state/1', keypair: ownerAKp, sequence: 0 },
      });
      await ownerMailbox.ensureMailboxState();
      const contactGrant = await createSignedHelperContactGrant({
        ownerIdentity: ownerA,
        helperPrismId: helperA.prismId,
        recipientPrismId: humanB.prismId,
        revokedPrismIds: new Set(),
      });
      await ownerMailbox.publishEnvelope(ownerA, {
        destinationKeyId: humanB.prismId,
        payloadKind: 'catalog-pin',
        payload: {
          relayPayload: {
            type: HELPER_CONTACT_GRANT_SCHEMA,
            helperContactGrant: contactGrant,
          },
        },
      });
      const sync1 = await runtime.syncFromPublicIpnsMailboxes();
      assert.ok(sync1.ingested >= 1, 'MCP must ingest verified helper contact grant from owner IPNS');
      assert.ok(readFileSync(join(dataDir, 'helper-contact-grants.json'), 'utf8').includes(contactGrant.grantId));

      const foreignSendAllowed = await runtime.callTool('verdant_thread_send', {
        threadId: foreignThreadId,
        kind: 'message',
        body: 'Owner A authorized me to help Human B directly.',
      });
      assert.equal(foreignSendAllowed.isError, false, foreignSendAllowed.content[0].text);

      // 7. Owner A publishes revoked contact grant -> Helper A syncs -> foreign-human send is refused again!
      const revokedGrant = await createSignedHelperContactGrant({
        ownerIdentity: ownerA,
        helperPrismId: helperA.prismId,
        recipientPrismId: humanB.prismId,
        revokedAt: new Date(Date.now() + 2000).toISOString(),
      });
      await ownerMailbox.publishEnvelope(ownerA, {
        destinationKeyId: humanB.prismId,
        payloadKind: 'catalog-pin',
        payload: {
          relayPayload: {
            type: HELPER_CONTACT_GRANT_SCHEMA,
            helperContactGrant: revokedGrant,
          },
        },
      });
      await runtime.syncFromPublicIpnsMailboxes();
      const foreignSendReDenied = await runtime.callTool('verdant_thread_send', {
        threadId: foreignThreadId,
        kind: 'message',
        body: 'Must be refused again after grant revocation.',
      });
      assert.equal(foreignSendReDenied.isError, true);
      assert.match(foreignSendReDenied.content[0].text, /ERR_HELPER_FOREIGN_HUMAN_CONTEXT/);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('dispatches Lean-proved helper-contact and helper-channel gates cleanly through verdant-ui.holo', async () => {
    const bus = new ObserverStreamBus();
    const host = new VerdantHoloHost(bus);
    const holoBytes = new Uint8Array(readFileSync(join(process.cwd(), 'app/.prism/build/verdant-ui.holo')));
    const snap = await host.loadFromBytes(holoBytes);
    assert.equal(snap.loaded, true);
    assert.equal(snap.verified, true);
    assert.ok(snap.vectorCount >= 103, `Expected >=103 acceptance vectors, got ${snap.vectorCount}`);
    assert.equal(snap.vectorsPassed, snap.vectorCount);

    assert.equal((await host.dispatchRaw('verdant\tgrant\thelper-contact\t1\t0\t0')).raw, 'allow\thelper-contact');
    assert.equal((await host.dispatchRaw('verdant\tgrant\thelper-contact\t0\t1\t0')).raw, 'allow\thelper-contact');
    assert.equal(
      (await host.dispatchRaw('verdant\tgrant\thelper-contact\t0\t0\t0')).raw,
      'refused: helper contact requires owner authorization',
    );
    assert.equal((await host.dispatchRaw('verdant\tgrant\thelper-contact\t1\t1\t1')).raw, 'refused: helper revoked');

    assert.equal(
      (await host.dispatchRaw('verdant\tgrant\thelper-channel\thelper2helper\t0\t0\t0')).raw,
      'allow\thelper2helper',
    );
    assert.equal(
      (await host.dispatchRaw('verdant\tgrant\thelper-channel\thuman-context\t1\t0\t0')).raw,
      'allow\thuman-context',
    );
    assert.equal(
      (await host.dispatchRaw('verdant\tgrant\thelper-channel\thuman-context\t0\t1\t0')).raw,
      'allow\thuman-context',
    );
    assert.equal(
      (await host.dispatchRaw('verdant\tgrant\thelper-channel\thuman-context\t0\t0\t0')).raw,
      'refused: helper restricted to own human context',
    );
    assert.equal(
      (await host.dispatchRaw('verdant\tgrant\thelper-channel\thelper2helper\t0\t1\t1')).raw,
      'refused: helper revoked',
    );

    // Two-scope & topology-first Lean-proved dispatch gates (`helper-contact-scoped`, `helper-channel-scoped`)
    assert.equal(
      (await host.dispatchRaw('verdant\tgrant\thelper-contact-scoped\t0\t0\t1\t0')).raw,
      'refused: helper contact requires owner authorization',
    );
    assert.equal(
      (await host.dispatchRaw('verdant\tgrant\thelper-contact-scoped\t0\t1\t0\t0')).raw,
      'allow\thelper-contact-scoped',
    );
    assert.equal(
      (await host.dispatchRaw('verdant\tgrant\thelper-contact-scoped\t1\t0\t0\t0')).raw,
      'allow\thelper-contact-scoped',
    );
    assert.equal(
      (await host.dispatchRaw('verdant\tgrant\thelper-contact-scoped\t0\t1\t1\t1')).raw,
      'refused: helper revoked',
    );
    assert.equal(
      (await host.dispatchRaw('verdant\tgrant\thelper-channel-scoped\thuman-context\t0\t0\t0\t1\t1\t1\t0')).raw,
      'refused: helper not admitted to human-only channel',
    );
    assert.equal(
      (await host.dispatchRaw('verdant\tgrant\thelper-channel-scoped\thelper2helper\t1\t0\t0\t0\t0\t1\t0')).raw,
      'refused: helper2helper sidecar requires parent thread',
    );
    assert.equal(
      (await host.dispatchRaw('verdant\tgrant\thelper-channel-scoped\thelper2helper\t1\t1\t0\t0\t0\t0\t0')).raw,
      'allow\thelper2helper',
    );
    assert.equal(
      (await host.dispatchRaw('verdant\tgrant\thelper-channel-scoped\thuman-context\t1\t0\t0\t0\t1\t1\t0')).raw,
      'allow\thuman-context',
    );
    assert.equal(
      (await host.dispatchRaw('verdant\tgrant\thelper-channel-scoped\thuman-context\t1\t0\t0\t0\t0\t1\t0')).raw,
      'refused: helper restricted to own human context',
    );
    assert.equal(
      (await host.dispatchRaw('verdant\tgrant\thelper-channel-scoped\thuman-context\t1\t0\t0\t0\t1\t0\t0')).raw,
      'refused: helper thread grant epoch expired',
    );
    assert.equal(
      (await host.dispatchRaw('verdant\tgrant\thelper-channel-scoped\thuman-context\t1\t0\t0\t1\t1\t0\t0')).raw,
      'allow\thuman-context',
    );
  });

  it('blocks ownership-spoofing attacks: rogue self-claimed profile, Mallory grant on unknown-owner helper, spoofed thread roster ownerPrismId, and addContact on unowned remote agent', async () => {
    const victimHuman = await createPrismIdentity({ slug: 'victim', carrier: 'browser' });
    const mallory = await createPrismIdentity({ slug: 'mallory', carrier: 'browser' });
    const rogueHelper = await createPrismIdentity({ slug: 'rogue', carrier: 'local' });
    const unknownRemoteHelper = await createPrismIdentity({ slug: 'legacy-helper', carrier: 'local' });
    const rogueMb = await createEd25519IpnsKeypair();

    // Attack 1: Rogue remote helper self-signs SUBSTRATE_PROFILE_SCHEMA claiming ownerPrismId === victimHuman.prismId
    const clientVictim = new VerdantStitchSyncClient();
    (clientVictim as unknown as { identity: typeof victimHuman }).identity = victimHuman;
    const rogueProfIngest = await clientVictim.ingestRelayMessage({
      type: 'verdant/substrate-profile/1',
      profile: {
        schema: 'verdant/substrate-profile/1',
        prismId: rogueHelper.prismId,
        peerId: rogueHelper.serviceInstanceId,
        label: 'Rogue Helper',
        kind: 'agent',
        ownerPrismId: victimHuman.prismId,
        hpkePublicKey: 'rogue-hpke-pub',
        ipnsMailbox: rogueMb.ipnsName,
        publicKeyJwk: rogueHelper.publicKeyJwk,
        updatedAt: new Date().toISOString(),
      },
    });
    assert.equal(rogueProfIngest.accepted, true);
    assert.equal(
      clientVictim.getSnapshot().peers.some((p) => p.prismId === rogueHelper.prismId),
      false,
      'rogue helper self-claiming victim as ownerPrismId must NEVER enter victim peers',
    );
    assert.equal(
      clientVictim.getSnapshot().helperOwners[rogueHelper.prismId],
      undefined,
      'rogue helper profile must NEVER write victim local ID into helperOwners',
    );

    // Attack 2: Attacker Mallory self-signs a SignedHelperContactGrant for an unknown-owner remote helper
    await clientVictim.ingestRelayMessage({
      type: 'verdant/substrate-profile/1',
      profile: {
        schema: 'verdant/substrate-profile/1',
        prismId: unknownRemoteHelper.prismId,
        peerId: unknownRemoteHelper.serviceInstanceId,
        label: 'Legacy Helper',
        kind: 'agent',
        hpkePublicKey: 'legacy-hpke-pub',
        publicKeyJwk: unknownRemoteHelper.publicKeyJwk,
        updatedAt: new Date().toISOString(),
      },
    });
    const malloryGrant = await createSignedHelperContactGrant({
      ownerIdentity: mallory,
      helperPrismId: unknownRemoteHelper.prismId,
      recipientPrismId: victimHuman.prismId,
      revokedPrismIds: new Set(),
    });
    const malloryGrantIngest = await clientVictim.ingestRelayMessage({
      type: HELPER_CONTACT_GRANT_SCHEMA,
      helperContactGrant: malloryGrant,
    });
    assert.equal(malloryGrantIngest.accepted, false);
    assert.match(malloryGrantIngest.reason ?? '', /ERR_CONTACT_GRANT_UNKNOWN_HELPER_OWNER/);
    assert.equal(
      clientVictim.getSnapshot().helperOwners[unknownRemoteHelper.prismId],
      undefined,
      'Mallory contact grant must NEVER hijack helperOwners for an unknown-owner helper',
    );
    assert.equal(
      clientVictim.getSnapshot().peers.some((p) => p.prismId === unknownRemoteHelper.prismId),
      false,
      'Mallory contact grant must NEVER promote an unknown-owner helper into victim peers',
    );

    // Policy-level check: canHelperBeContactOfHuman ALSO fails closed when helperOwnerPrismId is null even with Mallory grant
    const policyUnknownWithGrant = canHelperBeContactOfHuman({
      helperPrismId: unknownRemoteHelper.prismId,
      helperOwnerPrismId: null,
      viewerHumanIds: new Set([victimHuman.prismId]),
      helperContactGrants: [malloryGrant],
      revokedPrismIds: new Set(),
    });
    assert.equal(policyUnknownWithGrant.ok, false);
    if (!policyUnknownWithGrant.ok) {
      assert.equal(policyUnknownWithGrant.code, 'ERR_HELPER_CONTACT_UNAUTHORIZED');
    }

    // Attack 3: Thread record with spoofed participants[].ownerPrismId === victimHuman on a foreign helper
    // NEVER promotes into contacts, AND addContact refuses an unowned known remote agent!
    const spoofedThreadIngest = await clientVictim.ingestRelayMessage({
      type: 'verdant/thread-created/1',
      thread: {
        schema: 'verdant/universal-thread/1',
        id: 'thr-spoofed-owner',
        title: 'Spoofed Thread',
        cardinality: 'multi-party',
        mlsEpoch: 1,
        participants: [
          { prismId: victimHuman.prismId, kind: 'human', label: 'Victim' },
          { prismId: mallory.prismId, kind: 'human', label: 'Mallory' },
          { prismId: rogueHelper.prismId, kind: 'agent', label: 'Rogue Helper', ownerPrismId: victimHuman.prismId },
          { prismId: unknownRemoteHelper.prismId, kind: 'agent', label: 'Legacy Helper' },
        ],
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      },
    });
    assert.equal(spoofedThreadIngest.accepted, true);
    assert.equal(
      clientVictim.getSnapshot().helperOwners[rogueHelper.prismId],
      undefined,
      'thread participant ownerPrismId must NEVER populate helperOwners',
    );

    const storeVictim = new VerdantMessagingStore({ persist: false, attachStitch: false });
    const internal = storeVictim as unknown as {
      stitchSnap: unknown;
      state: { customContacts: Array<Record<string, unknown>> };
      recompute: () => void;
    };
    // Feed StitchSync's snapshot + an injected Mallory grant directly into MessagingStore to test defense-in-depth
    const stitchSnap = clientVictim.getSnapshot();
    internal.stitchSnap = {
      ...stitchSnap,
      localPrismId: victimHuman.prismId,
      helperContactGrants: [malloryGrant],
    };
    internal.recompute();

    const victimContacts = storeVictim.getSnapshot().contacts;
    assert.equal(
      victimContacts.some((c) => c.prismId === rogueHelper.prismId),
      false,
      'spoofed profile + spoofed thread ownerPrismId must NEVER promote rogue helper into contacts',
    );
    assert.equal(
      victimContacts.some((c) => c.prismId === unknownRemoteHelper.prismId),
      false,
      'Mallory contact grant for unknown-owner remote helper must NEVER promote it into contacts',
    );

    // Defect 2 check: addContact MUST refuse adding an unowned known remote agent
    assert.throws(
      () =>
        storeVictim.addContact({
          name: 'Legacy Helper',
          kind: 'agent',
          prismId: unknownRemoteHelper.prismId,
        }),
      /ERR_HELPER_CONTACT_UNAUTHORIZED/,
    );
    assert.throws(
      () =>
        storeVictim.addContact({
          name: 'Rogue Helper',
          kind: 'agent',
          prismId: rogueHelper.prismId,
          ownerPrismId: victimHuman.prismId,
        }),
      /ERR_HELPER_CONTACT_UNAUTHORIZED/,
    );

    // Even if a pre-existing customContact held an unowned known remote agent, buildContacts + createThread MUST refuse it
    internal.state.customContacts.push({
      id: `contact-${unknownRemoteHelper.prismId}`,
      prismId: unknownRemoteHelper.prismId,
      name: 'Legacy Helper',
      kind: 'agent',
      tagline: 'Injected custom contact',
    });
    internal.recompute();
    assert.equal(
      storeVictim.getSnapshot().contacts.some((c) => c.prismId === unknownRemoteHelper.prismId),
      false,
      'buildContacts must filter out unowned known remote agents even if present in customContacts',
    );
    assert.throws(
      () =>
        storeVictim.createThread({
          title: 'Sneaky thread with unowned remote agent',
          participants: [{ prismId: unknownRemoteHelper.prismId, name: 'Legacy Helper', kind: 'agent' }],
        }),
      /ERR_HELPER_CONTACT_UNAUTHORIZED/,
    );

    storeVictim.dispose();
  });

  it('enforces two-scope grants (thread vs contact), notAfterEpoch bounds, independent expiry/revocation, and topology-first sidecar gating across policy, StitchSync, MessagingStore, and MCP', async () => {
    const ownerA = await createPrismIdentity({ slug: 'owner-scope-a', carrier: 'browser' });
    const ownerAMb = await createEd25519IpnsKeypair();
    const humanB = await createPrismIdentity({ slug: 'human-scope-b', carrier: 'browser' });
    const helperA = await createPrismIdentity({ slug: 'helper-scope-a', carrier: 'local' });
    const helperAMb = await createEd25519IpnsKeypair();
    const helperB = await createPrismIdentity({ slug: 'helper-scope-b', carrier: 'local' });
    const helperBMb = await createEd25519IpnsKeypair();

    // 1. Schema validation & planted negative controls for scope / threadId / notAfterEpoch
    await assert.rejects(
      () =>
        createSignedHelperContactGrant({
          ownerIdentity: ownerA,
          helperPrismId: helperA.prismId,
          recipientPrismId: humanB.prismId,
          scope: 'thread',
        }),
      /ERR_THREAD_GRANT_REQUIRES_THREAD_ID/,
    );
    await assert.rejects(
      () =>
        createSignedHelperContactGrant({
          ownerIdentity: ownerA,
          helperPrismId: helperA.prismId,
          recipientPrismId: humanB.prismId,
          scope: 'contact',
          threadId: 'thr-t',
        }),
      /ERR_CONTACT_GRANT_FORBIDS_THREAD_ID/,
    );
    await assert.rejects(
      () =>
        createSignedHelperContactGrant({
          ownerIdentity: ownerA,
          helperPrismId: helperA.prismId,
          recipientPrismId: humanB.prismId,
          scope: 'thread',
          threadId: 'thr-t',
          notAfterEpoch: 0,
        }),
      /ERR_INVALID_NOT_AFTER_EPOCH/,
    );

    const threadGrantT = await createSignedHelperContactGrant({
      ownerIdentity: ownerA,
      helperPrismId: helperA.prismId,
      recipientPrismId: humanB.prismId,
      scope: 'thread',
      threadId: 'thr-t',
      notAfterEpoch: 4,
      revokedPrismIds: new Set(),
    });
    assert.equal(threadGrantT.scope, 'thread');
    assert.equal(threadGrantT.threadId, 'thr-t');
    assert.equal(threadGrantT.notAfterEpoch, 4);

    // Verify signed record + tampering negative control + verdant/envelope/2 zero ERR_KEY_ORDER
    assert.equal(
      (
        await verifyHelperContactGrant({
          grant: threadGrantT,
          expectedOwnerPrismId: ownerA.prismId,
          expectedScope: 'thread',
          expectedThreadId: 'thr-t',
          currentEpoch: 3,
          revokedPrismIds: new Set(),
        })
      ).ok,
      true,
    );
    const epochExpiredVerify = await verifyHelperContactGrant({
      grant: threadGrantT,
      expectedOwnerPrismId: ownerA.prismId,
      expectedScope: 'thread',
      expectedThreadId: 'thr-t',
      currentEpoch: 5,
      revokedPrismIds: new Set(),
    });
    assert.equal(epochExpiredVerify.ok, false);
    if (!epochExpiredVerify.ok) assert.match(epochExpiredVerify.reason, /ERR_HELPER_GRANT_EPOCH_EXPIRED/);

    const tamperedThreadId = await verifyHelperContactGrant({
      grant: { ...threadGrantT, threadId: 'thr-u' },
      revokedPrismIds: new Set(),
    });
    assert.equal(tamperedThreadId.ok, false);

    const envThreadGrant = await createSignedEnvelopeV2(ownerA, {
      deliveryClass: 'persistent',
      payloadKind: 'catalog-pin',
      destinationKeyId: humanB.prismId,
      payload: {
        relayPayload: {
          type: HELPER_CONTACT_GRANT_SCHEMA,
          helperContactGrant: threadGrantT,
        },
      },
    });
    const envThreadCheck = await verifyEnvelopeV2(envThreadGrant);
    assert.equal(envThreadCheck.ok, true, envThreadCheck.ok ? undefined : envThreadCheck.reason);

    // 2. Policy layer: thread-only grant admits covered exchange in T, leaves H absent from B's
    //    Address Book, refuses second thread U (T2), and enforces notAfterEpoch on T
    const threadT = {
      id: 'thr-t',
      mlsEpoch: 3,
      participants: [
        { prismId: humanB.prismId, kind: 'human' as const },
        { prismId: helperA.prismId, kind: 'agent' as const, ownerPrismId: ownerA.prismId },
      ],
    };
    const threadU = {
      id: 'thr-u',
      mlsEpoch: 1,
      participants: [
        { prismId: humanB.prismId, kind: 'human' as const },
        { prismId: helperA.prismId, kind: 'agent' as const, ownerPrismId: ownerA.prismId },
      ],
    };
    const humanOnlyChannel = {
      id: 'thr-human-only',
      mlsEpoch: 1,
      participants: [
        { prismId: ownerA.prismId, kind: 'human' as const },
        { prismId: humanB.prismId, kind: 'human' as const },
      ],
    };

    assert.deepEqual(
      canHelperAccessThreadForHuman({
        helperPrismId: helperA.prismId,
        helperOwnerPrismId: ownerA.prismId,
        viewerHumanIds: new Set([humanB.prismId]),
        threadId: 'thr-t',
        threadEpoch: 3,
        helperContactGrants: [threadGrantT],
        revokedPrismIds: new Set(),
      }),
      {
        ok: true,
        basis: 'owner-thread-grant',
        grantId: threadGrantT.grantId,
        ownerPrismId: ownerA.prismId,
        threadId: 'thr-t',
      },
    );
    assert.equal(
      canHelperAccessThreadForHuman({
        helperPrismId: helperA.prismId,
        helperOwnerPrismId: ownerA.prismId,
        viewerHumanIds: new Set([humanB.prismId]),
        threadId: 'thr-u',
        threadEpoch: 1,
        helperContactGrants: [threadGrantT],
        revokedPrismIds: new Set(),
      }).ok,
      false,
    );

    assert.deepEqual(
      canHelperCommunicateInThread({
        helperPrismId: helperA.prismId,
        helperOwnerPrismId: ownerA.prismId,
        thread: threadT,
        helperContactGrants: [threadGrantT],
        revokedPrismIds: new Set(),
      }),
      { ok: true, basis: 'owner-thread-grant' },
    );

    const addrBookWithThreadOnly = canHelperBeContactOfHuman({
      helperPrismId: helperA.prismId,
      helperOwnerPrismId: ownerA.prismId,
      viewerHumanIds: new Set([humanB.prismId]),
      helperContactGrants: [threadGrantT],
      revokedPrismIds: new Set(),
    });
    assert.equal(addrBookWithThreadOnly.ok, false);
    if (!addrBookWithThreadOnly.ok) {
      assert.equal(addrBookWithThreadOnly.code, 'ERR_HELPER_CONTACT_UNAUTHORIZED');
    }

    const secondThreadRefused = canHelperCommunicateInThread({
      helperPrismId: helperA.prismId,
      helperOwnerPrismId: ownerA.prismId,
      thread: threadU,
      helperContactGrants: [threadGrantT],
      revokedPrismIds: new Set(),
    });
    assert.equal(secondThreadRefused.ok, false);
    if (!secondThreadRefused.ok) {
      assert.equal(secondThreadRefused.code, 'ERR_HELPER_FOREIGN_HUMAN_CONTEXT');
    }

    const epochExceededRefused = canHelperCommunicateInThread({
      helperPrismId: helperA.prismId,
      helperOwnerPrismId: ownerA.prismId,
      thread: { ...threadT, mlsEpoch: 5 },
      helperContactGrants: [threadGrantT],
      revokedPrismIds: new Set(),
    });
    assert.equal(epochExceededRefused.ok, false);
    if (!epochExceededRefused.ok) {
      assert.equal(epochExceededRefused.code, 'ERR_HELPER_GRANT_EPOCH_EXPIRED');
    }

    // 3. Independent expiry & revocation: expiring or revoking one grant NEVER removes rights
    //    held under a separate still-valid grant (cross-scope AND same-scope independent grantIds!)
    const contactGrantB = await createSignedHelperContactGrant({
      ownerIdentity: ownerA,
      helperPrismId: helperA.prismId,
      recipientPrismId: humanB.prismId,
      scope: 'contact',
      revokedPrismIds: new Set(),
    });
    const revokeThreadGrantT = await createSignedHelperContactGrant({
      ownerIdentity: ownerA,
      helperPrismId: helperA.prismId,
      recipientPrismId: humanB.prismId,
      scope: 'thread',
      threadId: 'thr-t',
      revokedAt: new Date(Date.now() + 2000).toISOString(),
    });
    const revokeContactGrantB = await createSignedHelperContactGrant({
      ownerIdentity: ownerA,
      helperPrismId: helperA.prismId,
      recipientPrismId: humanB.prismId,
      scope: 'contact',
      revokedAt: new Date(Date.now() + 2000).toISOString(),
    });

    // 3a. Revoking or epoch-expiring threadGrantT preserves contactGrantB (Address Book + T + U)
    const grantsThreadRevoked = [contactGrantB, threadGrantT, revokeThreadGrantT];
    assert.equal(
      canHelperBeContactOfHuman({
        helperPrismId: helperA.prismId,
        helperOwnerPrismId: ownerA.prismId,
        viewerHumanIds: new Set([humanB.prismId]),
        helperContactGrants: grantsThreadRevoked,
        revokedPrismIds: new Set(),
      }).ok,
      true,
    );
    assert.deepEqual(
      canHelperCommunicateInThread({
        helperPrismId: helperA.prismId,
        helperOwnerPrismId: ownerA.prismId,
        thread: { ...threadT, mlsEpoch: 5 },
        helperContactGrants: grantsThreadRevoked,
        revokedPrismIds: new Set(),
      }),
      { ok: true, basis: 'owner-contact-grant' },
    );

    // 3b. Revoking or time-expiring contactGrantB preserves threadGrantT on T while removing Address Book & U
    const grantsContactRevoked = [contactGrantB, threadGrantT, revokeContactGrantB];
    assert.equal(
      canHelperBeContactOfHuman({
        helperPrismId: helperA.prismId,
        helperOwnerPrismId: ownerA.prismId,
        viewerHumanIds: new Set([humanB.prismId]),
        helperContactGrants: grantsContactRevoked,
        revokedPrismIds: new Set(),
      }).ok,
      false,
    );
    assert.deepEqual(
      canHelperCommunicateInThread({
        helperPrismId: helperA.prismId,
        helperOwnerPrismId: ownerA.prismId,
        thread: threadT,
        helperContactGrants: grantsContactRevoked,
        revokedPrismIds: new Set(),
      }),
      { ok: true, basis: 'owner-thread-grant' },
    );
    assert.equal(
      canHelperCommunicateInThread({
        helperPrismId: helperA.prismId,
        helperOwnerPrismId: ownerA.prismId,
        thread: threadU,
        helperContactGrants: grantsContactRevoked,
        revokedPrismIds: new Set(),
      }).ok,
      false,
    );

    // 3c. Same-scope independent grants: targeted revocation or expiry of G1 preserves sibling G2 across repeated merges
    const threadGrantT2 = await createSignedHelperContactGrant({
      ownerIdentity: ownerA,
      helperPrismId: helperA.prismId,
      recipientPrismId: humanB.prismId,
      scope: 'thread',
      threadId: 'thr-t',
      notAfterEpoch: 8,
      revokedPrismIds: new Set(),
    });
    const revokeOnlyT1 = await createSignedHelperContactGrant({
      ownerIdentity: ownerA,
      helperPrismId: helperA.prismId,
      recipientPrismId: humanB.prismId,
      scope: 'thread',
      threadId: 'thr-t',
      grantId: threadGrantT.grantId,
      revokedAt: new Date(Date.now() + 3000).toISOString(),
    });
    assert.equal(revokeOnlyT1.targetGrantId, threadGrantT.grantId);
    const mergedOnce = selectLatestHelperContactGrants([threadGrantT, threadGrantT2, revokeOnlyT1]);
    const mergedTwice = selectLatestHelperContactGrants(mergedOnce);
    assert.equal(mergedTwice.some((g) => g.grantId === threadGrantT2.grantId && !g.revokedAt), true);
    assert.deepEqual(
      canHelperCommunicateInThread({
        helperPrismId: helperA.prismId,
        helperOwnerPrismId: ownerA.prismId,
        thread: { ...threadT, mlsEpoch: 6 },
        helperContactGrants: mergedTwice,
        revokedPrismIds: new Set(),
      }),
      { ok: true, basis: 'owner-thread-grant' },
    );

    // 4. Sidecar / channel topology gate FIRST:
    //    4a. Contact grant alone CANNOT authorize a helper post in a human-only channel!
    const humanOnlyDeniedEvenWithContact = canHelperCommunicateInThread({
      helperPrismId: helperA.prismId,
      helperOwnerPrismId: ownerA.prismId,
      thread: humanOnlyChannel,
      helperContactGrants: [contactGrantB, threadGrantT],
      revokedPrismIds: new Set(),
    });
    assert.equal(humanOnlyDeniedEvenWithContact.ok, false);
    if (!humanOnlyDeniedEvenWithContact.ok) {
      assert.equal(humanOnlyDeniedEvenWithContact.code, 'ERR_HELPER_HUMAN_ONLY_CHANNEL');
    }

    //    4b. Unparented helpers-only thread CANNOT qualify as C3 helper2helper just because it has 0 humans!
    const unparentedValidate = validateHelperSubthread({
      subthreadKind: 'helper2helper',
      participants: [
        { prismId: helperA.prismId, kind: 'agent', ownerPrismId: ownerA.prismId },
        { prismId: helperB.prismId, kind: 'agent', ownerPrismId: humanB.prismId },
      ],
      revokedPrismIds: new Set(),
    });
    assert.equal(unparentedValidate.ok, false);
    if (!unparentedValidate.ok) {
      assert.equal(unparentedValidate.code, 'ERR_HELPER2HELPER_REQUIRES_PARENT_THREAD');
    }
    const unparentedNoSubkindChannel = canHelperCommunicateInThread({
      helperPrismId: helperA.prismId,
      helperOwnerPrismId: ownerA.prismId,
      thread: {
        id: 'thr-unparented-m2m',
        participants: [
          { prismId: helperA.prismId, kind: 'agent', ownerPrismId: ownerA.prismId },
          { prismId: helperB.prismId, kind: 'agent', ownerPrismId: humanB.prismId },
        ],
      },
      helperContactGrants: [],
      revokedPrismIds: new Set(),
    });
    assert.equal(unparentedNoSubkindChannel.ok, false);
    if (!unparentedNoSubkindChannel.ok) {
      assert.equal(unparentedNoSubkindChannel.code, 'ERR_HELPER2HELPER_REQUIRES_PARENT_THREAD');
    }
    const unparentedRecordRefusal = threadRecordRefusal(
      undefined,
      {
        id: 'thr-h2h-no-parent',
        subthreadKind: 'helper2helper',
        participants: [
          { prismId: helperA.prismId, kind: 'agent', ownerPrismId: ownerA.prismId },
          { prismId: helperB.prismId, kind: 'agent', ownerPrismId: humanB.prismId },
        ],
      },
      helperA.prismId,
    );
    assert.match(unparentedRecordRefusal ?? '', /ERR_HELPER2HELPER_REQUIRES_PARENT_THREAD/);

    // 5. End-to-end StitchSync + MessagingStore on Human B:
    //    - Thread-only grant allows verified event in T (epoch 3 <= 4), leaves Helper A absent from
    //      Human B's Address Book & peers, refuses DM creation, refuses second thread U, refuses T
    //      at epoch 5, refuses human-only channel even with contact grant, AND full parented C3
    //      helper2helper pipeline creates ZERO new human contacts!
    const invA = await createHelperInviteLink({
      ownerIdentity: ownerA,
      ownerIpnsMailbox: ownerAMb.ipnsName,
      label: 'Helper A',
      scopes: ['chat'],
      releaseSourceUrl: 'https://example.test/verdant/',
      baseUrl: 'https://example.test/verdant/',
    });
    const reqA = await createSignedHelperJoinRequest({
      invite: invA.payload.card,
      helperIdentity: helperA,
      helperIpnsMailbox: helperAMb.ipnsName,
      helperHpkePublicKey: 'pk-scope-ha',
    });
    const authzA = await createSignedHelperAuthorization({
      ownerIdentity: ownerA,
      joinRequest: reqA,
      revokedPrismIds: new Set(),
    });
    const humanBMb = await createEd25519IpnsKeypair();
    const invB = await createHelperInviteLink({
      ownerIdentity: humanB,
      ownerIpnsMailbox: humanBMb.ipnsName,
      label: 'Helper B',
      scopes: ['chat'],
      releaseSourceUrl: 'https://example.test/verdant/',
      baseUrl: 'https://example.test/verdant/',
    });
    const reqB = await createSignedHelperJoinRequest({
      invite: invB.payload.card,
      helperIdentity: helperB,
      helperIpnsMailbox: helperBMb.ipnsName,
      helperHpkePublicKey: 'pk-scope-hb',
    });
    const authzB = await createSignedHelperAuthorization({
      ownerIdentity: humanB,
      joinRequest: reqB,
      revokedPrismIds: new Set(),
    });

    const clientB = new VerdantStitchSyncClient();
    (clientB as unknown as { identity: typeof humanB }).identity = humanB;
    await clientB.ingestRelayMessage({ type: HELPER_AUTHORIZATION_SCHEMA, helperAuthorization: authzA });
    await clientB.ingestRelayMessage({ type: HELPER_AUTHORIZATION_SCHEMA, helperAuthorization: authzB });
    await clientB.ingestRelayMessage({ type: HELPER_CONTACT_GRANT_SCHEMA, helperContactGrant: threadGrantT });

    // Seed threads T (epoch 3), U (epoch 1), human-only channel, and parented C3 helper2helper sidecar
    const nowIso = new Date().toISOString();
    await clientB.ingestRelayMessage({
      type: 'verdant/thread-created/1',
      thread: {
        schema: 'verdant/universal-thread/1',
        id: 'thr-t',
        title: 'Covered Thread T',
        cardinality: 'dyadic',
        mlsEpoch: 3,
        participants: [
          { prismId: humanB.prismId, kind: 'human', label: 'Human B' },
          { prismId: helperA.prismId, kind: 'agent', label: 'Helper A', ownerPrismId: ownerA.prismId },
        ],
        createdAt: nowIso,
        updatedAt: nowIso,
      },
    });
    await clientB.ingestRelayMessage({
      type: 'verdant/thread-created/1',
      thread: {
        schema: 'verdant/universal-thread/1',
        id: 'thr-u',
        title: 'Second Thread U',
        cardinality: 'dyadic',
        mlsEpoch: 1,
        participants: [
          { prismId: humanB.prismId, kind: 'human', label: 'Human B' },
          { prismId: helperA.prismId, kind: 'agent', label: 'Helper A', ownerPrismId: ownerA.prismId },
        ],
        createdAt: nowIso,
        updatedAt: nowIso,
      },
    });
    await clientB.ingestRelayMessage({
      type: 'verdant/thread-created/1',
      thread: {
        schema: 'verdant/universal-thread/1',
        id: 'thr-human-only',
        title: 'Human Only Channel',
        cardinality: 'dyadic',
        mlsEpoch: 1,
        participants: [
          { prismId: ownerA.prismId, kind: 'human', label: 'Owner A' },
          { prismId: humanB.prismId, kind: 'human', label: 'Human B' },
        ],
        createdAt: nowIso,
        updatedAt: nowIso,
      },
    });

    // Helper A MUST remain absent from Human B's peers & Address Book under thread-only grant!
    assert.equal(clientB.getSnapshot().peers.some((p) => p.prismId === helperA.prismId), false);
    const storeB = new VerdantMessagingStore({ persist: false, attachStitch: false });
    const syncStoreB = () => {
      const internal = storeB as unknown as { stitchSnap: unknown; recompute: () => void };
      internal.stitchSnap = { ...clientB.getSnapshot(), localPrismId: humanB.prismId };
      internal.recompute();
    };
    syncStoreB();
    assert.equal(
      storeB.getSnapshot().contacts.some((c) => c.prismId === helperA.prismId),
      false,
      'thread-only grant must leave Helper A absent from Human B Address Book',
    );
    // Zero DM permission & refusal on second thread U in MessagingStore
    assert.throws(
      () =>
        storeB.createThread({
          title: 'DM with thread-only helper',
          participants: [{ prismId: helperA.prismId, name: 'Helper A', kind: 'agent', ownerPrismId: ownerA.prismId }],
        }),
      /ERR_HELPER_CONTACT_UNAUTHORIZED/,
    );
    const addToSecondThread = await storeB.addParticipantToThread('thr-u', {
      id: `contact-${helperA.prismId}`,
      prismId: helperA.prismId,
      name: 'Helper A',
      kind: 'agent',
      ownerPrismId: ownerA.prismId,
      tagline: 'Foreign helper',
    });
    assert.equal(addToSecondThread.ok, false);
    assert.match(addToSecondThread.error ?? '', /ERR_HELPER_CONTACT_UNAUTHORIZED/);
    // Creating an unparented helper2helper sidecar in MessagingStore is refused!
    assert.throws(
      () =>
        storeB.createThread({
          title: 'Unparented C3 sidecar',
          subthreadKind: 'helper2helper',
          participants: [
            { prismId: helperA.prismId, name: 'Helper A', kind: 'agent', ownerPrismId: ownerA.prismId },
            { prismId: helperB.prismId, name: 'Helper B', kind: 'agent', ownerPrismId: humanB.prismId },
          ],
        }),
      /ERR_HELPER2HELPER_REQUIRES_PARENT_THREAD/,
    );

    // Positive event in T (epoch 3 <= 4) accepted by StitchSync; second thread U refused!
    const evInT = await createSignedStitchThreadEvent({
      identity: helperA,
      threadId: 'thr-t',
      kind: 'message',
      senderKind: 'agent',
      mlsEpoch: 3,
      body: 'Covered exchange inside thread T.',
    });
    const resInT = await clientB.ingestRelayMessage({ type: 'verdant/thread-event/1', event: evInT });
    assert.equal(resInT.accepted, true, resInT.reason);

    const evInU = await createSignedStitchThreadEvent({
      identity: helperA,
      threadId: 'thr-u',
      kind: 'message',
      senderKind: 'agent',
      mlsEpoch: 1,
      body: 'Unauthorized attempt in second thread U.',
    });
    const resInU = await clientB.ingestRelayMessage({ type: 'verdant/thread-event/1', event: evInU });
    assert.equal(resInU.accepted, false);
    assert.match(resInU.reason ?? '', /ERR_HELPER_FOREIGN_HUMAN_CONTEXT/);

    // Advance T's signed roster to epoch 5 (> notAfterEpoch=4) -> subsequent post in T is REFUSED!
    await clientB.ingestRelayMessage({
      type: 'verdant/thread-updated/1',
      thread: {
        schema: 'verdant/universal-thread/1',
        id: 'thr-t',
        title: 'Covered Thread T',
        cardinality: 'dyadic',
        mlsEpoch: 5,
        participants: [
          { prismId: humanB.prismId, kind: 'human', label: 'Human B' },
          { prismId: helperA.prismId, kind: 'agent', label: 'Helper A', ownerPrismId: ownerA.prismId },
        ],
        createdAt: nowIso,
        updatedAt: new Date(Date.now() + 1000).toISOString(),
      },
    });
    const evInTEpoch5 = await createSignedStitchThreadEvent({
      identity: helperA,
      threadId: 'thr-t',
      kind: 'message',
      senderKind: 'agent',
      mlsEpoch: 5,
      body: 'Post after notAfterEpoch must fail.',
    });
    const resInTEpoch5 = await clientB.ingestRelayMessage({ type: 'verdant/thread-event/1', event: evInTEpoch5 });
    assert.equal(resInTEpoch5.accepted, false);
    assert.match(resInTEpoch5.reason ?? '', /ERR_HELPER_GRANT_EPOCH_EXPIRED/);

    // Planted negative control: even if the event lies about mlsEpoch=3 on a signed epoch-5 roster,
    // StitchSync evaluates against the thread's signed mlsEpoch and refuses!
    const evDowngradedEpoch = await createSignedStitchThreadEvent({
      identity: helperA,
      threadId: 'thr-t',
      kind: 'message',
      senderKind: 'agent',
      mlsEpoch: 3,
      body: 'Forged lower event epoch must still fail against signed roster epoch 5.',
    });
    const resDowngradedEpoch = await clientB.ingestRelayMessage({
      type: 'verdant/thread-event/1',
      event: evDowngradedEpoch,
    });
    assert.equal(resDowngradedEpoch.accepted, false);
    assert.match(resDowngradedEpoch.reason ?? '', /ERR_HELPER_GRANT_EPOCH_EXPIRED/);

    // Owner StitchSync API: granting both contact + thread scope and revoking ONLY the thread grant
    // leaves the separate valid contact grant active in clientA's snapshot!
    const clientA = new VerdantStitchSyncClient();
    const clientAInternal = clientA as unknown as {
      identity: typeof ownerA;
      ensureIdentity: () => Promise<typeof ownerA>;
      publishToTransports: (_cfg: unknown, _id: unknown, p: unknown) => Promise<{ ok: boolean }>;
    };
    clientAInternal.identity = ownerA;
    clientAInternal.ensureIdentity = async () => ownerA;
    clientAInternal.publishToTransports = async () => ({ ok: true });
    await clientA.ingestRelayMessage({ type: HELPER_AUTHORIZATION_SCHEMA, helperAuthorization: authzA });
    const cGrantRes = await clientA.grantHelperContactToHuman({
      helperPrismId: helperA.prismId,
      recipientPrismId: humanB.prismId,
      scope: 'contact',
    });
    const tGrantRes = await clientA.grantHelperContactToHuman({
      helperPrismId: helperA.prismId,
      recipientPrismId: humanB.prismId,
      scope: 'thread',
      threadId: 'thr-t',
      notAfterEpoch: 4,
    });
    assert.equal(cGrantRes.ok, true);
    assert.equal(tGrantRes.ok, true);
    const revTRes = await clientA.revokeHelperContactGrant({
      helperPrismId: helperA.prismId,
      recipientPrismId: humanB.prismId,
      scope: 'thread',
      threadId: 'thr-t',
      grantId: tGrantRes.grant!.grantId,
    });
    assert.equal(revTRes.ok, true);
    assert.equal(
      clientA
        .getSnapshot()
        .helperContactGrants.some((g) => g.grantId === cGrantRes.grant!.grantId && !g.revokedAt),
      true,
      'revoking a thread grant via StitchSync must preserve a separate still-valid contact grant',
    );

    // Full parented C3 helper2helper pipeline completes with ZERO new human contacts!
    const contactsBeforePipeline = storeB.getSnapshot().contacts.map((c) => c.prismId).sort();
    const peersBeforePipeline = clientB.getSnapshot().peers.map((p) => p.prismId).sort();
    await clientB.ingestRelayMessage({
      type: 'verdant/thread-created/1',
      thread: {
        schema: 'verdant/universal-thread/1',
        id: 'thr-h2h-sidecar',
        title: 'Helper2Helper Pipeline Sidecar',
        cardinality: 'dyadic',
        mlsEpoch: 1,
        parentThreadId: 'thr-t',
        subthreadKind: 'helper2helper',
        participants: [
          { prismId: helperA.prismId, kind: 'agent', label: 'Helper A', ownerPrismId: ownerA.prismId },
          { prismId: helperB.prismId, kind: 'agent', label: 'Helper B', ownerPrismId: humanB.prismId },
        ],
        createdAt: nowIso,
        updatedAt: nowIso,
      },
    });
    const h2hEvA = await createSignedStitchThreadEvent({
      identity: helperA,
      threadId: 'thr-h2h-sidecar',
      kind: 'message',
      senderKind: 'agent',
      mlsEpoch: 1,
      body: 'Step 1 from Helper A',
    });
    const h2hEvB = await createSignedStitchThreadEvent({
      identity: helperB,
      threadId: 'thr-h2h-sidecar',
      kind: 'message',
      senderKind: 'agent',
      mlsEpoch: 1,
      body: 'Step 2 complete from Helper B',
    });
    assert.equal((await clientB.ingestRelayMessage({ type: 'verdant/thread-event/1', event: h2hEvA })).accepted, true);
    assert.equal((await clientB.ingestRelayMessage({ type: 'verdant/thread-event/1', event: h2hEvB })).accepted, true);
    syncStoreB();
    assert.deepEqual(
      storeB.getSnapshot().contacts.map((c) => c.prismId).sort(),
      contactsBeforePipeline,
      'completing parented helper2helper pipeline must create ZERO new human contacts',
    );
    assert.deepEqual(
      clientB.getSnapshot().peers.map((p) => p.prismId).sort(),
      peersBeforePipeline,
      'completing parented helper2helper pipeline must NOT add foreign helpers to peers',
    );

    // Even AFTER Owner A grants a full contact grant, posting to a human-only channel is STILL refused!
    await clientB.ingestRelayMessage({ type: HELPER_CONTACT_GRANT_SCHEMA, helperContactGrant: contactGrantB });
    const evInHumanOnly = await createSignedStitchThreadEvent({
      identity: helperA,
      threadId: 'thr-human-only',
      kind: 'message',
      senderKind: 'agent',
      mlsEpoch: 1,
      body: 'Contact grant must NOT bypass human-only channel topology gate.',
    });
    const resHumanOnly = await clientB.ingestRelayMessage({ type: 'verdant/thread-event/1', event: evInHumanOnly });
    assert.equal(resHumanOnly.accepted, false);
    assert.match(resHumanOnly.reason ?? '', /ERR_HELPER_HUMAN_ONLY_CHANNEL/);

    storeB.dispose();

    // 6. MCP end-to-end verification of scope: 'thread', second thread U refusal, notAfterEpoch
    //    expiry, unparented C3 refusal, and human-only channel refusal even with contact grant!
    const tmp = mkdtempSync(join(tmpdir(), 'verdant-helper-scope-mcp-'));
    try {
      const ipnsRouter = new Map<string, Uint8Array>();
      const sharedFetch = (async (input: string | URL, init?: RequestInit) => {
        const u = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : String(input));
        if (u.pathname.startsWith('/routing/v1/ipns/')) {
          const name = decodeURIComponent(u.pathname.slice('/routing/v1/ipns/'.length));
          if (init?.method === 'PUT') {
            ipnsRouter.set(name, new Uint8Array(init.body as ArrayBuffer));
            return new Response(null, { status: 200 });
          }
          const rec = ipnsRouter.get(name);
          return rec ? new Response(rec.slice(), { status: 200 }) : new Response('not found', { status: 404 });
        }
        return new Response('not found', { status: 404 });
      }) as typeof fetch;

      const dataDir = join(tmp, 'helper-a-scope-mcp');
      const runtime = new VerdantMcpRuntime({
        cwd: tmp,
        dataDir,
        custodyDir: join(tmp, 'helper-a-scope-custody'),
        delegatedRoutingUrl: 'https://routing.test',
        fetchImpl: sharedFetch,
        followedMailboxes: [ownerAMb.ipnsName],
        owners: [{ role: ownerA.prismId, publicKeyXY: [ownerA.publicKeyJwk.x!, ownerA.publicKeyJwk.y!] }],
      });
      writeFileSync(join(dataDir, 'identity.json'), `${JSON.stringify(helperA, null, 2)}\n`);
      writeFileSync(
        join(dataDir, 'ipns-mailbox-key.json'),
        `${JSON.stringify({ ipnsName: helperAMb.ipnsName, publicKeyJwk: helperAMb.publicKeyJwk, privateKeyJwk: helperAMb.privateKeyJwk }, null, 2)}\n`,
      );
      writeFileSync(join(dataDir, 'helper-authorization.json'), `${JSON.stringify(authzA, null, 2)}\n`);

      // Seed threads T (epoch 3), U (epoch 1), and human-only channel on Helper A's MCP disk
      const writeThr = (id: string, mlsEpoch: number, participants: Array<{ prismId: string; kind: 'human' | 'agent'; label: string; ownerPrismId?: string }>) =>
        writeFileSync(
          join(dataDir, 'threads', `${id}.json`),
          `${JSON.stringify({
            schema: 'verdant/universal-thread/1',
            id,
            title: id,
            cardinality: 'dyadic',
            mlsEpoch,
            participants,
            createdAt: nowIso,
            updatedAt: nowIso,
          }, null, 2)}\n`,
        );
      writeThr('thr-t', 3, [
        { prismId: humanB.prismId, kind: 'human', label: 'Human B' },
        { prismId: helperA.prismId, kind: 'agent', label: 'Helper A', ownerPrismId: ownerA.prismId },
      ]);
      writeThr('thr-u', 1, [
        { prismId: humanB.prismId, kind: 'human', label: 'Human B' },
        { prismId: helperA.prismId, kind: 'agent', label: 'Helper A', ownerPrismId: ownerA.prismId },
      ]);
      writeThr('thr-human-only', 1, [
        { prismId: ownerA.prismId, kind: 'human', label: 'Owner A' },
        { prismId: humanB.prismId, kind: 'human', label: 'Human B' },
      ]);

      // Publish scope: 'thread' (thr-t, notAfterEpoch: 4) on Owner A's IPNS mailbox and sync Helper A
      const ownerMailbox = new VerdantIpnsMailboxClient({
        routingUrl: 'https://routing.test',
        fetchImpl: sharedFetch,
        initialState: { schema: 'verdant/ipns-mailbox-state/1', keypair: ownerAMb, sequence: 0 },
      });
      await ownerMailbox.ensureMailboxState();
      await ownerMailbox.publishEnvelope(ownerA, {
        destinationKeyId: humanB.prismId,
        payloadKind: 'catalog-pin',
        payload: {
          relayPayload: {
            type: HELPER_CONTACT_GRANT_SCHEMA,
            helperContactGrant: threadGrantT,
          },
        },
      });
      await runtime.syncFromPublicIpnsMailboxes();

      // Positive send in T (epoch 3 <= 4)
      const mcpSendT = await runtime.callTool('verdant_thread_send', {
        threadId: 'thr-t',
        kind: 'message',
        body: 'Allowed in covered thread T.',
      });
      assert.equal(mcpSendT.isError, false, mcpSendT.content[0].text);

      // Refusal in second thread U
      const mcpSendU = await runtime.callTool('verdant_thread_send', {
        threadId: 'thr-u',
        kind: 'message',
        body: 'Must be refused in second thread U.',
      });
      assert.equal(mcpSendU.isError, true);
      assert.match(mcpSendU.content[0].text, /ERR_HELPER_FOREIGN_HUMAN_CONTEXT/);

      // Refusal to open new DM thread with Human B under thread-only grant
      const mcpDmCreate = await runtime.callTool('verdant_thread_create', {
        title: 'Unauthorized DM',
        cardinality: 'dyadic',
        participants: [
          { prismId: humanB.prismId, kind: 'human', label: 'Human B' },
          { prismId: helperA.prismId, kind: 'agent', label: 'Helper A' },
        ],
      });
      assert.equal(mcpDmCreate.isError, true);
      assert.match(mcpDmCreate.content[0].text, /ERR_HELPER_FOREIGN_HUMAN_CONTEXT/);

      // Refusal to create unparented helper2helper sidecar (both explicit subthreadKind and unparented cross-owner M2M)
      const mcpUnparentedH2h = await runtime.callTool('verdant_thread_create', {
        title: 'Unparented Helper2Helper',
        cardinality: 'dyadic',
        subthreadKind: 'helper2helper',
        participants: [
          { prismId: helperA.prismId, kind: 'agent', label: 'Helper A', ownerPrismId: ownerA.prismId },
          { prismId: helperB.prismId, kind: 'agent', label: 'Helper B', ownerPrismId: humanB.prismId },
        ],
      });
      assert.equal(mcpUnparentedH2h.isError, true);
      assert.match(mcpUnparentedH2h.content[0].text, /ERR_HELPER2HELPER_REQUIRES_PARENT_THREAD/);

      const mcpUnparentedM2m = await runtime.callTool('verdant_thread_create', {
        title: 'Unparented Cross-Owner Helpers Only',
        cardinality: 'dyadic',
        participants: [
          { prismId: helperA.prismId, kind: 'agent', label: 'Helper A', ownerPrismId: ownerA.prismId },
          { prismId: helperB.prismId, kind: 'agent', label: 'Helper B', ownerPrismId: humanB.prismId },
        ],
      });
      assert.equal(mcpUnparentedM2m.isError, true);
      assert.match(mcpUnparentedM2m.content[0].text, /ERR_HELPER2HELPER_REQUIRES_PARENT_THREAD/);

      // Advance T's signed roster epoch to 5 (> notAfterEpoch=4) -> MCP refuses send!
      writeThr('thr-t', 5, [
        { prismId: humanB.prismId, kind: 'human', label: 'Human B' },
        { prismId: helperA.prismId, kind: 'agent', label: 'Helper A', ownerPrismId: ownerA.prismId },
      ]);
      const mcpSendTExpired = await runtime.callTool('verdant_thread_send', {
        threadId: 'thr-t',
        kind: 'message',
        body: 'Must fail after notAfterEpoch.',
      });
      assert.equal(mcpSendTExpired.isError, true);
      assert.match(mcpSendTExpired.content[0].text, /ERR_HELPER_GRANT_EPOCH_EXPIRED/);

      // Even after Owner A publishes a full contact grant, human-only channel STILL refuses!
      await ownerMailbox.publishEnvelope(ownerA, {
        destinationKeyId: humanB.prismId,
        payloadKind: 'catalog-pin',
        payload: {
          relayPayload: {
            type: HELPER_CONTACT_GRANT_SCHEMA,
            helperContactGrant: contactGrantB,
          },
        },
      });
      await runtime.syncFromPublicIpnsMailboxes();
      const mcpHumanOnly = await runtime.callTool('verdant_thread_send', {
        threadId: 'thr-human-only',
        kind: 'message',
        body: 'Contact grant must NOT authorize human-only channel post.',
      });
      assert.equal(mcpHumanOnly.isError, true);
      assert.match(mcpHumanOnly.content[0].text, /ERR_HELPER_HUMAN_ONLY_CHANNEL/);

      // And expired threadGrantT does NOT block the separate still-valid contactGrantB on thr-t (epoch 5)!
      const mcpSendTViaContact = await runtime.callTool('verdant_thread_send', {
        threadId: 'thr-t',
        kind: 'message',
        body: 'Still allowed via independent contact grant after thread grant epoch expiry.',
      });
      assert.equal(mcpSendTViaContact.isError, false, mcpSendTViaContact.content[0].text);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
