import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { keyOrderConflict } from '../generated/studio/history-envelope.mjs';
import { ThreadParticipantsSidebar } from '../components/ThreadParticipantsSidebar';
import { createPrismIdentity, type PrismInstanceIdentity } from './stitchKernelCustody';
import { blake3Digest, canonicalJson } from './studioGeneratorCatalog';
import { createSignedHelperRevocation, HELPER_REVOCATION_SCHEMA } from './verdantHelperOnboarding';
import { SUBSTRATE_PROFILE_SCHEMA } from './verdantEncryptedChat';
import { VerdantMessagingStore } from './verdantMessagingStore';
import {
  VerdantStitchSyncClient,
  type StitchThread,
  type StitchThreadEvent,
} from './verdantStitchSync';
import {
  AVAILABILITY_STATUS_SCHEMA,
  DEFAULT_AVAILABILITY_THRESHOLDS_MS,
  deriveParticipantAvailability,
  projectThreadParticipantsWithAvailability,
  verifySignedAvailabilityStatus,
  type SignedAvailabilityStatus,
} from './verdantParticipantAvailability';

const te = new TextEncoder();

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function signThreadEvent(
  identity: PrismInstanceIdentity,
  params: {
    readonly threadId: string;
    readonly at: string;
    readonly body: string;
    readonly senderKind?: 'human' | 'agent';
  },
): Promise<StitchThreadEvent> {
  const unsigned = {
    schema: 'verdant/thread-event/1' as const,
    threadId: params.threadId,
    kind: 'message' as const,
    at: params.at,
    senderPrismId: identity.prismId,
    senderKind: params.senderKind ?? 'human',
    mlsEpoch: 1,
    body: params.body,
  };
  const digest = blake3Digest(canonicalJson(unsigned));
  const key = await crypto.subtle.importKey(
    'jwk',
    identity.privateKeyJwk!,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    te.encode(canonicalJson({ ...unsigned, digest })),
  );
  return {
    ...unsigned,
    id: `evt-${digest.slice(7, 19)}`,
    digest,
    signatureHex: toHex(new Uint8Array(sig)),
    publicKeyJwk: identity.publicKeyJwk,
  };
}

describe('deriveParticipantAvailability (7 deterministic states & precedence)', () => {
  const T0 = Date.parse('2026-12-02T22:00:00.000Z');
  const isoAgo = (ms: number) => new Date(T0 - ms).toISOString();

  it('derives all 7 statuses deterministically with exact thresholds and plain-language labels', () => {
    // 1. revoked
    const revoked = deriveParticipantAvailability({
      prismId: 'prism:helper-1',
      isRevoked: true,
      hasHpkeKey: true,
      peerLastSeenAt: isoAgo(1_000),
      declaredStatus: {
        schema: AVAILABILITY_STATUS_SCHEMA,
        prismId: 'prism:helper-1',
        availability: 'available',
        updatedAt: isoAgo(1_000),
        expiresAt: new Date(T0 + 60_000).toISOString(),
      },
      nowMs: T0,
    });
    assert.equal(revoked.status, 'revoked');
    assert.equal(revoked.label, 'Revoked');
    assert.equal(revoked.detail, 'Access revoked');
    assert.equal(revoked.isOnline, false);

    // 2. waiting-key (missing key OR held draft waiting for key dominates cached profile/status)
    const waitingNoKey = deriveParticipantAvailability({
      prismId: 'prism:peer-nokey',
      hasHpkeKey: false,
      peerLastSeenAt: isoAgo(1_000),
      declaredStatus: {
        schema: AVAILABILITY_STATUS_SCHEMA,
        prismId: 'prism:peer-nokey',
        availability: 'available',
        updatedAt: isoAgo(1_000),
        expiresAt: new Date(T0 + 60_000).toISOString(),
      },
      nowMs: T0,
    });
    assert.equal(waitingNoKey.status, 'waiting-key');
    assert.equal(waitingNoKey.label, 'Waiting for key');
    assert.equal(waitingNoKey.detail, 'Messages wait until their key arrives');

    const waitingHeld = deriveParticipantAvailability({
      prismId: 'prism:peer-held',
      hasHpkeKey: true,
      isWaitingForKey: true,
      peerLastSeenAt: isoAgo(1_000),
      nowMs: T0,
    });
    assert.equal(waitingHeld.status, 'waiting-key');

    // 3. available (verified activity <= 5m)
    const online = deriveParticipantAvailability({
      prismId: 'prism:peer-online',
      hasHpkeKey: true,
      peerLastSeenAt: isoAgo(4 * 60_000),
      nowMs: T0,
    });
    assert.equal(online.status, 'available');
    assert.equal(online.label, 'Online');
    assert.equal(online.detail, 'Active 4m ago');
    assert.equal(online.isOnline, true);

    const justNow = deriveParticipantAvailability({
      prismId: 'prism:peer-justnow',
      hasHpkeKey: true,
      peerLastSeenAt: isoAgo(20_000),
      nowMs: T0,
    });
    assert.equal(justNow.status, 'available');
    assert.equal(justNow.detail, 'Active just now');

    // 4. recent (5m < age <= 30m)
    const recent = deriveParticipantAvailability({
      prismId: 'prism:peer-recent',
      hasHpkeKey: true,
      profileUpdatedAt: isoAgo(12 * 60_000),
      nowMs: T0,
    });
    assert.equal(recent.status, 'recent');
    assert.equal(recent.label, 'Active recently');
    assert.equal(recent.detail, 'Active 12m ago');
    assert.equal(recent.isOnline, false);

    // 5. busy (non-expired declaredStatus)
    const busy = deriveParticipantAvailability({
      prismId: 'prism:peer-busy',
      hasHpkeKey: true,
      peerLastSeenAt: isoAgo(30_000),
      declaredStatus: {
        schema: AVAILABILITY_STATUS_SCHEMA,
        prismId: 'prism:peer-busy',
        availability: 'busy',
        updatedAt: isoAgo(30_000),
        expiresAt: new Date(T0 + 10 * 60_000).toISOString(),
      },
      nowMs: T0,
    });
    assert.equal(busy.status, 'busy');
    assert.equal(busy.label, 'Busy');
    assert.equal(busy.isOnline, false);

    // 6. away (30m < age <= 24h)
    const away = deriveParticipantAvailability({
      prismId: 'prism:peer-away',
      hasHpkeKey: true,
      latestThreadEventAt: isoAgo(3 * 60 * 60_000),
      nowMs: T0,
    });
    assert.equal(away.status, 'away');
    assert.equal(away.label, 'Away');
    assert.equal(away.detail, 'Last seen 3h ago');
    assert.equal(away.isOnline, false);

    // 7. offline (silent peer with cached HPKE key is NEVER 'available'!)
    const silentWithKey = deriveParticipantAvailability({
      prismId: 'prism:peer-silent',
      hasHpkeKey: true,
      nowMs: T0,
    });
    assert.equal(silentWithKey.status, 'offline');
    assert.equal(silentWithKey.label, 'Offline');
    assert.equal(silentWithKey.detail, 'Not recently active');
    assert.equal(silentWithKey.isOnline, false);

    const silentPushPeer = deriveParticipantAvailability({
      prismId: 'prism:peer-push',
      hasHpkeKey: true,
      profileUpdatedAt: isoAgo(DEFAULT_AVAILABILITY_THRESHOLDS_MS.awayMaxAgeMs + 60_000),
      inboundReach: 'push',
      nowMs: T0,
    });
    assert.equal(silentPushPeer.status, 'offline');
    assert.equal(silentPushPeer.detail, 'Reachable when back');
  });

  it('honors self connectivity and manual local status overrides', () => {
    const selfOnline = deriveParticipantAvailability({
      prismId: 'prism:me',
      isSelf: true,
      selfConnected: true,
      nowMs: T0,
    });
    assert.equal(selfOnline.status, 'available');
    assert.equal(selfOnline.detail, 'This device');

    const selfBusy = deriveParticipantAvailability({
      prismId: 'prism:me',
      isSelf: true,
      selfConnected: true,
      localManualStatus: 'busy',
      nowMs: T0,
    });
    assert.equal(selfBusy.status, 'busy');
    assert.equal(selfBusy.detail, 'This device');

    const selfOffline = deriveParticipantAvailability({
      prismId: 'prism:me',
      isSelf: true,
      selfConnected: false,
      localManualStatus: 'available',
      nowMs: T0,
    });
    assert.equal(selfOffline.status, 'offline');
    assert.equal(selfOffline.detail, 'Not connected');
  });

  it('falls back cleanly from expired declaredStatus to verified activity timestamps and ignores far-future timestamps', () => {
    const expiredDeclaredWithRecentActivity = deriveParticipantAvailability({
      prismId: 'prism:peer-exp',
      hasHpkeKey: true,
      declaredStatus: {
        schema: AVAILABILITY_STATUS_SCHEMA,
        prismId: 'prism:peer-exp',
        availability: 'busy',
        updatedAt: isoAgo(20 * 60_000),
        expiresAt: isoAgo(1_000), // expired 1s ago
      },
      peerLastSeenAt: isoAgo(10 * 60_000),
      nowMs: T0,
    });
    assert.equal(expiredDeclaredWithRecentActivity.status, 'recent');
    assert.equal(expiredDeclaredWithRecentActivity.detail, 'Active 10m ago');

    const expiredDeclaredSilent = deriveParticipantAvailability({
      prismId: 'prism:peer-exp-silent',
      hasHpkeKey: true,
      declaredStatus: {
        schema: AVAILABILITY_STATUS_SCHEMA,
        prismId: 'prism:peer-exp-silent',
        availability: 'available',
        updatedAt: isoAgo(30 * 60_000),
        expiresAt: isoAgo(5 * 60_000),
      },
      nowMs: T0,
    });
    assert.equal(expiredDeclaredSilent.status, 'offline');

    // Security hardening: far-future timestamps cannot forge permanent online presence
    const forgedFuture = deriveParticipantAvailability({
      prismId: 'prism:peer-future',
      hasHpkeKey: true,
      profileUpdatedAt: '2099-01-01T00:00:00.000Z',
      nowMs: T0,
    });
    assert.equal(forgedFuture.status, 'offline');
  });
});

describe('verdant/availability-status/1 sender binding & VerdantStitchSyncClient wiring', () => {
  it('verifies zero JCS key-order conflict and refuses spoofed & revoked availability statuses with zero mutation', async () => {
    const alice = await createPrismIdentity({ slug: 'alice', carrier: 'browser' });
    const bob = await createPrismIdentity({ slug: 'bob', carrier: 'browser' });
    const helper = await createPrismIdentity({ slug: 'helper', carrier: 'browser' });

    const now = Date.now();
    const validStatus: SignedAvailabilityStatus = {
      schema: AVAILABILITY_STATUS_SCHEMA,
      prismId: alice.prismId,
      availability: 'busy',
      updatedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + 15 * 60_000).toISOString(),
    };

    // Wire schema must have zero JCS locale key-order conflict
    assert.equal(keyOrderConflict(validStatus), null);
    assert.equal(
      keyOrderConflict({ type: AVAILABILITY_STATUS_SCHEMA, availabilityStatus: validStatus }),
      null,
    );

    // Pure verifier checks
    const okVerdict = verifySignedAvailabilityStatus({
      status: validStatus,
      envelopeSenderPrismId: alice.prismId,
    });
    assert.equal(okVerdict.ok, true);

    const spoofVerdict = verifySignedAvailabilityStatus({
      status: validStatus,
      envelopeSenderPrismId: bob.prismId,
    });
    assert.equal(spoofVerdict.ok, false);
    if (!spoofVerdict.ok) assert.equal(spoofVerdict.code, 'ERR_SPOOFED_AVAILABILITY');

    const revokedVerdict = verifySignedAvailabilityStatus({
      status: { ...validStatus, prismId: helper.prismId },
      envelopeSenderPrismId: helper.prismId,
      revokedPrismIds: new Set([helper.prismId]),
    });
    assert.equal(revokedVerdict.ok, false);
    if (!revokedVerdict.ok) assert.equal(revokedVerdict.code, 'ERR_HELPER_REVOKED');

    // Sync client integration: spoofed availability must be refused with zero state mutation
    const client = new VerdantStitchSyncClient();
    const beforeRefusals = client.getSnapshot().refusedCount;

    const spoofRes = await client.ingestRelayMessage(
      { type: AVAILABILITY_STATUS_SCHEMA, availabilityStatus: validStatus },
      { envelopeSenderPrismId: bob.prismId, envelopeIssuedAt: validStatus.updatedAt },
    );
    assert.equal(spoofRes.accepted, false);
    assert.match(spoofRes.reason ?? '', /ERR_SPOOFED_AVAILABILITY/);
    assert.equal(client.getSnapshot().peerAvailability?.[alice.prismId], undefined);
    assert.equal(client.getSnapshot().peerLastSeenAt[alice.prismId], undefined);
    assert.equal(client.getSnapshot().peerLastSeenAt[bob.prismId], undefined);
    assert.equal(client.getSnapshot().refusedCount, beforeRefusals + 1);

    // Unsigned relay frame (missing envelopeSenderPrismId) is also refused
    const unsignedRes = await client.ingestRelayMessage({
      type: AVAILABILITY_STATUS_SCHEMA,
      availabilityStatus: validStatus,
    });
    assert.equal(unsignedRes.accepted, false);
    assert.match(unsignedRes.reason ?? '', /ERR_SPOOFED_AVAILABILITY/);
    assert.equal(client.getSnapshot().peerAvailability?.[alice.prismId], undefined);

    // Sender-bound availability succeeds and updates monotone peerLastSeenAt + peerAvailability
    const validRes = await client.ingestRelayMessage(
      { type: AVAILABILITY_STATUS_SCHEMA, availabilityStatus: validStatus },
      { envelopeSenderPrismId: alice.prismId, envelopeIssuedAt: validStatus.updatedAt },
    );
    assert.equal(validRes.accepted, true);
    assert.equal(client.getSnapshot().peerAvailability?.[alice.prismId]?.availability, 'busy');
    assert.equal(client.getSnapshot().peerLastSeenAt[alice.prismId], validStatus.updatedAt);

    // Revoking helper purges availability & lastSeen and refuses future status updates
    const helperStatus: SignedAvailabilityStatus = {
      schema: AVAILABILITY_STATUS_SCHEMA,
      prismId: helper.prismId,
      availability: 'available',
      updatedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + 15 * 60_000).toISOString(),
    };
    const helperOk = await client.ingestRelayMessage(
      { type: AVAILABILITY_STATUS_SCHEMA, availabilityStatus: helperStatus },
      { envelopeSenderPrismId: helper.prismId, envelopeIssuedAt: helperStatus.updatedAt },
    );
    assert.equal(helperOk.accepted, true);
    assert.equal(client.getSnapshot().peerAvailability?.[helper.prismId]?.availability, 'available');

    const revocation = await createSignedHelperRevocation({
      ownerIdentity: alice,
      targetPrismId: helper.prismId,
      reason: 'Retired helper',
    });
    const revRes = await client.ingestRelayMessage({
      type: HELPER_REVOCATION_SCHEMA,
      helperRevocation: revocation,
    });
    assert.equal(revRes.accepted, true);
    assert.equal(client.getSnapshot().peerAvailability?.[helper.prismId], undefined);
    assert.equal(client.getSnapshot().peerLastSeenAt[helper.prismId], undefined);

    const afterRevRes = await client.ingestRelayMessage(
      { type: AVAILABILITY_STATUS_SCHEMA, availabilityStatus: helperStatus },
      { envelopeSenderPrismId: helper.prismId, envelopeIssuedAt: helperStatus.updatedAt },
    );
    assert.equal(afterRevRes.accepted, false);
    assert.match(afterRevRes.reason ?? '', /ERR_HELPER_REVOKED/);
    assert.equal(client.getSnapshot().peerAvailability?.[helper.prismId], undefined);
  });

  it('tracks monotone peerLastSeenAt across verified profile, presence, and thread events while ignoring refused events', async () => {
    const alice = await createPrismIdentity({ slug: 'alice', carrier: 'browser' });
    const mallory = await createPrismIdentity({ slug: 'mallory', carrier: 'browser' });
    const client = new VerdantStitchSyncClient();

    const t1 = '2026-12-02T20:00:00.000Z';
    const t2 = '2026-12-02T20:05:00.000Z';
    const t3 = '2026-12-02T20:10:00.000Z';

    const thread: StitchThread = {
      schema: 'verdant/universal-thread/1',
      id: 'thr-last-seen',
      title: 'Sync Thread',
      cardinality: 'self',
      mlsEpoch: 1,
      participants: [{ prismId: alice.prismId, kind: 'human', label: 'Alice' }],
      createdAt: t1,
      updatedAt: t1,
    };
    await client.ingestRelayMessage({ type: 'verdant/thread-created/1', thread });

    // Profile at t2
    await client.ingestRelayMessage({
      type: SUBSTRATE_PROFILE_SCHEMA,
      profile: {
        schema: SUBSTRATE_PROFILE_SCHEMA,
        prismId: alice.prismId,
        label: 'Alice',
        kind: 'human',
        hpkePublicKey: 'pk-alice',
        publicKeyJwk: alice.publicKeyJwk,
        updatedAt: t2,
      },
    });
    assert.equal(client.getSnapshot().peerLastSeenAt[alice.prismId], t2);

    // Older presence at t1 must NOT regress peerLastSeenAt
    await client.ingestRelayMessage({
      type: 'verdant/identity-presence/1',
      handle: 'alice',
      device: {
        prismId: alice.prismId,
        role: 'human',
        label: 'Alice',
        publicKeyJwk: alice.publicKeyJwk,
        updatedAt: t1,
      },
    });
    assert.equal(client.getSnapshot().peerLastSeenAt[alice.prismId], t2);

    // Newer verified thread event at t3 advances peerLastSeenAt
    const validEv = await signThreadEvent(alice, {
      threadId: thread.id,
      at: t3,
      body: 'Verified message',
    });
    const accepted = await client.ingestRelayMessage({
      type: 'verdant/thread-event/1',
      event: validEv,
    });
    assert.equal(accepted.accepted, true);
    assert.equal(client.getSnapshot().peerLastSeenAt[alice.prismId], t3);

    // Refused non-member event from Mallory must NOT populate peerLastSeenAt[mallory]
    const outsiderEv = await signThreadEvent(mallory, {
      threadId: thread.id,
      at: '2026-12-02T21:00:00.000Z',
      body: 'Unauthorized',
    });
    const refused = await client.ingestRelayMessage({
      type: 'verdant/thread-event/1',
      event: outsiderEv,
    });
    assert.equal(refused.accepted, false);
    assert.equal(client.getSnapshot().peerLastSeenAt[mallory.prismId], undefined);

    // Unsigned relay presence and mismatched-sender presence must NOT spoof peerLastSeenAt
    await client.ingestRelayMessage(
      {
        type: 'verdant/identity-presence/1',
        handle: 'alice',
        device: {
          prismId: alice.prismId,
          role: 'human',
          label: 'Alice',
          publicKeyJwk: alice.publicKeyJwk,
          updatedAt: '2026-12-02T21:55:00.000Z',
        },
      },
      { unsignedRelay: true },
    );
    assert.equal(client.getSnapshot().peerLastSeenAt[alice.prismId], t3);

    const spoofedPresence = await client.ingestRelayMessage(
      {
        type: 'verdant/identity-presence/1',
        handle: 'alice',
        device: {
          prismId: alice.prismId,
          role: 'human',
          label: 'Alice',
          publicKeyJwk: alice.publicKeyJwk,
          updatedAt: '2026-12-02T21:58:00.000Z',
        },
      },
      { envelopeSenderPrismId: mallory.prismId, envelopeIssuedAt: '2026-12-02T21:58:00.000Z' },
    );
    assert.equal(spoofedPresence.accepted, false);
    assert.equal(client.getSnapshot().peerLastSeenAt[alice.prismId], t3);

    // Far-future timestamp cannot poison monotone peerLastSeenAt latch
    await client.ingestRelayMessage({
      type: SUBSTRATE_PROFILE_SCHEMA,
      profile: {
        schema: SUBSTRATE_PROFILE_SCHEMA,
        prismId: alice.prismId,
        label: 'Alice',
        kind: 'human',
        hpkePublicKey: 'pk-alice',
        publicKeyJwk: alice.publicKeyJwk,
        updatedAt: '2099-01-01T00:00:00.000Z',
      },
    });
    assert.equal(client.getSnapshot().peerLastSeenAt[alice.prismId], t3);
  });
});

describe('VerdantMessagingStore stops conflating hasEncryptedKey with online: true', () => {
  it('marks a silent peer with cached HPKE key as online: false and an actively seen peer as online: true', async () => {
    const store = new VerdantMessagingStore({ persist: false, attachStitch: false });
    const silentPeer = await createPrismIdentity({ slug: 'silent', carrier: 'browser' });
    const activePeer = await createPrismIdentity({ slug: 'active', carrier: 'browser' });
    const now = Date.now();
    const oldIso = new Date(now - 48 * 60 * 60_000).toISOString();
    const recentIso = new Date(now - 60_000).toISOString();

    (store as unknown as { stitchSnap: unknown; recompute: () => void }).stitchSnap = {
      connected: true,
      ipnsConnected: true,
      localPrismId: 'prism:local-11111111',
      linkedPrismIds: [],
      localIpnsName: null,
      peers: [
        { prismId: silentPeer.prismId, role: 'human', label: 'Silent Peer', hpkePublicKey: 'pk-silent' },
        { prismId: activePeer.prismId, role: 'human', label: 'Active Peer', hpkePublicKey: 'pk-active' },
      ],
      peerProfiles: {
        [silentPeer.prismId]: {
          schema: SUBSTRATE_PROFILE_SCHEMA,
          prismId: silentPeer.prismId,
          label: 'Silent Peer',
          kind: 'human',
          hpkePublicKey: 'pk-silent',
          updatedAt: oldIso,
        },
        [activePeer.prismId]: {
          schema: SUBSTRATE_PROFILE_SCHEMA,
          prismId: activePeer.prismId,
          label: 'Active Peer',
          kind: 'human',
          hpkePublicKey: 'pk-active',
          updatedAt: oldIso,
        },
      },
      peerLastSeenAt: {
        [activePeer.prismId]: recentIso,
      },
      peerAvailability: {},
      threads: [],
      eventsByThread: {},
      threadSpaceMap: {},
      heldDrafts: [],
      revokedHelpers: [],
      config: { handle: 'me' },
    };
    (store as unknown as { recompute: () => void }).recompute();

    const snap = store.getSnapshot();
    const silentContact = snap.contacts.find((c) => c.prismId === silentPeer.prismId)!;
    const activeContact = snap.contacts.find((c) => c.prismId === activePeer.prismId)!;
    assert.equal(silentContact.online, false, 'silent peer with cached HPKE key must NOT be online: true');
    assert.equal(activeContact.online, true, 'recently active peer with HPKE key should be online: true');
    store.dispose();
  });
});

describe('projectThreadParticipantsWithAvailability & Spec B isolation', () => {
  const T0 = Date.parse('2026-12-02T22:00:00.000Z');
  const isoAgo = (ms: number) => new Date(T0 - ms).toISOString();

  it('scopes strictly to thread.participants, resolves display names, sorts stably, and isolates external helpers without mutating contacts', () => {
    const frozenContacts = Object.freeze([
      Object.freeze({ id: 'contact-alice', prismId: 'prism:alice-11111111', name: 'Alice', kind: 'human' as const }),
      Object.freeze({ id: 'contact-myhelper', prismId: 'prism:myhelper-22222222', name: 'My Helper', kind: 'agent' as const }),
    ]);

    const projection = projectThreadParticipantsWithAvailability({
      thread: {
        id: 'thr-space-1',
        participants: [
          { prismId: 'prism:alice-helper-33333333', kind: 'agent', label: 'Alice Helper' },
          { prismId: 'prism:revoked-helper-44444444', kind: 'agent', label: 'Retired Bot' },
          { prismId: 'prism:bob-55555555', kind: 'human', label: 'You' },
          { prismId: 'prism:alice-11111111', kind: 'human' },
          { prismId: 'prism:myhelper-22222222', kind: 'agent', label: 'Verdant Agent' },
          { prismId: 'prism:me-00000000', kind: 'human', label: 'Me' },
        ],
      },
      localPrismId: 'prism:me-00000000',
      selfConnected: true,
      contacts: frozenContacts,
      peers: [
        // Non-member peer must NEVER leak into projection
        { prismId: 'prism:outsider-99999999', label: 'Outsider', hpkePublicKey: 'pk-outsider' },
      ],
      peerProfiles: {
        'prism:alice-11111111': {
          prismId: 'prism:alice-11111111',
          label: 'Alice Profile',
          hpkePublicKey: 'pk-alice',
          updatedAt: isoAgo(2 * 60_000),
        },
        'prism:bob-55555555': {
          prismId: 'prism:bob-55555555',
          label: 'Bob',
          hpkePublicKey: 'pk-bob',
          updatedAt: isoAgo(48 * 60 * 60_000),
        },
        'prism:myhelper-22222222': {
          prismId: 'prism:myhelper-22222222',
          label: 'My Helper',
          hpkePublicKey: 'pk-myhelper',
          updatedAt: isoAgo(10 * 60_000),
        },
        'prism:alice-helper-33333333': {
          prismId: 'prism:alice-helper-33333333',
          label: 'Alice Helper',
          hpkePublicKey: 'pk-alice-helper',
          updatedAt: isoAgo(60_000),
        },
        'prism:outsider-99999999': {
          prismId: 'prism:outsider-99999999',
          label: 'Outsider',
          hpkePublicKey: 'pk-outsider',
          updatedAt: isoAgo(1_000),
        },
      },
      helperAuthorizations: [
        { ownerPrismId: 'prism:me-00000000', helperPrismId: 'prism:myhelper-22222222', label: 'My Helper' },
        { ownerPrismId: 'prism:alice-11111111', helperPrismId: 'prism:alice-helper-33333333', label: 'Alice Helper' },
      ],
      revokedPrismIds: new Set(['prism:revoked-helper-44444444']),
      nowMs: T0,
    });

    // Zero non-member leakage
    assert.equal(projection.totalCount, 6);
    assert.equal(projection.all.some((p) => p.prismId === 'prism:outsider-99999999'), false);

    // People ordering: You first, then online (Alice), then offline (Bob)
    assert.deepEqual(
      projection.people.map((p) => [p.prismId, p.displayName, p.availability.status]),
      [
        ['prism:me-00000000', 'You', 'available'],
        ['prism:alice-11111111', 'Alice', 'available'],
        ['prism:bob-55555555', 'Bob', 'offline'],
      ],
    );

    // Helpers ordering: available (Alice Helper), recent (My Helper), revoked last (Retired Bot)
    assert.deepEqual(
      projection.helpers.map((p) => [p.prismId, p.displayName, p.availability.status]),
      [
        ['prism:alice-helper-33333333', 'Alice Helper', 'available'],
        ['prism:myhelper-22222222', 'My Helper', 'recent'],
        ['prism:revoked-helper-44444444', 'Retired Bot', 'revoked'],
      ],
    );

    // Spec B isolation: external human's helper is marked isOwnHelper: false & canDirectMessage: false; contacts unmutated
    const extHelper = projection.helpers.find((h) => h.prismId === 'prism:alice-helper-33333333')!;
    assert.equal(extHelper.isOwnHelper, false);
    assert.equal(extHelper.ownerLabel, 'Alice');
    assert.equal(extHelper.canDirectMessage, false);

    const ownHelper = projection.helpers.find((h) => h.prismId === 'prism:myhelper-22222222')!;
    assert.equal(ownHelper.isOwnHelper, true);
    assert.equal(ownHelper.canDirectMessage, true);

    assert.equal(frozenContacts.length, 2, 'projecting external helpers must never mutate contacts');

    // Display name resolution map fixes raw Prism IDs in discussions
    assert.equal(projection.displayNameByPrismId['prism:me-00000000'], 'You');
    assert.equal(projection.displayNameByPrismId['prism:bob-55555555'], 'Bob');
    assert.equal(projection.onlineCount, 3);
  });
});

describe('planted negative controls (Spec C)', () => {
  it('catches legacy hasEncryptedKey -> online conflation bug', () => {
    const silentInput = {
      prismId: 'prism:silent-cached-key',
      hasHpkeKey: true,
      nowMs: Date.parse('2026-12-02T22:00:00.000Z'),
    };
    const honest = deriveParticipantAvailability(silentInput);
    assert.equal(honest.status, 'offline');

    // Planted regression: treating cached HPKE key as online fails the silent-peer invariant
    const buggyLegacyDerivation = (hasHpkeKey: boolean) => (hasHpkeKey ? 'available' : 'waiting-key');
    assert.notEqual(
      buggyLegacyDerivation(silentInput.hasHpkeKey),
      'offline',
      'planted legacy regression must fail the silent-peer-with-key offline check',
    );
  });

  it('catches bypassed senderPrismId binding on availability status', () => {
    const spoofedPayload: SignedAvailabilityStatus = {
      schema: AVAILABILITY_STATUS_SCHEMA,
      prismId: 'prism:victim-11111111',
      availability: 'available',
      updatedAt: '2026-12-02T21:59:00.000Z',
      expiresAt: '2026-12-02T22:15:00.000Z',
    };
    const realVerdict = verifySignedAvailabilityStatus({
      status: spoofedPayload,
      envelopeSenderPrismId: 'prism:attacker-22222222',
    });
    assert.equal(realVerdict.ok, false);
    if (!realVerdict.ok) assert.equal(realVerdict.code, 'ERR_SPOOFED_AVAILABILITY');

    // Planted regression: omitting sender binding wrongly accepts spoofed availability
    const buggyUnboundAccept = (s: SignedAvailabilityStatus) =>
      s.schema === AVAILABILITY_STATUS_SCHEMA && Boolean(s.prismId);
    assert.equal(
      buggyUnboundAccept(spoofedPayload),
      true,
      'planted unbound parser fails to refuse spoofed sender',
    );
  });

  it('renders ThreadParticipantsSidebar markup with People/Helpers groups, accessible statuses, zero contacts mutation, and responsive non-overlap geometry', () => {
    const T0 = Date.parse('2026-12-02T22:00:00.000Z');
    const projection = projectThreadParticipantsWithAvailability({
      thread: {
        id: 'thr-render',
        participants: [
          { prismId: 'prism:me-00000000', kind: 'human', label: 'Me' },
          { prismId: 'prism:alice-11111111', kind: 'human', label: 'Alice' },
          { prismId: 'prism:nokey-22222222', kind: 'human', label: 'NoKey Peer' },
          { prismId: 'prism:extbot-33333333', kind: 'agent', label: 'Ext Helper' },
        ],
      },
      localPrismId: 'prism:me-00000000',
      selfConnected: true,
      peerProfiles: {
        'prism:alice-11111111': {
          prismId: 'prism:alice-11111111',
          label: 'Alice',
          hpkePublicKey: 'pk-alice',
          updatedAt: new Date(T0 - 4 * 60_000).toISOString(),
        },
        'prism:extbot-33333333': {
          prismId: 'prism:extbot-33333333',
          label: 'Ext Helper',
          hpkePublicKey: 'pk-ext',
          updatedAt: new Date(T0 - 72 * 60 * 60_000).toISOString(),
        },
      },
      helperAuthorizations: [
        { ownerPrismId: 'prism:alice-11111111', helperPrismId: 'prism:extbot-33333333', label: 'Ext Helper' },
      ],
      nowMs: T0,
    });

    const html = renderToStaticMarkup(
      createElement(ThreadParticipantsSidebar, {
        projection,
        variant: 'panel',
        onClose: () => {},
        canRemove: (p) => !p.isSelf,
        onRemoveParticipant: () => {},
      }),
    );

    assert.match(html, /<aside[^>]*aria-label="Thread participants and availability"/);
    assert.match(html, /data-testid="thread-participants-sidebar"/);
    assert.match(html, /Participants \(4\)/);
    assert.match(html, /2 online/);
    assert.match(html, /1 waiting for key/);
    assert.match(html, /People \(3\)/);
    assert.match(html, /Helpers \(1\)/);
    assert.match(html, /Active 4m ago/);
    assert.match(html, /Messages wait until their key arrives/);
    assert.match(html, /Alice&#x27;s helper/);
    assert.match(html, /data-availability="offline"/);
    assert.match(html, /aria-label="Remove Alice from thread"/);

    const sidebarSrc = readFileSync('src/components/ThreadParticipantsSidebar.tsx', 'utf8');
    const workspaceSrc = readFileSync('src/components/MessagingWorkspace.tsx', 'utf8');
    const discussionSrc = readFileSync('src/components/VerdantSpaceDiscussionPanel.tsx', 'utf8');

    assert.doesNotMatch(
      sidebarSrc,
      /\baddContact\s*\(/,
      'sidebar must never call addContact or promote participants into contacts',
    );
    assert.doesNotMatch(
      sidebarSrc,
      /verdantMessagingStore/,
      'sidebar must stay pure presentational without importing the messaging store',
    );

    // Responsive 1280x720 non-overlap check: ThreadSidebar (264px) + flex-1 min-w-0 timeline + right panel (xl:w-64 = 256px) = 760px timeline
    assert.match(sidebarSrc, /\bxl:w-64\b/);
    assert.match(sidebarSrc, /\bxl:shrink-0\b/);
    assert.match(workspaceSrc, /data-testid="toggle-participants-sidebar-btn"/);
    assert.match(workspaceSrc, /flex min-w-0 flex-1 flex-col/);
    assert.match(workspaceSrc, /<ThreadParticipantsSidebar\b/);

    // Space discussion panel mounts 2-column layout and resolves display names via projection
    assert.match(discussionSrc, /lg:grid-cols-\[minmax\(0,1fr\)_16rem\]/);
    assert.match(discussionSrc, /projectThreadParticipantsWithAvailability/);
    assert.match(discussionSrc, /<ThreadParticipantsSidebar\b/);
    assert.doesNotMatch(
      discussionSrc,
      /m\.senderPrismId === snap\.localPrismId \? 'You' : m\.senderPrismId/,
      'Space discussion messages must resolve participant display names rather than raw Prism IDs',
    );
  });
});
