import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { createPrismIdentity, type PrismInstanceIdentity } from './stitchKernelCustody';
import { blake3Digest, canonicalJson } from './studioGeneratorCatalog';
import {
  VerdantStitchSyncClient,
  detectThreadEpochDrift,
  threadRecordRefusal,
  verifyStitchThreadEvent,
  type StitchThread,
  type StitchThreadEvent,
} from './verdantStitchSync';

const te = new TextEncoder();

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function signTestEvent(
  identity: PrismInstanceIdentity,
  params: {
    readonly threadId: string;
    readonly body: string;
    readonly senderPrismId?: string;
    readonly senderKind?: 'human' | 'agent';
    readonly mlsEpoch?: number;
  },
): Promise<StitchThreadEvent> {
  const unsigned = {
    schema: 'verdant/thread-event/1' as const,
    threadId: params.threadId,
    kind: 'message' as const,
    at: new Date().toISOString(),
    senderPrismId: params.senderPrismId ?? identity.prismId,
    senderKind: params.senderKind ?? 'human',
    mlsEpoch: params.mlsEpoch ?? 1,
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

describe('VerdantStitchSyncClient cryptographic & membership verification', () => {
  it('accepts validly signed member events and explicitly refuses tampered, forged, spoofed-key, and non-member events', async () => {
    const alice = await createPrismIdentity({ slug: 'alice', carrier: 'browser' });
    const claude = await createPrismIdentity({ slug: 'claude', carrier: 'browser' });
    const mallory = await createPrismIdentity({ slug: 'mallory', carrier: 'browser' });

    const client = new VerdantStitchSyncClient();

    // Register presence to pin Alice's P-256 key
    await client.ingestRelayMessage({
      type: 'verdant/identity-presence/1',
      handle: 'alice',
      device: {
        prismId: alice.prismId,
        role: 'human',
        label: 'Alice',
        publicKeyJwk: alice.publicKeyJwk,
      },
    });

    const thread: StitchThread = {
      schema: 'verdant/universal-thread/1',
      id: 'thr-security-test',
      title: 'Security Audit Thread',
      cardinality: 'dyadic',
      mlsEpoch: 1,
      participants: [
        { prismId: alice.prismId, kind: 'human', label: 'Alice' },
        { prismId: claude.prismId, kind: 'agent', label: 'Claude' },
      ],
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    await client.ingestRelayMessage({ type: 'verdant/thread-created/1', thread });

    // 1. Valid signed event from Alice -> ACCEPTED
    const validEv = await signTestEvent(alice, {
      threadId: thread.id,
      body: 'Legitimate signed message',
    });
    const resValid = await client.ingestRelayMessage({
      type: 'verdant/thread-event/1',
      event: validEv,
    });
    assert.equal(resValid.accepted, true);
    assert.equal(client.getSnapshot().eventsByThread[thread.id]?.length, 1);

    // 2. Tampered body (BLAKE3 digest mismatch) -> REFUSED
    const tampered: StitchThreadEvent = { ...validEv, body: 'Tampered body!' };
    const resTampered = await client.ingestRelayMessage({
      type: 'verdant/thread-event/1',
      event: tampered,
    });
    assert.equal(resTampered.accepted, false);
    assert.match(resTampered.reason ?? '', /digest mismatch/i);

    // 3. Forged / corrupted ECDSA P-256 signature -> REFUSED
    const forgedSig: StitchThreadEvent = {
      ...validEv,
      signatureHex: 'ff'.repeat(64),
    };
    const resForged = await client.ingestRelayMessage({
      type: 'verdant/thread-event/1',
      event: forgedSig,
    });
    assert.equal(resForged.accepted, false);
    assert.match(resForged.reason ?? '', /invalid ECDSA P-256 signature/i);

    // 4. Key impersonation: Mallory signs validly with HER key while claiming Alice's pinned prismId -> REFUSED
    const impersonated = await signTestEvent(mallory, {
      threadId: thread.id,
      senderPrismId: alice.prismId,
      body: 'Pretending to be Alice',
    });
    const resImpersonated = await client.ingestRelayMessage({
      type: 'verdant/thread-event/1',
      event: impersonated,
    });
    assert.equal(resImpersonated.accepted, false);
    assert.match(resImpersonated.reason ?? '', /public key mismatch/i);

    // 5. Non-member: Mallory signs validly as herself, but she is NOT in thread.participants -> REFUSED
    const outsider = await signTestEvent(mallory, {
      threadId: thread.id,
      body: 'Uninvited outsider message',
    });
    const resOutsider = await client.ingestRelayMessage({
      type: 'verdant/thread-event/1',
      event: outsider,
    });
    assert.equal(resOutsider.accepted, false);
    assert.match(resOutsider.reason ?? '', /not a member/i);

    // Still only the 1 legitimate message in the thread, and all 4 attacks recorded in refusedCount!
    assert.equal(client.getSnapshot().eventsByThread[thread.id]?.length, 1);
    assert.equal(client.getSnapshot().refusedCount, 4);

    // 6. Membership upgrade (epoch 2): adding Mallory allows her validly signed message; removing revokes it
    await client.ingestRelayMessage({
      type: 'verdant/thread-updated/1',
      thread: {
        ...thread,
        cardinality: 'multi-party',
        mlsEpoch: 2,
        participants: [
          ...thread.participants,
          { prismId: mallory.prismId, kind: 'human', label: 'Mallory' },
        ],
        updatedAt: new Date(Date.now() + 1000).toISOString(),
      },
    });
    const invitedEv = await signTestEvent(mallory, {
      threadId: thread.id,
      mlsEpoch: 2,
      body: 'Now an invited member',
    });
    const resInvited = await client.ingestRelayMessage({
      type: 'verdant/thread-event/1',
      event: invitedEv,
    });
    assert.equal(resInvited.accepted, true);
    assert.equal(client.getSnapshot().eventsByThread[thread.id]?.length, 2);
  });
});

describe('VerdantStitchSyncClient live updates', () => {
  it('reopening the relay event stream never stops the IPNS mailbox poll', async () => {
    const g = globalThis as Record<string, unknown>;
    const saved = { window: g.window, EventSource: g.EventSource, fetch: g.fetch };
    g.window = { location: { hash: '' }, addEventListener: () => {} };
    g.EventSource = class {
      static CLOSED = 2;
      readyState = 0;
      addEventListener(): void {}
      close(): void {}
    };
    g.fetch = async () => new Response('offline', { status: 503 });
    const client = new VerdantStitchSyncClient();
    try {
      const c = client as unknown as {
        startIpnsPolling(): void;
        openEventStream(cfg: unknown, id: unknown, full: boolean): void;
      };
      c.startIpnsPolling();
      assert.equal(client.isIpnsPolling(), true);
      c.openEventStream({ relayUrl: 'https://relay.invalid', syncTopic: 't' }, {}, true);
      assert.equal(client.isIpnsPolling(), true);
      client.disconnect();
      assert.equal(client.isIpnsPolling(), false);
    } finally {
      client.disconnect();
      g.window = saved.window;
      g.EventSource = saved.EventSource;
      g.fetch = saved.fetch;
    }
  });

  it('a member without a key never holds a message: it goes sealed to held keys now and to the rest later', async () => {
    const client = new VerdantStitchSyncClient();
    const published: Array<{ payloadKind: string; payload: unknown }> = [];
    const kp = async () => {
      const k = (await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits'])) as CryptoKeyPair;
      return Buffer.from(await crypto.subtle.exportKey('raw', k.publicKey)).toString('base64url');
    };
    const c = client as unknown as {
      bootedRoot: unknown;
      ipnsMailbox: unknown;
      threadsMap: Map<string, unknown>;
      peerProfilesMap: Map<string, unknown>;
      publishToTransports(cfg: unknown, id: unknown, payload: unknown): Promise<{ ok: boolean; error?: string }>;
      retryHeldThreadPayloads(): Promise<void>;
    };
    c.bootedRoot = { keys: { hpke: { x: await kp() } } };
    c.ipnsMailbox = {
      publishEnvelope: async (_id: unknown, env: { payloadKind: string; payload: unknown }) => {
        published.push(env);
      },
    };
    c.threadsMap.set('thr-held', {
      id: 'thr-held',
      participants: [{ prismId: 'prism:me' }, { prismId: 'prism:peer' }],
    });
    const payload = { type: 'verdant/thread-event/1', event: { threadId: 'thr-held', body: 'private words' } };

    // No profile for prism:peer: the message still goes out now, sealed, and never in the clear.
    const res = await c.publishToTransports(null, { prismId: 'prism:me' }, payload);
    assert.equal(res.ok, true);
    assert.equal(published.length, 1);
    assert.equal(published[0]!.payloadKind, 'mls-ciphertext');
    assert.doesNotMatch(JSON.stringify(published[0]!.payload), /private words/);
    const pending = client.getSnapshot().heldDrafts;
    assert.equal(pending.length, 1);
    assert.equal(pending[0]!.sentToOthers, true);
    assert.deepEqual(pending[0]!.waitingFor, ['prism:peer']);

    // Retrying without the key sends nothing more.
    await c.retryHeldThreadPayloads();
    assert.equal(published.length, 1);

    // The key arrives: it goes out again sealed to the whole frozen audience, and the wait ends.
    c.peerProfilesMap.set('prism:peer', { prismId: 'prism:peer', hpkePublicKey: await kp() });
    await c.retryHeldThreadPayloads();
    assert.equal(published.length, 2);
    assert.equal(published[1]!.payloadKind, 'mls-ciphertext');
    assert.doesNotMatch(JSON.stringify(published[1]!.payload), /private words/);
    assert.equal(client.getSnapshot().heldDrafts.length, 0);

    // The audience is frozen: a roster change moves a pending delivery to review, never to new members.
    c.threadsMap.set('thr-held', {
      id: 'thr-held',
      participants: [{ prismId: 'prism:me' }, { prismId: 'prism:peer' }, { prismId: 'prism:retired' }],
    });
    await c.publishToTransports(null, { prismId: 'prism:me' }, { type: 'verdant/thread-event/1', event: { threadId: 'thr-held', body: 'second' } });
    assert.equal(published.length, 3, 'sent at once to everyone with a key');
    assert.deepEqual(client.getSnapshot().heldDrafts[0]!.waitingFor, ['prism:retired']);
    c.threadsMap.set('thr-held', {
      id: 'thr-held',
      participants: [{ prismId: 'prism:me' }, { prismId: 'prism:peer' }, { prismId: 'prism:newcomer' }],
    });
    c.peerProfilesMap.set('prism:newcomer', { prismId: 'prism:newcomer', hpkePublicKey: await kp() });
    await c.retryHeldThreadPayloads();
    assert.equal(published.length, 3, 'not sent to a roster it was not written for');
    const held = client.getSnapshot().heldDrafts[0]!;
    assert.equal(held.needsReview, true);
    assert.equal(client.cancelHeldDraft(held.heldId), true);
    assert.equal(client.getSnapshot().heldDrafts.length, 0);

  });

  it('accepts a thread record only from a member, and an update only from a member of the held record', () => {
    const held = { id: 'thr-x', participants: [{ prismId: 'prism:a' }, { prismId: 'prism:b' }] };
    assert.equal(threadRecordRefusal(undefined, held, 'prism:a'), null);
    assert.equal(threadRecordRefusal(held, { ...held, participants: [...held.participants, { prismId: 'prism:c' }] }, 'prism:b'), null);
    // Planted spoofs: a stranger creates a thread naming others, or adds itself to a held thread.
    assert.match(threadRecordRefusal(undefined, held, 'prism:m') ?? '', /ERR_SPOOFED_THREAD_MEMBERSHIP/);
    assert.match(
      threadRecordRefusal(held, { ...held, participants: [...held.participants, { prismId: 'prism:m' }] }, 'prism:m') ?? '',
      /ERR_SPOOFED_THREAD_MEMBERSHIP/,
    );
  });

  it('a public event from someone else never makes this browser a member of their thread', async () => {
    const alex = await createPrismIdentity({ slug: 'afflom', carrier: 'browser' });
    const ev = await signTestEvent(alex, { threadId: 'thr-private', body: 'early bootstrap words' });
    const client = new VerdantStitchSyncClient();
    const c = client as unknown as {
      identity: unknown;
      ipnsMailbox: unknown;
      threadsMap: Map<string, StitchThread>;
      pollIpnsMailboxesNow(): Promise<number>;
    };
    c.identity = await createPrismIdentity({ slug: 'newuser', carrier: 'browser' });
    c.ipnsMailbox = {
      setReadGateways() {},
      getLocalIpnsName: () => null,
      pollPeerMailbox: async () => ({
        headSeq: 1,
        envelopes: [{ senderPrismId: alex.prismId, payload: { relayPayload: { type: 'verdant/thread-event/1', event: ev } } }],
      }),
    };
    await c.pollIpnsMailboxesNow().catch(() => 0);
    const me = (c.identity as PrismInstanceIdentity).prismId;
    const thread = c.threadsMap.get('thr-private');
    assert.ok(!thread?.participants.some((p) => p.prismId === me), 'the reader is not added as a participant');
  });

  it('a new browser follows no one and lists no one until it is invited or shares a thread', async () => {
    const client = new VerdantStitchSyncClient();
    const polled: string[] = [];
    const c = client as unknown as {
      identity: unknown;
      ipnsMailbox: unknown;
      peersMap: Map<string, unknown>;
      threadsMap: Map<string, StitchThread>;
      peerProfilesMap: Map<string, unknown>;
      pollIpnsMailboxesNow(): Promise<number>;
    };
    const me = await createPrismIdentity({ slug: 'newuser', carrier: 'browser' });
    c.identity = me;
    c.ipnsMailbox = {
      setReadGateways() {},
      getLocalIpnsName: () => null,
      pollPeerMailbox: async (name: string) => {
        polled.push(name);
        return { headSeq: 0, envelopes: [] };
      },
    };
    assert.deepEqual(client.getSnapshot().ipnsPeerMailboxes, []);
    await c.pollIpnsMailboxesNow().catch(() => 0);
    assert.deepEqual(polled, [], 'no mailbox is read by default');
    assert.equal(c.peersMap.size, 0, 'no person is listed by default');

    // Sharing a thread with someone is what makes their mailbox followed.
    c.threadsMap.set('thr-shared', {
      id: 'thr-shared',
      participants: [{ prismId: me.prismId }, { prismId: 'prism:friend' }],
    } as unknown as StitchThread);
    c.peerProfilesMap.set('prism:friend', { prismId: 'prism:friend', ipnsMailbox: 'k51friendmailbox' });
    c.peerProfilesMap.set('prism:stranger', { prismId: 'prism:stranger', ipnsMailbox: 'k51strangermailbox' });
    await c.pollIpnsMailboxesNow().catch(() => 0);
    assert.deepEqual(polled, ['k51friendmailbox']);
  });

  it('flags verified inbound epoch drift, refuses stale outbound sendEvent until reconciled, and resists non-member epoch spoofing', async () => {
    const alice = await createPrismIdentity({ slug: 'alice', carrier: 'browser' });
    const bob = await createPrismIdentity({ slug: 'bob', carrier: 'browser' });
    const mallory = await createPrismIdentity({ slug: 'mallory', carrier: 'browser' });

    const client = new VerdantStitchSyncClient();
    const c = client as unknown as {
      identity: PrismInstanceIdentity;
      activeConfig: { ipnsPeerMailboxes?: readonly string[] } | null;
      ipnsMailbox: {
        setReadGateways(): void;
        getLocalIpnsName(): string | null;
        pollPeerMailbox(): Promise<{ headSeq: number; envelopes: unknown[] }>;
        retryUnresolvedRelayPayloads(): Promise<unknown[]>;
      };
    };
    c.identity = bob;
    c.activeConfig = { ipnsPeerMailboxes: ['k51qzi5uqu5dpeer00000000000000000000000000000000000000000000000'] };
    let pollCalls = 0;
    c.ipnsMailbox = {
      setReadGateways() {},
      getLocalIpnsName: () => null,
      pollPeerMailbox: async () => {
        pollCalls += 1;
        return { headSeq: 0, envelopes: [] };
      },
      retryUnresolvedRelayPayloads: async () => [],
    };

    const thrEpoch1: StitchThread = {
      schema: 'verdant/universal-thread/1',
      id: 'thr-drift-unit',
      title: 'Drift Unit Thread',
      cardinality: 'dyadic',
      mlsEpoch: 1,
      participants: [
        { prismId: alice.prismId, kind: 'human', label: 'Alice' },
        { prismId: bob.prismId, kind: 'human', label: 'Bob' },
      ],
      createdAt: '2026-12-01T00:00:00.000Z',
      updatedAt: '2026-12-01T00:00:00.000Z',
    };
    await client.ingestRelayMessage({ type: 'verdant/thread-created/1', thread: thrEpoch1 });

    // Non-member Mallory with mlsEpoch=99 -> refused and NEVER poisons staleEpochThreads!
    const malloryEv = await signTestEvent(mallory, {
      threadId: thrEpoch1.id,
      mlsEpoch: 99,
      body: 'spoofed epoch 99',
    });
    const malloryRes = await client.ingestRelayMessage({ type: 'verdant/thread-event/1', event: malloryEv });
    assert.equal(malloryRes.accepted, false);
    assert.equal(client.getSnapshot().staleEpochThreads?.[thrEpoch1.id], undefined);

    // Verified member Alice sends at mlsEpoch=3 while local thread is at epoch 1 -> flagged!
    const aliceEpoch3 = await signTestEvent(alice, {
      threadId: thrEpoch1.id,
      mlsEpoch: 3,
      body: 'message from epoch 3',
    });
    const verdict = await verifyStitchThreadEvent({
      event: aliceEpoch3,
      thread: thrEpoch1,
      pinnedKeys: new Map(),
    });
    assert.equal(verdict.ok, true);
    assert.deepEqual(verdict.epochDrift, { localEpoch: 1, observedEpoch: 3 });
    assert.equal(detectThreadEpochDrift(thrEpoch1, aliceEpoch3)?.observedEpoch, 3);

    const ingestRes = await client.ingestRelayMessage({ type: 'verdant/thread-event/1', event: aliceEpoch3 });
    assert.equal(ingestRes.accepted, true);
    assert.equal(client.getSnapshot().staleEpochThreads?.[thrEpoch1.id]?.localEpoch, 1);
    assert.equal(client.getSnapshot().staleEpochThreads?.[thrEpoch1.id]?.observedEpoch, 3);

    // sendEvent refuses with ERR_STALE_THREAD_EPOCH while stale (after attempting a bounded sync)!
    const blocked = await client.sendEvent({
      threadId: thrEpoch1.id,
      kind: 'message',
      body: 'must refuse stale send',
    });
    assert.equal(blocked.ok, false);
    assert.equal(blocked.rosterStale, true);
    assert.match(blocked.error ?? '', /ERR_STALE_THREAD_EPOCH/);
    assert.ok(pollCalls >= 1, 'sendEvent must attempt bounded IPNS resync before refusing stale epoch');

    // Once authorized thread-updated advances epoch to 3, staleEpochThreads clears!
    await client.ingestRelayMessage({
      type: 'verdant/thread-updated/1',
      thread: {
        ...thrEpoch1,
        mlsEpoch: 3,
        updatedAt: '2026-12-01T00:05:00.000Z',
      },
    });
    assert.equal(client.getSnapshot().staleEpochThreads?.[thrEpoch1.id], undefined);
  });
});
