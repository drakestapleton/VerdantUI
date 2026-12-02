import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { describe, it } from 'node:test';
import { createVerdantChatRelay } from '../../scripts/verdantChatRelay';
import { createPrismIdentity } from './stitchKernelCustody';
import {
  createContactInviteCard,
  encodeContactInviteUrl,
  parseContactInviteInput,
  verifyContactInviteCard,
} from './verdantAccessControl';
import { CONTACT_ACCEPT_SCHEMA, ENCRYPTED_CHAT_SCHEMA, sealChatPayload } from './verdantEncryptedChat';
import { createSignedEnvelopeV2 } from './verdantEnvelopeV2';
import { VerdantMessagingStore } from './verdantMessagingStore';
import { verifyAndDecodeIpnsV2Record } from './verdantOpenTransport';
import type { LegacyStorageLike, RootCustodyStore, RootIdentityRecord } from './verdantRootIdentity';
import { VerdantStitchSyncClient } from './verdantStitchSync';

function createIsolatedCustody(): {
  readonly custody: RootCustodyStore;
  readonly legacy: LegacyStorageLike;
} {
  const map = new Map<string, RootIdentityRecord>();
  return {
    custody: {
      async get(key) {
        const val = map.get(key);
        return val ? (JSON.parse(JSON.stringify(val)) as RootIdentityRecord) : null;
      },
      async put(key, value) {
        map.set(key, JSON.parse(JSON.stringify(value)) as RootIdentityRecord);
      },
      async delete(key) {
        map.delete(key);
      },
    },
    legacy: {
      getItem: () => null,
      removeItem: () => {},
    },
  };
}

async function startTestChatRelayServer(): Promise<{
  readonly baseUrl: string;
  readonly close: () => Promise<void>;
}> {
  const relay = createVerdantChatRelay();
  const server = createServer((req, res) => {
    void relay.handleRequest(req, res).then((handled) => {
      if (!handled) {
        res.writeHead(404).end('not found');
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        relay.close();
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

async function waitFor(predicate: () => boolean, timeoutMs = 2000): Promise<void> {
  const start = Date.now();
  while (!predicate()) {
    if (Date.now() - start > timeoutMs) {
      throw new Error('timed out waiting for condition');
    }
    await new Promise((r) => setTimeout(r, 15));
  }
}

describe('End-to-End Encrypted User-to-User Peer Chat', () => {
  it('signs and verifies rich JSContact invite cards with HPKE key and IPNS mailbox, refusing tampering and smuggled fields', async () => {
    const id = await createPrismIdentity({ slug: 'alice', carrier: 'browser' });
    const fakeHpke = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
    const fakeMailbox = 'k51qzi5uqu5dlvj2baxnqndepeb86cbk3ng7n3i46uzyxzyqj2xjonzllnv0v8';

    const card = await createContactInviteCard(id, {
      displayName: 'Alice',
      hpkePublicKey: fakeHpke,
      ipnsMailbox: fakeMailbox,
      note: 'Let us chat',
    });
    assert.equal(card.cryptoKeys.hpke, fakeHpke);
    assert.equal(card.onlineServices.verdant.ipnsMailbox, fakeMailbox);

    const url = encodeContactInviteUrl('http://localhost:3000/', card);
    const parsedFromUrl = await parseContactInviteInput(url);
    assert.equal(parsedFromUrl.ok, true);
    if (parsedFromUrl.ok) {
      assert.equal(parsedFromUrl.card.cryptoKeys.hpke, fakeHpke);
      assert.equal(parsedFromUrl.card.onlineServices.verdant.ipnsMailbox, fakeMailbox);
    }

    // Also accepts hash-only and bare base64url token
    const hash = new URL(url).hash;
    const bare = hash.replace(/^#contact-invite=/, '');
    assert.equal((await parseContactInviteInput(hash)).ok, true);
    assert.equal((await parseContactInviteInput(bare)).ok, true);

    // Tampering with HPKE key or IPNS mailbox is refused
    const tamperedHpke = await verifyContactInviteCard({
      ...card,
      cryptoKeys: { ...card.cryptoKeys, hpke: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB' },
    });
    assert.equal(tamperedHpke.ok, false);

    const tamperedMailbox = await verifyContactInviteCard({
      ...card,
      onlineServices: {
        verdant: { ...card.onlineServices.verdant, ipnsMailbox: 'k51qzi5uqu5dlvj2baxnqndepeb86cbk3ng7n3i46uzyxzyqj2xjonzllnv0v9' },
      },
    });
    assert.equal(tamperedMailbox.ok, false);

    // Smuggling syncTopic is still strictly refused
    const smuggled = await verifyContactInviteCard({
      ...card,
      syncTopic: 'prism-sync-leaked000000',
    });
    assert.equal(smuggled.ok, false);
  });

  it('delivers 1-link mutual contact handshake and bidirectional E2EE 1:1 chat over /_verdant/chat with zero plaintext on server', async () => {
    const srv = await startTestChatRelayServer();
    const aliceIso = createIsolatedCustody();
    const bobIso = createIsolatedCustody();
    const malloryIso = createIsolatedCustody();

    const aliceClient = new VerdantStitchSyncClient({
      ...aliceIso,
      disableArchive: true,
    });
    const bobClient = new VerdantStitchSyncClient({
      ...bobIso,
      disableArchive: true,
    });
    const malloryClient = new VerdantStitchSyncClient({
      ...malloryIso,
      disableArchive: true,
    });

    const aliceStore = new VerdantMessagingStore({ persist: false, stitchClient: aliceClient });
    const bobStore = new VerdantMessagingStore({ persist: false, stitchClient: bobClient });

    try {
      await aliceClient.ensureIdentity('alice');
      await bobClient.ensureIdentity('bob');
      await malloryClient.ensureIdentity('mallory');
      aliceStore.setLocalDisplayName('Alice');
      bobStore.setLocalDisplayName('Bob');

      assert.equal(await aliceClient.probeAndConnectHostChat(srv.baseUrl), true);
      assert.equal(await bobClient.probeAndConnectHostChat(srv.baseUrl), true);
      assert.equal(await malloryClient.probeAndConnectHostChat(srv.baseUrl), true);

      // 1. Alice creates a signed invite link
      const aliceInviteUrl = await aliceStore.createAddressBookInviteUrl('Chat with Alice');

      // 2. Bob pastes Alice's invite link and clicks "Add & Message"
      const inspectRes = await bobStore.inspectContactInviteInput(aliceInviteUrl);
      assert.equal(inspectRes.ok, true);
      const acceptedAlice = bobStore.acceptPendingContactInvite({ startChat: true });
      assert.ok(acceptedAlice);
      assert.equal(acceptedAlice.hasEncryptionKey, true);

      // Wait for Bob's async createThread & contact-accept handshake to post
      await waitFor(() => bobStore.getSnapshot().threads.some((t) => t.source === 'stitch'));
      const bobThread = bobStore.getSnapshot().threads.find((t) => t.source === 'stitch')!;

      // 3. Alice polls her inbox -> automatically verifies Bob's contact-accept handshake AND receives the encrypted thread!
      await aliceClient.pollHostChatNow();
      await waitFor(() => aliceStore.getSnapshot().contacts.some((c) => c.prismId === bobClient.getSnapshot().localPrismId));
      await waitFor(() => aliceStore.getSnapshot().threads.some((t) => t.id === bobThread.id));

      // 4. Bob sends an encrypted message to Alice
      const send1 = await bobStore.sendMessage(bobThread.id, 'Hello Alice from Bob!');
      assert.equal(send1.ok, true);

      await aliceClient.pollHostChatNow();
      aliceStore.selectThread(bobThread.id);
      assert.ok(
        aliceStore.getSnapshot().activeEvents.some((e) => e.body === 'Hello Alice from Bob!'),
        'Alice must decrypt and display Bob message',
      );

      // 5. Alice replies back to Bob
      const send2 = await aliceStore.sendMessage(bobThread.id, 'Hey Bob, loud and clear!');
      assert.equal(send2.ok, true);

      await bobClient.pollHostChatNow();
      bobStore.selectThread(bobThread.id);
      assert.ok(
        bobStore.getSnapshot().activeEvents.some((e) => e.body === 'Hey Bob, loud and clear!'),
        'Bob must decrypt and display Alice reply',
      );

      // 6. Verify ZERO plaintext appears anywhere on the relay server
      const aliceInboxRes = await fetch(
        `${srv.baseUrl}/_verdant/chat/inbox?prismId=${encodeURIComponent(aliceClient.getSnapshot().localPrismId!)}&since=0`,
      );
      const aliceInboxText = await aliceInboxRes.text();
      assert.equal(aliceInboxText.includes('Hello Alice from Bob!'), false);
      assert.equal(aliceInboxText.includes('Hey Bob, loud and clear!'), false);

      // 7. Planted negative control A: relay MUST refuse unsealed plaintext thread events
      const bobId = await bobClient.ensureIdentity('bob');
      const plaintextEnv = await createSignedEnvelopeV2(bobId, {
        destinationKeyId: aliceClient.getSnapshot().localPrismId!,
        payloadKind: 'thread-event',
        deliveryClass: 'persistent',
        payload: {
          relayPayload: {
            type: 'verdant/thread-event/1',
            event: { threadId: bobThread.id, body: 'plaintext-should-be-refused' },
          },
        },
      });
      const badRes = await fetch(`${srv.baseUrl}/_verdant/chat/envelope`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(plaintextEnv),
      });
      assert.equal(badRes.status, 400);

      // 8. Planted negative control B: spoofed contact-accept with unissued inviteId is refused by Alice
      const aliceMeta = await aliceClient.getOwnPublicProfileMeta('Alice');
      const malloryMeta = await malloryClient.getOwnPublicProfileMeta('Mallory');
      const spoofedSealed = await sealChatPayload({
        threadId: 'contact-accept:inv-forged0000000000',
        senderPrismId: malloryMeta.prismId,
        innerPayload: {
          type: CONTACT_ACCEPT_SCHEMA,
          contactAccept: {
            type: CONTACT_ACCEPT_SCHEMA,
            inResponseToInviteId: 'inv-forged0000000000',
            profile: {
              schema: 'verdant/substrate-profile/1',
              prismId: malloryMeta.prismId,
              label: 'Mallory',
              kind: 'human',
              hpkePublicKey: malloryMeta.hpkePublicKey,
              ipnsMailbox: malloryMeta.ipnsMailbox,
              publicKeyJwk: malloryMeta.publicKeyJwk,
              updatedAt: new Date().toISOString(),
            },
          },
        },
        recipientHpkeKeys: {
          [aliceMeta.prismId]: aliceMeta.hpkePublicKey,
          [malloryMeta.prismId]: malloryMeta.hpkePublicKey,
        },
      });
      const spoofedEnv = await createSignedEnvelopeV2(malloryMeta.identity, {
        destinationKeyId: aliceMeta.prismId,
        payloadKind: 'mls-ciphertext',
        deliveryClass: 'persistent',
        payload: { relayPayload: { type: ENCRYPTED_CHAT_SCHEMA, sealedChat: spoofedSealed } },
      });
      const postSpoof = await fetch(`${srv.baseUrl}/_verdant/chat/envelope`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(spoofedEnv),
      });
      assert.equal(postSpoof.status, 200);
      await aliceClient.pollHostChatNow();
      assert.equal(
        aliceStore.getSnapshot().contacts.some((c) => c.prismId === malloryMeta.prismId),
        false,
        'Alice must refuse unissued inviteId contact-accept handshakes',
      );
      assert.match(aliceClient.getSnapshot().lastRefusal ?? '', /unissued contact invite/);
    } finally {
      aliceStore.dispose();
      bobStore.dispose();
      aliceClient.disconnect();
      bobClient.disconnect();
      malloryClient.disconnect();
      await srv.close();
    }
  });

  it('supports 3-user N-way E2EE group chat with automatic sealed participant key distribution', async () => {
    const srv = await startTestChatRelayServer();
    const aliceClient = new VerdantStitchSyncClient({ ...createIsolatedCustody(), disableArchive: true });
    const bobClient = new VerdantStitchSyncClient({ ...createIsolatedCustody(), disableArchive: true });
    const carolClient = new VerdantStitchSyncClient({ ...createIsolatedCustody(), disableArchive: true });

    try {
      const aliceMeta = await aliceClient.getOwnPublicProfileMeta('Alice');
      const bobMeta = await bobClient.getOwnPublicProfileMeta('Bob');
      const carolMeta = await carolClient.getOwnPublicProfileMeta('Carol');

      await aliceClient.probeAndConnectHostChat(srv.baseUrl);
      await bobClient.probeAndConnectHostChat(srv.baseUrl);
      await carolClient.probeAndConnectHostChat(srv.baseUrl);

      // Alice knows Bob and Carol, while Bob and Carol do NOT know each other yet
      await aliceClient.registerContactPeer({
        prismId: bobMeta.prismId,
        label: 'Bob',
        publicKeyJwk: bobMeta.publicKeyJwk,
        hpkePublicKey: bobMeta.hpkePublicKey,
        ipnsMailbox: bobMeta.ipnsMailbox,
      });
      await aliceClient.registerContactPeer({
        prismId: carolMeta.prismId,
        label: 'Carol',
        publicKeyJwk: carolMeta.publicKeyJwk,
        hpkePublicKey: carolMeta.hpkePublicKey,
        ipnsMailbox: carolMeta.ipnsMailbox,
      });

      const created = await aliceClient.createThread({
        title: 'Team Room',
        participants: [
          { prismId: aliceMeta.prismId, kind: 'human', label: 'Alice' },
          { prismId: bobMeta.prismId, kind: 'human', label: 'Bob' },
          { prismId: carolMeta.prismId, kind: 'human', label: 'Carol' },
        ],
      });
      assert.equal(created.ok, true);
      const groupId = created.thread!.id;

      // Bob and Carol receive the group thread (including sealed participantProfiles)
      await bobClient.pollHostChatNow();
      await carolClient.pollHostChatNow();
      assert.ok(bobClient.getSnapshot().threads.some((t) => t.id === groupId));
      assert.ok(carolClient.getSnapshot().threads.some((t) => t.id === groupId));

      // Bob replies in the 3-way group -> BOTH Alice and Carol decrypt it!
      const bobReply = await bobClient.sendEvent({
        threadId: groupId,
        kind: 'message',
        body: 'Hello Alice and Carol!',
      });
      assert.equal(bobReply.ok, true);

      await aliceClient.pollHostChatNow();
      await carolClient.pollHostChatNow();
      assert.ok(
        (aliceClient.getSnapshot().eventsByThread[groupId] ?? []).some(
          (e) => e.body === 'Hello Alice and Carol!',
        ),
      );
      assert.ok(
        (carolClient.getSnapshot().eventsByThread[groupId] ?? []).some(
          (e) => e.body === 'Hello Alice and Carol!',
        ),
      );
    } finally {
      aliceClient.disconnect();
      bobClient.disconnect();
      carolClient.disconnect();
      await srv.close();
    }
  });

  it('delivers bidirectional E2EE chat over pure serverless IPNS V2 mailboxes with zero host relay', async () => {
    const ipnsStore = new Map<string, Uint8Array>();
    const plaintextLeaks: string[] = [];
    const mockIpnsFetch: typeof fetch = async (input, init) => {
      const m = /\/routing\/v1\/ipns\/([^/?]+)/.exec(String(input));
      if (!m) return new Response('not found', { status: 404 });
      const key = decodeURIComponent(m[1]!);
      if ((init?.method ?? 'GET').toUpperCase() === 'PUT') {
        const bytes = new Uint8Array(await new Response(init?.body).arrayBuffer());
        ipnsStore.set(key, bytes);
        const dec = await verifyAndDecodeIpnsV2Record(key, bytes);
        const text = dec.embeddedBytes ? new TextDecoder().decode(dec.embeddedBytes) : '';
        if (/serverless-secret-/.test(text)) plaintextLeaks.push(key);
        return new Response(null, { status: 200 });
      }
      const found = ipnsStore.get(key);
      return found
        ? new Response(new Uint8Array(found), {
            status: 200,
            headers: { 'Content-Type': 'application/vnd.ipfs.ipns-record' },
          })
        : new Response('not found', { status: 404 });
    };

    const routingUrl = 'https://mock-ipns.invalid';
    const gateways = [{ url: routingUrl, kind: 'delegated-routing' as const }];

    const aliceClient = new VerdantStitchSyncClient({
      ...createIsolatedCustody(),
      fetchImpl: mockIpnsFetch,
      ipnsRoutingUrl: routingUrl,
      readGateways: gateways,
      disableArchive: true,
    });
    const bobClient = new VerdantStitchSyncClient({
      ...createIsolatedCustody(),
      fetchImpl: mockIpnsFetch,
      ipnsRoutingUrl: routingUrl,
      readGateways: gateways,
      disableArchive: true,
    });

    try {
      const aliceMeta = await aliceClient.getOwnPublicProfileMeta('Alice');
      const bobMeta = await bobClient.getOwnPublicProfileMeta('Bob');

      // Exchange signed contact invite cards (serverless mutual exchange)
      const aliceCard = await createContactInviteCard(aliceMeta.identity, {
        displayName: 'Alice',
        hpkePublicKey: aliceMeta.hpkePublicKey,
        ipnsMailbox: aliceMeta.ipnsMailbox,
      });
      const bobCard = await createContactInviteCard(bobMeta.identity, {
        displayName: 'Bob',
        hpkePublicKey: bobMeta.hpkePublicKey,
        ipnsMailbox: bobMeta.ipnsMailbox,
      });

      await aliceClient.registerContactPeer({
        prismId: bobCard.uid,
        label: bobCard.name.full,
        publicKeyJwk: bobCard.cryptoKeys.p256,
        hpkePublicKey: bobCard.cryptoKeys.hpke,
        ipnsMailbox: bobCard.onlineServices.verdant.ipnsMailbox,
      });
      await bobClient.registerContactPeer({
        prismId: aliceCard.uid,
        label: aliceCard.name.full,
        publicKeyJwk: aliceCard.cryptoKeys.p256,
        hpkePublicKey: aliceCard.cryptoKeys.hpke,
        ipnsMailbox: aliceCard.onlineServices.verdant.ipnsMailbox,
      });

      const thr = await aliceClient.createThread({
        title: 'Serverless DM',
        participants: [
          { prismId: aliceMeta.prismId, kind: 'human', label: 'Alice' },
          { prismId: bobMeta.prismId, kind: 'human', label: 'Bob' },
        ],
      });
      assert.equal(thr.ok, true);
      const sendA = await aliceClient.sendEvent({
        threadId: thr.thread!.id,
        kind: 'message',
        body: 'serverless-secret-from-alice',
      });
      assert.equal(sendA.ok, true);

      // Bob polls Alice's followed IPNS mailbox and receives both thread and message
      await bobClient.pollIpnsMailboxesNow();
      assert.ok(
        (bobClient.getSnapshot().eventsByThread[thr.thread!.id] ?? []).some(
          (e) => e.body === 'serverless-secret-from-alice',
        ),
      );

      // Bob replies via Bob's IPNS mailbox -> Alice polls and decrypts it
      const sendB = await bobClient.sendEvent({
        threadId: thr.thread!.id,
        kind: 'message',
        body: 'serverless-secret-from-bob',
      });
      assert.equal(sendB.ok, true);

      await aliceClient.pollIpnsMailboxesNow();
      assert.ok(
        (aliceClient.getSnapshot().eventsByThread[thr.thread!.id] ?? []).some(
          (e) => e.body === 'serverless-secret-from-bob',
        ),
      );

      assert.deepEqual(plaintextLeaks, [], 'no IPNS record may carry plaintext chat');
    } finally {
      aliceClient.disconnect();
      bobClient.disconnect();
    }
  });
});
