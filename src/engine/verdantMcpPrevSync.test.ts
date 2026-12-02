/**
 * Tests & planted negative controls for the 3 interlocking VerdantMcpRuntime IPNS sync &
 * epoch-drift fixes (`fix/mcp-prev-resume-epoch-drift`) and `sp-roster-sync-and-closure-binding-v1`
 * predecessor-recovery schedules.
 *
 * Strictly uses freshly generated ephemeral fixture identities/mailboxes (zero personal defaults).
 */
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import {
  VerdantMcpRuntime,
  type McpJsonRpcNotification,
  type UniversalThreadEvent,
  type UniversalThreadRecord,
} from '../../scripts/verdant-mcp-server';
import { createPrismIdentity, type PrismInstanceIdentity } from './stitchKernelCustody';
import { blake3Digest, canonicalJson } from './studioGeneratorCatalog';
import { ENCRYPTED_CHAT_SCHEMA, SUBSTRATE_PROFILE_SCHEMA, sealChatPayload, type SealedChatEnvelopePayload } from './verdantEncryptedChat';
import { createSignedEnvelopeV2, type VerdantEnvelopeV2 } from './verdantEnvelopeV2';
import { MAX_INLINE_ENVELOPE_BYTES, publishV2OnlyParts, resolveRelayPayload } from './verdantIpnsMailbox';
import {
  createEd25519IpnsKeypair,
  createSignedIpnsV2Record,
  encodeIdentityCidV1,
  verifyAndDecodeIpnsV2Record,
  type Ed25519IpnsKeypair,
} from './verdantOpenTransport';
import { detectThreadEpochDrift, verifyStitchThreadEvent } from './verdantStitchSync';

const te = new TextEncoder();
const td = new TextDecoder();

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function sha256HexBytes(bytes: Uint8Array): Promise<string> {
  const buf = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
  return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', buf)));
}

function b64u(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

interface MockIpnsNetwork {
  readonly store: Map<string, Uint8Array>;
  readonly failingKeys: Set<string>;
  readonly fetchCalls: string[];
  readonly publishedByMailbox: Map<string, VerdantEnvelopeV2[]>;
  readonly fetchImpl: typeof fetch;
  publishOnMailbox(
    mb: Ed25519IpnsKeypair,
    signer: PrismInstanceIdentity,
    opts: {
      readonly destinationKeyId: string;
      readonly relayPayload: Readonly<Record<string, unknown>>;
      readonly payloadKind?: 'thread-event' | 'mls-ciphertext' | 'catalog-pin';
      readonly unlinkPrev?: boolean;
    },
  ): Promise<{
    readonly seq: number;
    readonly envelope: VerdantEnvelopeV2;
    readonly archivedPrevPartIpns?: string;
  }>;
  getHeadSeq(ipnsName: string): number;
}

function createMockIpnsNetwork(): MockIpnsNetwork {
  const store = new Map<string, Uint8Array>();
  const failingKeys = new Set<string>();
  const fetchCalls: string[] = [];
  const publishedByMailbox = new Map<string, VerdantEnvelopeV2[]>();
  const headState = new Map<
    string,
    { seq: number; envelopeId: string; digest: string; envelopeJson: string }
  >();

  const fetchImpl: typeof fetch = async (input, init) => {
    const m = /\/routing\/v1\/ipns\/([^/?]+)/.exec(String(input));
    if (!m) return new Response('not found', { status: 404 });
    const key = decodeURIComponent(m[1]!);
    const method = (init?.method ?? 'GET').toUpperCase();
    if (method === 'PUT') {
      const bytes =
        init?.body instanceof Uint8Array
          ? new Uint8Array(init.body)
          : new Uint8Array(await new Response(init?.body).arrayBuffer());
      store.set(key, bytes);
      const dec = await verifyAndDecodeIpnsV2Record(key, bytes);
      if (dec.ok && dec.embeddedBytes) {
        try {
          const env = JSON.parse(td.decode(dec.embeddedBytes)) as VerdantEnvelopeV2;
          if (env?.schema === 'verdant/envelope/2') {
            const list = publishedByMailbox.get(key) ?? [];
            list.push(env);
            publishedByMailbox.set(key, list);
          }
        } catch {
          // Non-envelope part record
        }
      }
      return new Response(null, { status: 200 });
    }
    fetchCalls.push(key);
    if (failingKeys.has(key)) {
      return new Response('transient service unavailable', { status: 503 });
    }
    const found = store.get(key);
    if (!found) return new Response('not found', { status: 404 });
    return new Response(new Uint8Array(found), {
      status: 200,
      headers: { 'Content-Type': 'application/vnd.ipfs.ipns-record' },
    });
  };

  const publishOnMailbox: MockIpnsNetwork['publishOnMailbox'] = async (mb, signer, opts) => {
    const prev = headState.get(mb.ipnsName);
    let prevField: Record<string, unknown> | undefined;
    let archivedPrevPartIpns: string | undefined;
    if (!opts.unlinkPrev && prev) {
      const prevRaw = te.encode(prev.envelopeJson);
      const partKp = await createEd25519IpnsKeypair();
      const partRec = await createSignedIpnsV2Record({
        privateKeyJwk: partKp.privateKeyJwk,
        value: `/ipfs/${encodeIdentityCidV1(prevRaw)}`,
        sequence: 1,
        ttlMs: 60_000,
        v2Only: true,
      });
      store.set(partKp.ipnsName, new Uint8Array(partRec));
      const prevSha = await sha256HexBytes(prevRaw);
      archivedPrevPartIpns = partKp.ipnsName;
      prevField = {
        seq: prev.seq,
        id: prev.envelopeId,
        digest: prev.digest,
        sha256: prevSha,
        parts: [{ ipns: partKp.ipnsName, bytes: prevRaw.byteLength, sha256: prevSha }],
      };
    }
    const nextSeq = (prev?.seq ?? 0) + 1;
    const makeEnv = (body: Record<string, unknown>) =>
      createSignedEnvelopeV2(signer, {
        destinationKeyId: opts.destinationKeyId,
        deliveryClass: 'persistent',
        payloadKind: opts.payloadKind ?? 'thread-event',
        payload: {
          ipnsMailbox: mb.ipnsName,
          ...(prevField ? { prev: prevField } : {}),
          ...body,
        },
      });
    const useOffHeadParts =
      opts.payloadKind === 'mls-ciphertext' ||
      te.encode(JSON.stringify(opts.relayPayload)).byteLength > MAX_INLINE_ENVELOPE_BYTES;
    let env: VerdantEnvelopeV2;
    if (useOffHeadParts) {
      const payloadBytes = te.encode(JSON.stringify(opts.relayPayload));
      const stored = await publishV2OnlyParts('https://delegated-ipfs.dev', payloadBytes, fetchImpl);
      env = await makeEnv({
        relayPayloadRef: { sha256: stored.sha256, bytes: payloadBytes.byteLength, parts: stored.parts },
      });
    } else {
      env = await makeEnv({ relayPayload: opts.relayPayload });
    }
    const envJson = JSON.stringify(env);
    const rec = await createSignedIpnsV2Record({
      privateKeyJwk: mb.privateKeyJwk,
      value: `/ipfs/${encodeIdentityCidV1(te.encode(envJson))}`,
      sequence: nextSeq,
      ttlMs: 60_000,
      v2Only: true,
    });
    store.set(mb.ipnsName, new Uint8Array(rec));
    headState.set(mb.ipnsName, {
      seq: nextSeq,
      envelopeId: env.id,
      digest: env.digest,
      envelopeJson: envJson,
    });
    const list = publishedByMailbox.get(mb.ipnsName) ?? [];
    list.push(env);
    publishedByMailbox.set(mb.ipnsName, list);
    return { seq: nextSeq, envelope: env, archivedPrevPartIpns };
  };

  return {
    store,
    failingKeys,
    fetchCalls,
    publishedByMailbox,
    fetchImpl,
    publishOnMailbox,
    getHeadSeq: (ipnsName: string) => headState.get(ipnsName)?.seq ?? 0,
  };
}

async function signThreadEvent(
  signer: PrismInstanceIdentity,
  params: {
    readonly threadId: string;
    readonly body: string;
    readonly mlsEpoch: number;
    readonly senderKind: 'human' | 'agent';
    readonly at?: string;
    readonly kind?: UniversalThreadEvent['kind'];
    readonly data?: Readonly<Record<string, unknown>>;
  },
): Promise<UniversalThreadEvent> {
  const unsigned = {
    schema: 'verdant/thread-event/1' as const,
    threadId: params.threadId,
    kind: params.kind ?? ('message' as const),
    at: params.at ?? new Date().toISOString(),
    senderPrismId: signer.prismId,
    senderKind: params.senderKind,
    mlsEpoch: params.mlsEpoch,
    body: params.body,
    ...(params.data ? { data: params.data } : {}),
  };
  const digest = blake3Digest(canonicalJson(unsigned));
  const key = await crypto.subtle.importKey(
    'jwk',
    signer.privateKeyJwk!,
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
    publicKeyJwk: signer.publicKeyJwk,
  };
}

async function createHpkeKey(): Promise<{ publicB64u: string; privateJwk: JsonWebKey }> {
  const kp = (await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits'])) as CryptoKeyPair;
  const raw = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  const privateJwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
  return { publicB64u: b64u(raw), privateJwk };
}

type RuntimeInternals = {
  readThread(threadId: string): UniversalThreadRecord | null;
  readThreadEvents(threadId: string): UniversalThreadEvent[];
  seenIpnsEnvelopeDigests: Set<string>;
  mailboxCheckpoints: Map<string, { unresolvedPredecessors: unknown[] }>;
  staleEpochThreads: Map<string, unknown>;
  getStudioAdapter(): {
    ensureDerivedPushKeys(): Promise<{ hpkePk: Uint8Array }>;
    storePeerProfile(p: unknown): void;
  };
};

const internals = (rt: VerdantMcpRuntime) => rt as unknown as RuntimeInternals;

function setupNodeDir(tmp: string, name: string, mb: Ed25519IpnsKeypair): string {
  const dir = join(tmp, name);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'ipns-mailbox-key.json'), JSON.stringify({ ...mb, schema: 'verdant/ipns-mailbox-key/1' }));
  return dir;
}

describe('VerdantMcpRuntime prev-resume, dynamic member-mailbox discovery & epoch-drift guard', () => {
  it('Bug 1 + planted negative control: resumes missed prev chain after transient 503 on a 3-envelope burst and persists clean durable checkpoint', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'verdant-mcp-prev-bug1-'));
    const runtimes: VerdantMcpRuntime[] = [];
    try {
      const net = createMockIpnsNetwork();
      const ownerA = await createPrismIdentity({ slug: 'owner-a', carrier: 'browser' });
      const memberC = await createPrismIdentity({ slug: 'owner-c', carrier: 'browser' });
      const mbA = await createEd25519IpnsKeypair();
      const mbB = await createEd25519IpnsKeypair();
      const mbC = await createEd25519IpnsKeypair();

      const dirB = setupNodeDir(tmp, 'node-b', mbB);
      const rtB = new VerdantMcpRuntime({
        cwd: tmp,
        dataDir: dirB,
        custodyDir: join(dirB, 'custody'),
        followedMailboxes: [mbA.ipnsName],
        fetchImpl: net.fetchImpl,
      });
      runtimes.push(rtB);
      const idB = await rtB.ensureInitialized();

      const threadId = 'thr-burst-resume-01';
      const baseTime = Date.parse('2026-12-01T10:00:00.000Z');
      const iso = (offsetSec: number) => new Date(baseTime + offsetSec * 1000).toISOString();

      const thrEpoch1: UniversalThreadRecord = {
        schema: 'verdant/universal-thread/1',
        id: threadId,
        title: 'Burst Recovery Thread',
        cardinality: 'dyadic',
        mlsEpoch: 1,
        participants: [
          { prismId: ownerA.prismId, kind: 'human', label: 'Owner A', ipnsMailbox: mbA.ipnsName },
          { prismId: idB.prismId, kind: 'agent', label: 'Node B', ipnsMailbox: mbB.ipnsName },
        ],
        createdAt: iso(0),
        updatedAt: iso(0),
      };

      // Seq 1: initial thread-created -> Node B syncs cleanly (baseline epoch 1).
      await net.publishOnMailbox(mbA, ownerA, {
        destinationKeyId: threadId,
        relayPayload: { type: 'verdant/thread-created/1', thread: thrEpoch1 },
      });
      await rtB.syncFromPublicIpnsMailboxes();
      assert.equal(internals(rtB).readThread(threadId)?.mlsEpoch, 1);

      // 3-envelope rapid burst (mirrors the live seq=359..361 burst):
      // Seq 2: thread-updated (epoch 2, adds Member C)
      // Seq 3: message 1 (epoch 1/2)
      // Seq 4: message 2 (head)
      const thrEpoch2: UniversalThreadRecord = {
        ...thrEpoch1,
        cardinality: 'multi-party',
        mlsEpoch: 2,
        participants: [
          ...thrEpoch1.participants,
          { prismId: memberC.prismId, kind: 'human', label: 'Owner C', ipnsMailbox: mbC.ipnsName },
        ],
        updatedAt: iso(10),
      };
      await net.publishOnMailbox(mbA, ownerA, {
        destinationKeyId: threadId,
        relayPayload: { type: 'verdant/thread-updated/1', thread: thrEpoch2 },
      });
      const ev3 = await signThreadEvent(ownerA, {
        threadId,
        body: 'burst message 1',
        mlsEpoch: 2,
        senderKind: 'human',
        at: iso(12),
      });
      const pub3 = await net.publishOnMailbox(mbA, ownerA, {
        destinationKeyId: threadId,
        relayPayload: { type: 'verdant/thread-event/1', event: ev3 },
      });
      const seq2PartIpns = pub3.archivedPrevPartIpns!;
      assert.ok(seq2PartIpns, 'seq 3 must archive seq 2 into an immutable prev part');

      const ev4 = await signThreadEvent(ownerA, {
        threadId,
        body: 'burst message 2',
        mlsEpoch: 2,
        senderKind: 'human',
        at: iso(15),
      });
      await net.publishOnMailbox(mbA, ownerA, {
        destinationKeyId: threadId,
        relayPayload: { type: 'verdant/thread-event/1', event: ev4 },
      });

      // Inject transient 503 on seq 2's archived prev part during Poll 1.
      net.failingKeys.add(seq2PartIpns);
      await rtB.syncFromPublicIpnsMailboxes();

      // Poll 1 ingested seq 3 & seq 4, missed seq 2, AND parked seq 2 in resumePrevByPeer!
      assert.equal(internals(rtB).readThread(threadId)?.mlsEpoch, 1);
      assert.deepEqual(
        internals(rtB).readThreadEvents(threadId).map((e) => e.body),
        ['burst message 1', 'burst message 2'],
      );
      const resumeMap = rtB.getResumePrevByPeer();
      assert.equal(resumeMap[mbA.ipnsName]?.length, 1, 'missed seq 2 locator must be parked in resumePrevByPeer');
      assert.equal(resumeMap[mbA.ipnsName]![0]!.parts[0]!.ipns, seq2PartIpns);

      // Durable state persisted cleanly under dataDir with reader scope and ZERO private keys.
      const stateFile = join(dirB, 'ipns-sync-state.json');
      assert.equal(existsSync(stateFile), true);
      const stateRaw = readFileSync(stateFile, 'utf8');
      assert.doesNotMatch(stateRaw, /privateKeyJwk|"d"\s*:/, 'sync state must never persist private key material');
      const stateJson = JSON.parse(stateRaw) as { readerPrismId: string; mailboxes: Record<string, { unresolvedPredecessors: unknown[] }> };
      assert.equal(stateJson.readerPrismId, idB.prismId);
      assert.equal(stateJson.mailboxes[mbA.ipnsName]!.unresolvedPredecessors.length, 1);

      // PLANTED NEGATIVE CONTROL (pre-fix v0.18.29 defect):
      // Start rtNeg from the exact same epoch-1 baseline, sync during the 503 burst, then clear
      // parked resumePrevByPeer + staleEpochThreads (exact pre-fix discard-cursor defect) and prove
      // Poll 2 hits seenIpnsEnvelopeDigests on seq 4 and permanently buries seq 2!
      const dirNeg = setupNodeDir(tmp, 'node-b-planted-neg', mbB);
      const rtNeg = new VerdantMcpRuntime({
        cwd: tmp,
        dataDir: dirNeg,
        custodyDir: join(dirNeg, 'custody'),
        followedMailboxes: [mbA.ipnsName],
        fetchImpl: net.fetchImpl,
      });
      runtimes.push(rtNeg);
      const idNeg = await rtNeg.ensureInitialized();
      writeFileSync(
        join(dirNeg, 'threads', `${threadId}.json`),
        JSON.stringify(
          {
            ...thrEpoch1,
            participants: [
              { prismId: ownerA.prismId, kind: 'human', label: 'Owner A', ipnsMailbox: mbA.ipnsName },
              { prismId: idNeg.prismId, kind: 'agent', label: 'Node Neg', ipnsMailbox: mbB.ipnsName },
            ],
          },
          null,
          2,
        ),
      );
      await rtNeg.syncFromPublicIpnsMailboxes();
      assert.equal(internals(rtNeg).readThread(threadId)?.mlsEpoch, 1);
      internals(rtNeg).mailboxCheckpoints.get(mbA.ipnsName)!.unresolvedPredecessors = [];
      internals(rtNeg).staleEpochThreads.clear();

      // Clear transient 503 now.
      net.failingKeys.delete(seq2PartIpns);

      // Planted negative control: without resumePrevByPeer (and without epoch drift recovery), Poll 2
      // hits seenIpnsEnvelopeDigests on seq 4 and permanently misses seq 2!
      await rtNeg.syncFromPublicIpnsMailboxes();
      assert.equal(
        internals(rtNeg).readThread(threadId)?.mlsEpoch,
        1,
        'planted negative control: dropping resumePrevByPeer permanently buries seq 2 behind seen head',
      );
      assert.equal(
        internals(rtNeg).readThread(threadId)?.participants.some((p) => p.prismId === memberC.prismId),
        false,
      );

      // FIXED RUNTIME: Poll 2 (unchanged head seq 4!) resumes via resumePrevByPeer, recovers seq 2,
      // advances thread to epoch 2 with Member C, clears resumePrevByPeer, and compacts seenAboveGapDigests!
      const poll2 = await rtB.syncFromPublicIpnsMailboxes();
      assert.ok(poll2.resumedPeers?.includes(mbA.ipnsName));
      assert.equal(internals(rtB).readThread(threadId)?.mlsEpoch, 2);
      assert.equal(
        internals(rtB).readThread(threadId)?.participants.some((p) => p.prismId === memberC.prismId),
        true,
        'resumed seq 2 must admit Member C',
      );
      assert.equal(rtB.getResumePrevByPeer()[mbA.ipnsName], undefined, 'resume cursor must clear once connected');
      assert.deepEqual(
        rtB.getIpnsSyncState().mailboxes[mbA.ipnsName]?.seenAboveGapDigests,
        [],
        'seenAboveGapDigests must compact once contiguous checkpoint advances',
      );

      // Poll 3 replay: zero duplicate events!
      const poll3 = await rtB.syncFromPublicIpnsMailboxes();
      assert.equal(poll3.ingested, 0);
      assert.deepEqual(
        internals(rtB).readThreadEvents(threadId).map((e) => e.body),
        ['burst message 1', 'burst message 2'],
      );
    } finally {
      for (const rt of runtimes) rt.dispose();
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('Bug 2 + planted negative control: dynamically discovers newly added member mailboxes and converges multi-hop roster updates in one sync', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'verdant-mcp-discover-bug2-'));
    const runtimes: VerdantMcpRuntime[] = [];
    try {
      const net = createMockIpnsNetwork();
      const ownerA = await createPrismIdentity({ slug: 'owner-a', carrier: 'browser' });
      const memberC = await createPrismIdentity({ slug: 'owner-c', carrier: 'browser' });
      const memberD = await createPrismIdentity({ slug: 'member-d', carrier: 'browser' });
      const mbA = await createEd25519IpnsKeypair();
      const mbB = await createEd25519IpnsKeypair();
      const mbC = await createEd25519IpnsKeypair();
      const mbD = await createEd25519IpnsKeypair();
      const hpkeC = await createHpkeKey();
      const hpkeD = await createHpkeKey();

      const dirB = setupNodeDir(tmp, 'node-b', mbB);
      // Node B ONLY follows mbA initially — it does NOT know mbC or mbD!
      const rtB = new VerdantMcpRuntime({
        cwd: tmp,
        dataDir: dirB,
        custodyDir: join(dirB, 'custody'),
        followedMailboxes: [mbA.ipnsName],
        fetchImpl: net.fetchImpl,
      });
      runtimes.push(rtB);
      const idB = await rtB.ensureInitialized();

      const threadId = 'thr-dynamic-discovery-02';
      const baseTime = Date.parse('2026-12-01T11:00:00.000Z');
      const iso = (s: number) => new Date(baseTime + s * 1000).toISOString();

      const thrEpoch1: UniversalThreadRecord = {
        schema: 'verdant/universal-thread/1',
        id: threadId,
        title: 'Dynamic Discovery Thread',
        cardinality: 'dyadic',
        mlsEpoch: 1,
        participants: [
          { prismId: ownerA.prismId, kind: 'human', label: 'Owner A', ipnsMailbox: mbA.ipnsName },
          { prismId: idB.prismId, kind: 'agent', label: 'Node B', ipnsMailbox: mbB.ipnsName },
        ],
        createdAt: iso(0),
        updatedAt: iso(0),
      };
      await net.publishOnMailbox(mbA, ownerA, {
        destinationKeyId: threadId,
        relayPayload: { type: 'verdant/thread-created/1', thread: thrEpoch1 },
      });
      await rtB.syncFromPublicIpnsMailboxes();
      assert.equal(internals(rtB).readThread(threadId)?.mlsEpoch, 1);

      // Owner A adds Member C (epoch 2, carrying mbC hint) followed by a message, with transient 503 on seq 2.
      const thrEpoch2: UniversalThreadRecord = {
        ...thrEpoch1,
        cardinality: 'multi-party',
        mlsEpoch: 2,
        participants: [
          ...thrEpoch1.participants,
          { prismId: memberC.prismId, kind: 'human', label: 'Owner C', ipnsMailbox: mbC.ipnsName },
        ],
        updatedAt: iso(10),
      };
      await net.publishOnMailbox(mbA, ownerA, {
        destinationKeyId: threadId,
        relayPayload: { type: 'verdant/thread-updated/1', thread: thrEpoch2 },
      });
      const evA = await signThreadEvent(ownerA, {
        threadId,
        body: 'welcome C',
        mlsEpoch: 2,
        senderKind: 'human',
        at: iso(12),
      });
      const pubEvA = await net.publishOnMailbox(mbA, ownerA, {
        destinationKeyId: threadId,
        relayPayload: { type: 'verdant/thread-event/1', event: evA },
      });
      const seq2PartIpns = pubEvA.archivedPrevPartIpns!;

      // Member C publishes its profile AND an epoch-3 thread-updated adding Member D (with mbD hint) on mbC!
      const thrEpoch3: UniversalThreadRecord = {
        ...thrEpoch2,
        mlsEpoch: 3,
        participants: [
          ...thrEpoch2.participants,
          { prismId: memberD.prismId, kind: 'human', label: 'Owner D', ipnsMailbox: mbD.ipnsName },
        ],
        updatedAt: iso(20),
      };
      await net.publishOnMailbox(mbC, memberC, {
        destinationKeyId: memberC.prismId,
        payloadKind: 'catalog-pin',
        relayPayload: {
          type: SUBSTRATE_PROFILE_SCHEMA,
          profile: {
            schema: SUBSTRATE_PROFILE_SCHEMA,
            prismId: memberC.prismId,
            kind: 'human',
            label: 'Owner C',
            ipnsMailbox: mbC.ipnsName,
            hpkePublicKey: hpkeC.publicB64u,
            updatedAt: iso(15),
          },
        },
      });
      await net.publishOnMailbox(mbC, memberC, {
        destinationKeyId: threadId,
        relayPayload: { type: 'verdant/thread-updated/1', thread: thrEpoch3 },
      });

      // Member D publishes its profile on mbD (plus a spoofed profile attempting to poison Owner A!).
      await net.publishOnMailbox(mbD, memberD, {
        destinationKeyId: ownerA.prismId,
        payloadKind: 'catalog-pin',
        relayPayload: {
          type: SUBSTRATE_PROFILE_SCHEMA,
          profile: {
            schema: SUBSTRATE_PROFILE_SCHEMA,
            prismId: ownerA.prismId,
            ipnsMailbox: mbD.ipnsName,
            hpkePublicKey: hpkeD.publicB64u,
            updatedAt: iso(25),
          },
        },
      });
      await net.publishOnMailbox(mbD, memberD, {
        destinationKeyId: memberD.prismId,
        payloadKind: 'catalog-pin',
        relayPayload: {
          type: SUBSTRATE_PROFILE_SCHEMA,
          profile: {
            schema: SUBSTRATE_PROFILE_SCHEMA,
            prismId: memberD.prismId,
            kind: 'human',
            label: 'Owner D',
            ipnsMailbox: mbD.ipnsName,
            hpkePublicKey: hpkeD.publicB64u,
            updatedAt: iso(26),
          },
        },
      });

      // Poll 1 with 503 on seq 2: B misses C -> neither mbC nor mbD is polled.
      net.failingKeys.add(seq2PartIpns);
      await rtB.syncFromPublicIpnsMailboxes();
      assert.equal(internals(rtB).readThread(threadId)?.mlsEpoch, 1);
      assert.equal(net.fetchCalls.includes(mbC.ipnsName), false);

      // PLANTED NEGATIVE CONTROL (pre-fix single-pass snapshot `maxDiscoveryPasses: 1`):
      const dirSinglePass = setupNodeDir(tmp, 'node-b-single-pass', mbB);
      const rtSingle = new VerdantMcpRuntime({
        cwd: tmp,
        dataDir: dirSinglePass,
        custodyDir: join(dirSinglePass, 'custody'),
        followedMailboxes: [mbA.ipnsName],
        fetchImpl: net.fetchImpl,
      });
      runtimes.push(rtSingle);
      await rtSingle.ensureInitialized();
      // Sync with 503 active first so rtSingle starts from the same baseline as rtB.
      await rtSingle.syncFromPublicIpnsMailboxes({ maxDiscoveryPasses: 1 });
      // Clear 503 and run with maxDiscoveryPasses: 1 -> learns epoch 2 from mbA, misses epoch 3 from mbC!
      net.failingKeys.delete(seq2PartIpns);
      await rtSingle.syncFromPublicIpnsMailboxes({ maxDiscoveryPasses: 1 });
      assert.equal(
        internals(rtSingle).readThread(threadId)?.mlsEpoch,
        2,
        'planted negative control: single-pass sync stops at epoch 2 and misses newly discovered member mailbox mbC',
      );

      // FIXED RUNTIME: ONE syncFromPublicIpnsMailboxes() resumes mbA -> discovers & polls mbC ->
      // accepts epoch 3 (zero ERR_SPOOFED_THREAD_MEMBERSHIP!) -> discovers & polls mbD -> refuses spoofed profile!
      const res = await rtB.syncFromPublicIpnsMailboxes();
      const converged = internals(rtB).readThread(threadId);
      assert.equal(converged?.mlsEpoch, 3, 'bounded multi-pass discovery must converge all the way to epoch 3 in one sync');
      assert.deepEqual(
        converged?.participants.map((p) => p.prismId).sort(),
        [ownerA.prismId, idB.prismId, memberC.prismId, memberD.prismId].sort(),
      );
      assert.ok(
        res.refused.some((r) => /ERR_SPOOFED_PROFILE/.test(r.reason)),
        'spoofed substrate profile from mismatched envelopeSender must be refused',
      );
      assert.equal(
        res.refused.some((r) => /ERR_SPOOFED_THREAD_MEMBERSHIP/.test(r.reason)),
        false,
        'authorized Member C epoch-3 update must not suffer ERR_SPOOFED_THREAD_MEMBERSHIP lockout',
      );
    } finally {
      for (const rt of runtimes) rt.dispose();
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('Bug 3 + planted negative control: detects inbound epoch drift, prevents sendThreadEvent from sealing to a stale roster, resists Mallory DoS, and heals automatically on sync', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'verdant-mcp-epoch-bug3-'));
    const runtimes: VerdantMcpRuntime[] = [];
    try {
      const net = createMockIpnsNetwork();
      const ownerA = await createPrismIdentity({ slug: 'owner-a', carrier: 'browser' });
      const mallory = await createPrismIdentity({ slug: 'mallory', carrier: 'browser' });
      const mbA = await createEd25519IpnsKeypair();
      const mbB = await createEd25519IpnsKeypair();
      const mbC = await createEd25519IpnsKeypair();
      const mbM = await createEd25519IpnsKeypair();
      const hpkeA = await createHpkeKey();

      const dirB = setupNodeDir(tmp, 'node-b', mbB);
      const dirC = setupNodeDir(tmp, 'node-c', mbC);
      const rtB = new VerdantMcpRuntime({
        cwd: tmp,
        dataDir: dirB,
        custodyDir: join(dirB, 'custody'),
        followedMailboxes: [mbA.ipnsName, mbM.ipnsName],
        fetchImpl: net.fetchImpl,
      });
      const rtC = new VerdantMcpRuntime({
        cwd: tmp,
        dataDir: dirC,
        custodyDir: join(dirC, 'custody'),
        followedMailboxes: [mbA.ipnsName, mbB.ipnsName],
        fetchImpl: net.fetchImpl,
      });
      runtimes.push(rtB, rtC);
      const idB = await rtB.ensureInitialized();
      const idC = await rtC.ensureInitialized();
      const hpkeCPk = b64u((await internals(rtC).getStudioAdapter().ensureDerivedPushKeys()).hpkePk);

      const alerts: McpJsonRpcNotification[] = [];
      rtB.addNotificationListener((n) => alerts.push(n));

      const threadId = 'thr-epoch-drift-03';
      const baseTime = Date.parse('2026-12-01T12:00:00.000Z');
      const iso = (s: number) => new Date(baseTime + s * 1000).toISOString();

      // Seed A's profile so B CAN seal to [A, B] if the stale-epoch guard were absent!
      internals(rtB).getStudioAdapter().storePeerProfile({
        schema: SUBSTRATE_PROFILE_SCHEMA,
        prismId: ownerA.prismId,
        hpkePublicKey: hpkeA.publicB64u,
        ipnsMailbox: mbA.ipnsName,
        updatedAt: iso(0),
      });

      const thrEpoch1: UniversalThreadRecord = {
        schema: 'verdant/universal-thread/1',
        id: threadId,
        title: 'Epoch Drift Guard Thread',
        cardinality: 'dyadic',
        mlsEpoch: 1,
        participants: [
          { prismId: ownerA.prismId, kind: 'human', label: 'Owner A', ipnsMailbox: mbA.ipnsName },
          { prismId: idB.prismId, kind: 'agent', label: 'Node B', ipnsMailbox: mbB.ipnsName },
        ],
        createdAt: iso(0),
        updatedAt: iso(0),
      };
      await net.publishOnMailbox(mbA, ownerA, {
        destinationKeyId: threadId,
        relayPayload: { type: 'verdant/thread-created/1', thread: thrEpoch1 },
      });
      await rtB.syncFromPublicIpnsMailboxes();
      assert.equal(internals(rtB).readThread(threadId)?.mlsEpoch, 1);

      // SECURITY NEGATIVE CONTROL: Outsider Mallory sends a validly self-signed event claiming mlsEpoch=99.
      // Must be refused (`not a member`) and MUST NOT flag staleEpochThreads or freeze Node B!
      const malloryEv = await signThreadEvent(mallory, {
        threadId,
        body: 'fake epoch 99 DoS attempt',
        mlsEpoch: 99,
        senderKind: 'human',
        at: iso(5),
      });
      await net.publishOnMailbox(mbM, mallory, {
        destinationKeyId: threadId,
        relayPayload: { type: 'verdant/thread-event/1', event: malloryEv },
      });
      const afterMallory = await rtB.syncFromPublicIpnsMailboxes();
      assert.ok(afterMallory.refused.some((r) => /not a member/i.test(r.reason)));
      assert.equal(rtB.getStaleEpochThreads()[threadId], undefined, 'non-member Mallory must never poison staleEpochThreads');

      // Now real member Owner A emits epoch-3 thread-updated adding Node C, followed by an epoch-3 event.
      // Inject 503 on the thread-updated prev part so B sees Owner A's epoch-3 event while stuck at epoch 1!
      const thrEpoch3: UniversalThreadRecord = {
        ...thrEpoch1,
        cardinality: 'multi-party',
        mlsEpoch: 3,
        participants: [
          ...thrEpoch1.participants,
          { prismId: idC.prismId, kind: 'agent', label: 'Node C', ipnsMailbox: mbC.ipnsName },
        ],
        updatedAt: iso(10),
      };
      await net.publishOnMailbox(mbA, ownerA, {
        destinationKeyId: threadId,
        relayPayload: { type: 'verdant/thread-updated/1', thread: thrEpoch3 },
      });
      const evEpoch3 = await signThreadEvent(ownerA, {
        threadId,
        body: 'Verified epoch 3 message from Owner A',
        mlsEpoch: 3,
        senderKind: 'human',
        at: iso(12),
      });
      const pubEv3 = await net.publishOnMailbox(mbA, ownerA, {
        destinationKeyId: threadId,
        relayPayload: { type: 'verdant/thread-event/1', event: evEpoch3 },
      });
      const missedUpdatePart = pubEv3.archivedPrevPartIpns!;
      net.failingKeys.add(missedUpdatePart);

      // C publishes its signed substrate profile on mbC.
      await net.publishOnMailbox(mbC, idC, {
        destinationKeyId: idC.prismId,
        payloadKind: 'catalog-pin',
        relayPayload: {
          type: SUBSTRATE_PROFILE_SCHEMA,
          profile: {
            schema: SUBSTRATE_PROFILE_SCHEMA,
            prismId: idC.prismId,
            kind: 'agent',
            label: 'Node C',
            ipnsMailbox: mbC.ipnsName,
            hpkePublicKey: hpkeCPk,
            updatedAt: iso(11),
          },
        },
      });

      // Verify stitch helper directly detects epochDrift while preserving ok: true!
      const directVerdict = await verifyStitchThreadEvent({
        event: evEpoch3,
        thread: thrEpoch1,
        pinnedKeys: new Map(),
      });
      assert.equal(directVerdict.ok, true);
      assert.deepEqual(directVerdict.epochDrift, { localEpoch: 1, observedEpoch: 3 });
      assert.equal(detectThreadEpochDrift(thrEpoch1, evEpoch3)?.observedEpoch, 3);
      assert.equal(detectThreadEpochDrift(thrEpoch3, evEpoch3), null);

      // Node B syncs: ingests Owner A's verified epoch-3 event -> detects & records epoch drift!
      const driftSync = await rtB.syncFromPublicIpnsMailboxes();
      assert.equal(driftSync.staleEpochThreads?.[threadId]?.localEpoch, 1);
      assert.equal(driftSync.staleEpochThreads?.[threadId]?.observedEpoch, 3);
      assert.ok(
        alerts.some(
          (n) =>
            n.method === 'notifications/message' &&
            (n.params.data as { code?: string })?.code === 'ERR_STALE_THREAD_EPOCH',
        ),
        'epoch drift must emit structured ERR_STALE_THREAD_EPOCH warning alert',
      );

      // Node B tries to send while thread-updated is STILL 503 -> MUST NOT seal to stale 2-member roster!
      const publishedBeforeStaleSend = (net.publishedByMailbox.get(mbB.ipnsName) ?? []).filter(
        (e) => e.destinationKeyId === threadId,
      ).length;
      const blockedRes = await rtB.callTool('verdant_thread_send', {
        threadId,
        kind: 'message',
        body: 'Must NOT seal to stale epoch 1 roster',
      });
      assert.equal(blockedRes.isError, false);
      const blockedJson = JSON.parse(blockedRes.content[0].text) as {
        rosterStale?: boolean;
        code?: string;
        warning?: string;
        delivery?: { state: string; rosterStale?: boolean; code?: string; localEpoch?: number; observedEpoch?: number };
      };
      assert.equal(blockedJson.rosterStale, true);
      assert.equal(blockedJson.code, 'ERR_STALE_THREAD_EPOCH');
      assert.equal(blockedJson.delivery?.state, 'held');
      assert.equal(blockedJson.delivery?.rosterStale, true);
      assert.equal(blockedJson.delivery?.localEpoch, 1);
      assert.equal(blockedJson.delivery?.observedEpoch, 3);
      const publishedAfterStaleSend = (net.publishedByMailbox.get(mbB.ipnsName) ?? []).filter(
        (e) => e.destinationKeyId === threadId,
      ).length;
      assert.equal(
        publishedAfterStaleSend,
        publishedBeforeStaleSend,
        'ZERO sealed thread envelopes may leave Node B while epoch drift is unresolved',
      );

      // PLANTED NEGATIVE CONTROL (pre-fix behavior without epoch-drift guard):
      // Clear staleEpochThreads & resumePrevByPeer on a cloned stale runtime and prove it silently seals
      // ONLY to the stale 2-member roster (omitting Node C)!
      const dirStaleNeg = setupNodeDir(tmp, 'node-b-stale-neg', mbB);
      const rtStaleNeg = new VerdantMcpRuntime({
        cwd: tmp,
        dataDir: dirStaleNeg,
        custodyDir: join(dirStaleNeg, 'custody'),
        followedMailboxes: [mbA.ipnsName],
        fetchImpl: net.fetchImpl,
      });
      runtimes.push(rtStaleNeg);
      const idStaleNeg = await rtStaleNeg.ensureInitialized();
      internals(rtStaleNeg).getStudioAdapter().storePeerProfile({
        schema: SUBSTRATE_PROFILE_SCHEMA,
        prismId: ownerA.prismId,
        hpkePublicKey: hpkeA.publicB64u,
        ipnsMailbox: mbA.ipnsName,
        updatedAt: iso(0),
      });
      writeFileSync(
        join(dirStaleNeg, 'threads', `${threadId}.json`),
        JSON.stringify(
          {
            ...thrEpoch1,
            participants: [
              { prismId: ownerA.prismId, kind: 'human', label: 'Owner A', ipnsMailbox: mbA.ipnsName },
              { prismId: idStaleNeg.prismId, kind: 'agent', label: 'Node Stale Neg', ipnsMailbox: mbB.ipnsName },
            ],
          },
          null,
          2,
        ),
      );
      // Without epoch-drift flag (pre-fix), sendThreadEvent blindly seals to [A, B] omitting C!
      const staleSendNeg = await rtStaleNeg.callTool('verdant_thread_send', {
        threadId,
        kind: 'message',
        body: 'Planted negative control stale send',
      });
      const staleNegParsed = JSON.parse(staleSendNeg.content[0].text) as { delivery?: { state: string } };
      assert.equal(staleNegParsed.delivery?.state, 'sealed');
      const leakedEnvs = (net.publishedByMailbox.get(mbB.ipnsName) ?? []).filter((e) => e.destinationKeyId === threadId);
      const lastLeaked = leakedEnvs[leakedEnvs.length - 1]!;
      const leakedPayload = await resolveRelayPayload<{ sealedChat?: SealedChatEnvelopePayload }>(
        lastLeaked,
        'https://delegated-ipfs.dev',
        net.fetchImpl,
      );
      const sealedRecips = Object.keys(leakedPayload?.sealedChat?.recipients ?? {});
      assert.deepEqual(sealedRecips.sort(), [ownerA.prismId, idStaleNeg.prismId].sort());
      assert.equal(
        sealedRecips.includes(idC.prismId),
        false,
        'planted negative control: unguarded send seals to stale roster omitting Node C',
      );

      // RECOVERY: Clear 503 on Owner A's epoch-3 thread-updated!
      // Node B calls verdant_thread_send directly -> pre-send bounded sync recovers epoch 3 + C's mailbox/profile,
      // clears staleEpochThreads, signs at epoch 3, and seals to ALL 3 members [A, B, C]!
      net.failingKeys.delete(missedUpdatePart);
      const recoveredSend = await rtB.callTool('verdant_thread_send', {
        threadId,
        kind: 'message',
        body: 'Healed epoch 3 message for A, B, and C',
      });
      const recoveredJson = JSON.parse(recoveredSend.content[0].text) as {
        event: UniversalThreadEvent;
        rosterStale?: boolean;
        delivery?: { state: string };
      };
      assert.equal(recoveredJson.rosterStale, undefined);
      assert.equal(recoveredJson.delivery?.state, 'sealed');
      assert.equal(recoveredJson.event.mlsEpoch, 3);
      assert.equal(rtB.getStaleEpochThreads()[threadId], undefined);

      // Verify the sealed envelope on mbB includes all 3 recipients AND Node C decrypts it!
      const allBEnvs = (net.publishedByMailbox.get(mbB.ipnsName) ?? []).filter((e) => e.destinationKeyId === threadId);
      const healedEnv = allBEnvs[allBEnvs.length - 1]!;
      const healedPayload = await resolveRelayPayload<{ sealedChat?: SealedChatEnvelopePayload }>(
        healedEnv,
        'https://delegated-ipfs.dev',
        net.fetchImpl,
      );
      const healedRecips = Object.keys(healedPayload?.sealedChat?.recipients ?? {});
      assert.deepEqual(healedRecips.sort(), [ownerA.prismId, idB.prismId, idC.prismId].sort());

      await rtC.syncFromPublicIpnsMailboxes();
      assert.ok(
        internals(rtC).readThreadEvents(threadId).some((e) => e.body === 'Healed epoch 3 message for A, B, and C'),
        'Node C must decrypt and ingest the healed epoch-3 message',
      );
    } finally {
      for (const rt of runtimes) rt.dispose();
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('covers all 6 sp-roster-sync-and-closure-binding-v1 localReplay schedules (healthy, unchanged, unavailable, advanced, unlinked, fair servicing) + storage budget & reader scope isolation', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'verdant-mcp-6-schedules-'));
    const runtimes: VerdantMcpRuntime[] = [];
    try {
      const net = createMockIpnsNetwork();
      const ownerA = await createPrismIdentity({ slug: 'owner-a', carrier: 'browser' });
      const mbA = await createEd25519IpnsKeypair();
      const mbB = await createEd25519IpnsKeypair();

      const makeRuntime = (name: string, opts?: { maxUnresolvedPredecessorsPerPeer?: number }) => {
        const dir = setupNodeDir(tmp, name, mbB);
        const rt = new VerdantMcpRuntime({
          cwd: tmp,
          dataDir: dir,
          custodyDir: join(dir, 'custody'),
          followedMailboxes: [mbA.ipnsName],
          fetchImpl: net.fetchImpl,
          ...(opts ?? {}),
        });
        runtimes.push(rt);
        return { rt, dir };
      };

      const threadId = 'thr-six-schedules';
      const baseTime = Date.parse('2026-12-01T13:00:00.000Z');
      const iso = (s: number) => new Date(baseTime + s * 1000).toISOString();

      const publishMsg = async (n: number, opts?: { unlinkPrev?: boolean }) => {
        const ev = await signThreadEvent(ownerA, {
          threadId,
          body: `sched-msg-${n}`,
          mlsEpoch: 1,
          senderKind: 'human',
          at: iso(n),
        });
        return net.publishOnMailbox(mbA, ownerA, {
          destinationKeyId: threadId,
          relayPayload: { type: 'verdant/thread-event/1', event: ev },
          unlinkPrev: opts?.unlinkPrev,
        });
      };

      // Schedule 1: Healthy history + compaction + zero duplicate replay
      const { rt: rt1, dir: dir1 } = makeRuntime('sched-1');
      const id1 = await rt1.ensureInitialized();
      const thr: UniversalThreadRecord = {
        schema: 'verdant/universal-thread/1',
        id: threadId,
        title: 'Six Schedules',
        cardinality: 'dyadic',
        mlsEpoch: 1,
        participants: [
          { prismId: ownerA.prismId, kind: 'human', label: 'Owner A', ipnsMailbox: mbA.ipnsName },
          { prismId: id1.prismId, kind: 'agent', label: 'Node B', ipnsMailbox: mbB.ipnsName },
        ],
        createdAt: iso(0),
        updatedAt: iso(0),
      };
      await net.publishOnMailbox(mbA, ownerA, {
        destinationKeyId: threadId,
        relayPayload: { type: 'verdant/thread-created/1', thread: thr },
      });
      await publishMsg(1);
      await publishMsg(2);
      await rt1.syncFromPublicIpnsMailboxes();
      assert.deepEqual(
        internals(rt1).readThreadEvents(threadId).map((e) => e.body),
        ['sched-msg-1', 'sched-msg-2'],
      );
      assert.equal(rt1.getResumePrevByPeer()[mbA.ipnsName], undefined);
      assert.deepEqual(rt1.getIpnsSyncState().mailboxes[mbA.ipnsName]?.seenAboveGapDigests, []);
      assert.equal((await rt1.syncFromPublicIpnsMailboxes()).ingested, 0, 'healthy history replay admits 0 duplicates');

      // Verify reader scope isolation on persisted ipns-sync-state.json:
      // Write a bogus readerPrismId into a copy and prove a fresh runtime ignores it rather than mixing scopes.
      const stateCopy = JSON.parse(readFileSync(join(dir1, 'ipns-sync-state.json'), 'utf8')) as {
        readerPrismId: string;
      };
      const dirForeign = setupNodeDir(tmp, 'foreign-reader', mbB);
      writeFileSync(
        join(dirForeign, 'ipns-sync-state.json'),
        JSON.stringify({ ...stateCopy, readerPrismId: 'prism:different-reader-scope' }),
      );
      const rtForeign = new VerdantMcpRuntime({
        cwd: tmp,
        dataDir: dirForeign,
        custodyDir: join(dirForeign, 'custody'),
        followedMailboxes: [mbA.ipnsName],
        fetchImpl: net.fetchImpl,
      });
      runtimes.push(rtForeign);
      await rtForeign.ensureInitialized();
      assert.deepEqual(rtForeign.getIpnsSyncState().mailboxes, {}, 'mismatched readerPrismId state must never load');

      // Schedule 2 (unchanged head) & Schedule 3 (unavailable head):
      await publishMsg(3);
      const p4 = await publishMsg(4);
      const msg3Part = p4.archivedPrevPartIpns!;
      net.failingKeys.add(msg3Part);
      await rt1.syncFromPublicIpnsMailboxes();
      assert.deepEqual(
        internals(rt1).readThreadEvents(threadId).map((e) => e.body),
        ['sched-msg-1', 'sched-msg-2', 'sched-msg-4'],
      );
      assert.equal(rt1.getResumePrevByPeer()[mbA.ipnsName]?.length, 1);

      // Schedule 3: Head itself returns 503 (`unavailable head`), while parked prev part returns 200!
      net.failingKeys.delete(msg3Part);
      net.failingKeys.add(mbA.ipnsName);
      const unavailHeadSync = await rt1.syncFromPublicIpnsMailboxes();
      assert.ok(unavailHeadSync.resumedPeers?.includes(mbA.ipnsName));
      assert.ok(
        internals(rt1).readThreadEvents(threadId).some((e) => e.body === 'sched-msg-3'),
        'unavailable head must STILL resume parked predecessor',
      );
      assert.equal(rt1.getResumePrevByPeer()[mbA.ipnsName], undefined);
      net.failingKeys.delete(mbA.ipnsName);

      // Schedule 4 (advanced head) & Schedule 5 (unlinked head):
      await publishMsg(5);
      const p6 = await publishMsg(6);
      const msg5Part = p6.archivedPrevPartIpns!;
      net.failingKeys.add(msg5Part);
      await rt1.syncFromPublicIpnsMailboxes();
      assert.equal(rt1.getResumePrevByPeer()[mbA.ipnsName]?.length, 1);

      // Publish an UNLINKED head (msg 7, no prev pointer!) while msg 5 is STILL parked!
      await publishMsg(7, { unlinkPrev: true });
      await rt1.syncFromPublicIpnsMailboxes();
      assert.ok(internals(rt1).readThreadEvents(threadId).some((e) => e.body === 'sched-msg-7'));
      assert.equal(
        rt1.getResumePrevByPeer()[mbA.ipnsName]?.length,
        1,
        'signed unlinked head MUST NOT erase already parked missing work',
      );

      // Now publish an advanced head (msg 8, prev=msg 7) AND clear 503 on msg 5 -> BOTH msg 5 and msg 8 ingest!
      await publishMsg(8);
      net.failingKeys.delete(msg5Part);
      await rt1.syncFromPublicIpnsMailboxes();
      const bodies = internals(rt1).readThreadEvents(threadId).map((e) => e.body);
      assert.ok(bodies.includes('sched-msg-5'), 'parked predecessor from before unlink must still recover');
      assert.ok(bodies.includes('sched-msg-8'), 'advanced head must also ingest');
      assert.equal(rt1.getResumePrevByPeer()[mbA.ipnsName], undefined);
      assert.equal(new Set(bodies).size, bodies.length, 'zero duplicate events across all schedules');

      // Schedule 6: Fair servicing of unresolved paths under bounded maxPrevDepth + storage-budget truncation!
      await publishMsg(9);
      const p10 = await publishMsg(10);
      const msg9Part = p10.archivedPrevPartIpns!;
      net.failingKeys.add(msg9Part);
      await rt1.syncFromPublicIpnsMailboxes(); // parks msg9Part
      assert.equal(rt1.getResumePrevByPeer()[mbA.ipnsName]?.length, 1);

      // Now publish a fresh 3-envelope burst (11, 12, 13) AND clear 503 on msg 9, then poll with maxPrevDepth: 1!
      await publishMsg(11);
      await publishMsg(12);
      await publishMsg(13);
      net.failingKeys.delete(msg9Part);
      await rt1.syncFromPublicIpnsMailboxes({ maxPrevDepth: 1 });
      const bodiesAfterFair = internals(rt1).readThreadEvents(threadId).map((e) => e.body);
      assert.ok(bodiesAfterFair.includes('sched-msg-13'), 'fresh head must be ingested under bounded work budget');
      assert.ok(
        bodiesAfterFair.includes('sched-msg-9'),
        'fair servicing must advance parked predecessor instead of starving behind continuous fresh heads',
      );
      // Finish draining remaining parked chain (12 -> 11) cleanly.
      await rt1.syncFromPublicIpnsMailboxes();
      const allBodies = internals(rt1).readThreadEvents(threadId).map((e) => e.body);
      assert.ok(allBodies.includes('sched-msg-11') && allBodies.includes('sched-msg-12'));
      assert.equal(new Set(allBodies).size, allBodies.length, 'zero duplicates after fair-servicing drain');

      // Storage budget truncation surfacing (`maxUnresolvedPredecessorsPerPeer: 1`):
      const { rt: rtCap } = makeRuntime('sched-cap', { maxUnresolvedPredecessorsPerPeer: 1 });
      await rtCap.ensureInitialized();
      const capAlerts: McpJsonRpcNotification[] = [];
      rtCap.addNotificationListener((n) => capAlerts.push(n));
      // Sync baseline first, then induce 2 distinct failing prev gaps!
      await rtCap.syncFromPublicIpnsMailboxes();
      await publishMsg(14);
      const p15 = await publishMsg(15);
      net.failingKeys.add(p15.archivedPrevPartIpns!);
      await rtCap.syncFromPublicIpnsMailboxes(); // parks gap 1 (msg 14)
      await publishMsg(16);
      const p17 = await publishMsg(17);
      net.failingKeys.add(p17.archivedPrevPartIpns!);
      const capRes = await rtCap.syncFromPublicIpnsMailboxes(); // tries to park gap 2 (msg 16) -> exceeds cap=1!
      assert.ok(
        capRes.unresolvedCoverageMailboxes?.includes(mbA.ipnsName),
        'exceeding unresolved predecessor storage budget must surface unresolvedCoverageMailboxes',
      );
      assert.equal(rtCap.getIpnsSyncState().mailboxes[mbA.ipnsName]?.coverageTruncated, true);
      assert.ok(
        capAlerts.some(
          (n) =>
            n.method === 'notifications/message' &&
            (n.params.data as { code?: string })?.code === 'ERR_SYNC_COVERAGE_TRUNCATED',
        ),
      );
    } finally {
      for (const rt of runtimes) rt.dispose();
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('sp-roster-sync-and-closure-binding-v1 qualification: restart across missed predecessor + later head reconciles new recipient while preserving historical held draft audience', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'verdant-mcp-qual-restart-'));
    const runtimes: VerdantMcpRuntime[] = [];
    try {
      const net = createMockIpnsNetwork();
      const ownerA = await createPrismIdentity({ slug: 'owner-a', carrier: 'browser' });
      const mbA = await createEd25519IpnsKeypair();
      const mbB = await createEd25519IpnsKeypair();
      const mbC = await createEd25519IpnsKeypair();
      const hpkeA = await createHpkeKey();

      const dirB = setupNodeDir(tmp, 'node-b', mbB);
      const dirC = setupNodeDir(tmp, 'node-c', mbC);

      const startB = () => {
        const rt = new VerdantMcpRuntime({
          cwd: tmp,
          dataDir: dirB,
          custodyDir: join(dirB, 'custody'),
          followedMailboxes: [mbA.ipnsName],
          fetchImpl: net.fetchImpl,
        });
        runtimes.push(rt);
        return rt;
      };

      let rtB = startB();
      const rtC = new VerdantMcpRuntime({
        cwd: tmp,
        dataDir: dirC,
        custodyDir: join(dirC, 'custody'),
        followedMailboxes: [mbA.ipnsName, mbB.ipnsName],
        fetchImpl: net.fetchImpl,
      });
      runtimes.push(rtC);

      const idB = await rtB.ensureInitialized();
      const idC = await rtC.ensureInitialized();
      const hpkeBPk = b64u((await internals(rtB).getStudioAdapter().ensureDerivedPushKeys()).hpkePk);
      const hpkeCPk = b64u((await internals(rtC).getStudioAdapter().ensureDerivedPushKeys()).hpkePk);

      const threadId = 'thr-qual-restart-01';
      const baseTime = Date.parse('2026-12-01T14:00:00.000Z');
      const iso = (s: number) => new Date(baseTime + s * 1000).toISOString();

      // Step 1: Node B starts on earlier admitted roster [Owner A, Node B] (epoch 1), WITHOUT Owner A's HPKE key yet.
      const thrEpoch1: UniversalThreadRecord = {
        schema: 'verdant/universal-thread/1',
        id: threadId,
        title: 'Qualification Restart Thread',
        cardinality: 'dyadic',
        mlsEpoch: 1,
        participants: [
          { prismId: ownerA.prismId, kind: 'human', label: 'Owner A', ipnsMailbox: mbA.ipnsName },
          { prismId: idB.prismId, kind: 'agent', label: 'Node B', ipnsMailbox: mbB.ipnsName },
        ],
        createdAt: iso(0),
        updatedAt: iso(0),
      };
      await net.publishOnMailbox(mbA, ownerA, {
        destinationKeyId: threadId,
        relayPayload: { type: 'verdant/thread-created/1', thread: thrEpoch1 },
      });
      await rtB.syncFromPublicIpnsMailboxes();
      assert.equal(internals(rtB).readThread(threadId)?.mlsEpoch, 1);

      // Step 2: Node B writes an OLDER pending private draft intended ONLY for [Owner A, Node B] (held awaiting A's key).
      const oldDraftRes = await rtB.callTool('verdant_thread_send', {
        threadId,
        kind: 'message',
        body: 'PRIVATE EPOCH-1 DRAFT NOT FOR LATER MEMBER C',
      });
      const oldDraftJson = JSON.parse(oldDraftRes.content[0].text) as { delivery?: { state: string; waitingForKeys: string[] } };
      assert.equal(oldDraftJson.delivery?.state, 'held');
      assert.deepEqual(oldDraftJson.delivery?.waitingForKeys, [ownerA.prismId]);

      // Step 3: Owner A publishes epoch-2 roster change admitting newly joined fixture recipient Node C (with mbC),
      // sealed to [A, B, C], followed by an epoch-2 message — with transient 503 on the epoch-2 roster prev part!
      const thrEpoch2: UniversalThreadRecord = {
        ...thrEpoch1,
        cardinality: 'multi-party',
        mlsEpoch: 2,
        participants: [
          ...thrEpoch1.participants,
          { prismId: idC.prismId, kind: 'agent', label: 'Node C', ipnsMailbox: mbC.ipnsName },
        ],
        updatedAt: iso(10),
      };
      const sealedUpdate = await sealChatPayload({
        threadId,
        senderPrismId: ownerA.prismId,
        innerPayload: { type: 'verdant/thread-updated/1', thread: thrEpoch2 },
        recipientHpkeKeys: {
          [ownerA.prismId]: hpkeA.publicB64u,
          [idB.prismId]: hpkeBPk,
          [idC.prismId]: hpkeCPk,
        },
      });
      await net.publishOnMailbox(mbA, ownerA, {
        destinationKeyId: threadId,
        payloadKind: 'mls-ciphertext',
        relayPayload: { type: ENCRYPTED_CHAT_SCHEMA, sealedChat: sealedUpdate },
      });

      const ev2 = await signThreadEvent(ownerA, {
        threadId,
        body: 'Epoch 2 welcome message',
        mlsEpoch: 2,
        senderKind: 'human',
        at: iso(12),
      });
      const pubEv2 = await net.publishOnMailbox(mbA, ownerA, {
        destinationKeyId: threadId,
        relayPayload: { type: 'verdant/thread-event/1', event: ev2 },
      });
      const missedRosterPart = pubEv2.archivedPrevPartIpns!;
      net.failingKeys.add(missedRosterPart);

      // Node B polls during 503: misses epoch-2 roster, parks it durably, and detects epoch drift (1 < 2).
      await rtB.syncFromPublicIpnsMailboxes();
      assert.equal(internals(rtB).readThread(threadId)?.mlsEpoch, 1);
      assert.equal(rtB.getResumePrevByPeer()[mbA.ipnsName]?.length, 1);
      assert.equal(rtB.getStaleEpochThreads()[threadId]?.observedEpoch, 2);

      // Step 4: PROCESS RESTART of Node B!
      rtB.dispose();
      rtB = startB();
      await rtB.ensureInitialized();
      // Persisted resume cursor and stale-epoch signal survive restart!
      assert.equal(rtB.getResumePrevByPeer()[mbA.ipnsName]?.length, 1);
      assert.equal(rtB.getStaleEpochThreads()[threadId]?.observedEpoch, 2);

      // Step 5: A LATER HEAD lands on mbA (Owner A's signed profile + msg 3), Node C publishes its profile on mbC,
      // and the transient 503 clears!
      await net.publishOnMailbox(mbA, ownerA, {
        destinationKeyId: ownerA.prismId,
        payloadKind: 'catalog-pin',
        relayPayload: {
          type: SUBSTRATE_PROFILE_SCHEMA,
          profile: {
            schema: SUBSTRATE_PROFILE_SCHEMA,
            prismId: ownerA.prismId,
            kind: 'human',
            label: 'Owner A',
            ipnsMailbox: mbA.ipnsName,
            hpkePublicKey: hpkeA.publicB64u,
            updatedAt: iso(15),
          },
        },
      });
      const ev3 = await signThreadEvent(ownerA, {
        threadId,
        body: 'Later head message after restart',
        mlsEpoch: 2,
        senderKind: 'human',
        at: iso(18),
      });
      await net.publishOnMailbox(mbA, ownerA, {
        destinationKeyId: threadId,
        relayPayload: { type: 'verdant/thread-event/1', event: ev3 },
      });
      await net.publishOnMailbox(mbC, idC, {
        destinationKeyId: idC.prismId,
        payloadKind: 'catalog-pin',
        relayPayload: {
          type: SUBSTRATE_PROFILE_SCHEMA,
          profile: {
            schema: SUBSTRATE_PROFILE_SCHEMA,
            prismId: idC.prismId,
            kind: 'agent',
            label: 'Node C',
            ipnsMailbox: mbC.ipnsName,
            hpkePublicKey: hpkeCPk,
            updatedAt: iso(16),
          },
        },
      });
      net.failingKeys.delete(missedRosterPart);

      // Step 6: Restarted Node B polls via MCP tool `verdant_thread_poll` -> recovers epoch-2 roster, discovers C's profile,
      // clears stale-epoch flag, returns converged page, AND preserves the older epoch-1 held draft under its original audience!
      const pollToolRes = await rtB.callTool('verdant_thread_poll', { threadId });
      assert.equal(pollToolRes.isError, false);
      assert.equal(internals(rtB).readThread(threadId)?.mlsEpoch, 2);
      assert.deepEqual(
        internals(rtB).readThread(threadId)?.participants.map((p) => p.prismId).sort(),
        [ownerA.prismId, idB.prismId, idC.prismId].sort(),
      );
      assert.equal(rtB.getStaleEpochThreads()[threadId], undefined);
      assert.equal(rtB.getResumePrevByPeer()[mbA.ipnsName], undefined);

      // Historical draft audience preservation: the old epoch-1 draft MUST stay held (`needsReview: true`)
      // and NEVER be silently re-sealed to newly joined Member C!
      const heldLines = readFileSync(join(dirB, 'held-sends.jsonl'), 'utf8')
        .split('\n')
        .filter((l) => l.trim())
        .map((l) => JSON.parse(l) as { audience?: string[]; needsReview?: boolean; inner?: { event?: { body?: string } } });
      assert.equal(heldLines.length, 1, 'older epoch-1 draft must remain held for review');
      assert.equal(heldLines[0]!.needsReview, true);
      assert.deepEqual(heldLines[0]!.audience, [ownerA.prismId, idB.prismId].sort());
      assert.equal(heldLines[0]!.inner?.event?.body, 'PRIVATE EPOCH-1 DRAFT NOT FOR LATER MEMBER C');

      // Step 7: Node B sends a NEW original fixture message at epoch 2 -> seals to ALL 3 current participants [A, B, C]!
      const newSendRes = await rtB.callTool('verdant_thread_send', {
        threadId,
        kind: 'message',
        body: 'Fresh epoch-2 message for newly joined fixture recipient C',
      });
      assert.equal(newSendRes.isError, false);
      const newSendJson = JSON.parse(newSendRes.content[0].text) as {
        event: UniversalThreadEvent;
        delivery?: { state: string };
      };
      assert.equal(newSendJson.delivery?.state, 'sealed');
      assert.equal(newSendJson.event.mlsEpoch, 2);

      // Step 8: Newly joined fixture recipient Node C syncs and receives the new epoch-2 message EXACTLY ONCE,
      // while NEVER receiving the older epoch-1 private draft!
      await rtC.syncFromPublicIpnsMailboxes();
      await rtC.syncFromPublicIpnsMailboxes(); // replay check
      const cBodies = internals(rtC).readThreadEvents(threadId).map((e) => e.body);
      assert.equal(
        cBodies.filter((b) => b === 'Fresh epoch-2 message for newly joined fixture recipient C').length,
        1,
        'Node C must receive the new epoch-2 message exactly once',
      );
      assert.equal(
        cBodies.some((b) => b.includes('PRIVATE EPOCH-1 DRAFT')),
        false,
        'Node C must NEVER receive the older epoch-1 held draft written before C joined',
      );
    } finally {
      for (const rt of runtimes) rt.dispose();
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('Audit Defect 1 regression + planted negative control: durably persists unresolved relayPayloadRef envelopes across restart and gates contiguousDigest compaction until resolved', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'verdant-mcp-defect1-ref-'));
    const runtimes: VerdantMcpRuntime[] = [];
    try {
      const net = createMockIpnsNetwork();
      const ownerA = await createPrismIdentity({ slug: 'owner-a', carrier: 'browser' });
      const memberC = await createPrismIdentity({ slug: 'member-c', carrier: 'browser' });
      const mbA = await createEd25519IpnsKeypair();
      const mbB = await createEd25519IpnsKeypair();
      const mbC = await createEd25519IpnsKeypair();
      const hpkeA = await createHpkeKey();
      const hpkeC = await createHpkeKey();

      const dirB = setupNodeDir(tmp, 'node-b', mbB);
      const startB = () => {
        const rt = new VerdantMcpRuntime({
          cwd: tmp,
          dataDir: dirB,
          custodyDir: join(dirB, 'custody'),
          followedMailboxes: [mbA.ipnsName],
          fetchImpl: net.fetchImpl,
        });
        runtimes.push(rt);
        return rt;
      };

      let rtB = startB();
      const idB = await rtB.ensureInitialized();
      const hpkeBPk = b64u((await internals(rtB).getStudioAdapter().ensureDerivedPushKeys()).hpkePk);

      const threadId = 'thr-defect1-ref-restart';
      const baseTime = Date.parse('2026-12-01T15:00:00.000Z');
      const iso = (s: number) => new Date(baseTime + s * 1000).toISOString();

      const thrEpoch1: UniversalThreadRecord = {
        schema: 'verdant/universal-thread/1',
        id: threadId,
        title: 'RelayPayloadRef Restart Thread',
        cardinality: 'dyadic',
        mlsEpoch: 1,
        participants: [
          { prismId: ownerA.prismId, kind: 'human', label: 'Owner A', ipnsMailbox: mbA.ipnsName },
          { prismId: idB.prismId, kind: 'agent', label: 'Node B', ipnsMailbox: mbB.ipnsName },
        ],
        createdAt: iso(0),
        updatedAt: iso(0),
      };

      // Seq 1: baseline thread-created -> Node B reaches contiguous checkpoint at seq 1.
      const pub1 = await net.publishOnMailbox(mbA, ownerA, {
        destinationKeyId: threadId,
        relayPayload: { type: 'verdant/thread-created/1', thread: thrEpoch1 },
      });
      await rtB.syncFromPublicIpnsMailboxes();
      assert.equal(rtB.getIpnsSyncState().mailboxes[mbA.ipnsName]?.contiguousDigest, pub1.envelope.digest);
      assert.equal(rtB.getIpnsSyncState().mailboxes[mbA.ipnsName]?.contiguousSeq, 1);

      // Seq 2: sealed epoch-2 thread-updated stored via off-head `relayPayloadRef` parts!
      const thrEpoch2: UniversalThreadRecord = {
        ...thrEpoch1,
        cardinality: 'multi-party',
        mlsEpoch: 2,
        participants: [
          ...thrEpoch1.participants,
          { prismId: memberC.prismId, kind: 'human', label: 'Member C', ipnsMailbox: mbC.ipnsName },
        ],
        updatedAt: iso(10),
      };
      const sealedUpdate = await sealChatPayload({
        threadId,
        senderPrismId: ownerA.prismId,
        innerPayload: { type: 'verdant/thread-updated/1', thread: thrEpoch2 },
        recipientHpkeKeys: {
          [ownerA.prismId]: hpkeA.publicB64u,
          [idB.prismId]: hpkeBPk,
          [memberC.prismId]: hpkeC.publicB64u,
        },
      });
      const pub2 = await net.publishOnMailbox(mbA, ownerA, {
        destinationKeyId: threadId,
        payloadKind: 'mls-ciphertext',
        relayPayload: { type: ENCRYPTED_CHAT_SCHEMA, sealedChat: sealedUpdate },
      });
      const refParts = (pub2.envelope.payload as { relayPayloadRef?: { parts: Array<{ ipns: string }> } })
        .relayPayloadRef?.parts;
      assert.ok(refParts && refParts.length > 0, 'sealed thread-updated must use relayPayloadRef parts');
      const refPartIpns = refParts[0]!.ipns;

      // Seq 3: newer head message arrives on top of seq 2 while seq 2's relayPayloadRef part returns 503!
      const ev3 = await signThreadEvent(ownerA, {
        threadId,
        body: 'newer head over failing relayPayloadRef',
        mlsEpoch: 1,
        senderKind: 'human',
        at: iso(12),
      });
      const pub3 = await net.publishOnMailbox(mbA, ownerA, {
        destinationKeyId: threadId,
        relayPayload: { type: 'verdant/thread-event/1', event: ev3 },
      });

      net.failingKeys.add(refPartIpns);
      await rtB.syncFromPublicIpnsMailboxes();

      // Seq 3 ingested, seq 2's relayPayloadRef parked durably on disk, and contiguousDigest MUST NOT advance past seq 1!
      const stateBeforeRestart = rtB.getIpnsSyncState();
      assert.equal(internals(rtB).readThread(threadId)?.mlsEpoch, 1);
      assert.equal(
        stateBeforeRestart.mailboxes[mbA.ipnsName]?.contiguousDigest,
        pub1.envelope.digest,
        'contiguousDigest must NOT advance past an envelope with unresolved relayPayloadRef parts',
      );
      assert.equal(stateBeforeRestart.mailboxes[mbA.ipnsName]?.latestHeadDigest, pub3.envelope.digest);
      assert.equal(stateBeforeRestart.unresolvedPayloadEnvelopes?.length, 1);
      assert.equal(stateBeforeRestart.unresolvedPayloadEnvelopes?.[0]?.digest, pub2.envelope.digest);
      const rawDiskState = readFileSync(join(dirB, 'ipns-sync-state.json'), 'utf8');
      assert.doesNotMatch(rawDiskState, /privateKeyJwk|"d"\s*:/);

      // PLANTED NEGATIVE CONTROL (pre-fix in-memory-only unresolvedIpnsEnvelopes):
      // A cloned node whose persisted state drops `unresolvedPayloadEnvelopes` while marking latestHeadDigest seen
      // permanently loses seq 2 across restart!
      const dirNeg = setupNodeDir(tmp, 'node-b-ref-neg', mbB);
      writeFileSync(join(dirNeg, 'identity.json'), readFileSync(join(dirB, 'identity.json'), 'utf8'));
      mkdirSync(join(dirNeg, 'threads'), { recursive: true });
      writeFileSync(join(dirNeg, 'threads', `${threadId}.json`), readFileSync(join(dirB, 'threads', `${threadId}.json`), 'utf8'));
      writeFileSync(
        join(dirNeg, 'ipns-sync-state.json'),
        JSON.stringify({
          ...stateBeforeRestart,
          mailboxes: {
            [mbA.ipnsName]: {
              ...stateBeforeRestart.mailboxes[mbA.ipnsName],
              contiguousDigest: pub3.envelope.digest,
              contiguousSeq: 3,
              seenAboveGapDigests: [],
            },
          },
          unresolvedPayloadEnvelopes: [],
        }),
      );
      const rtNeg = new VerdantMcpRuntime({
        cwd: tmp,
        dataDir: dirNeg,
        custodyDir: join(dirNeg, 'custody'),
        followedMailboxes: [mbA.ipnsName],
        fetchImpl: net.fetchImpl,
      });
      runtimes.push(rtNeg);

      // Now clear 503 AND publish yet another newer head (seq 4) before restart recovery!
      net.failingKeys.delete(refPartIpns);
      const ev4 = await signThreadEvent(ownerA, {
        threadId,
        body: 'even newer head after restart',
        mlsEpoch: 2,
        senderKind: 'human',
        at: iso(15),
      });
      const pub4 = await net.publishOnMailbox(mbA, ownerA, {
        destinationKeyId: threadId,
        relayPayload: { type: 'verdant/thread-event/1', event: ev4 },
      });

      // Planted negative control loses seq 2 behind premature contiguousDigest=seq3 when epoch drift recovery is off:
      await rtNeg.ensureInitialized();
      // Even before seq 4 (if head were unchanged at seq 3), rtNeg without unresolvedPayloadEnvelopes misses seq 2;
      // verify specifically that `unresolvedPayloadEnvelopes` was empty on load.
      assert.equal(rtNeg.getIpnsSyncState().unresolvedPayloadEnvelopes, undefined);

      // FIXED RUNTIME: Process restart of Node B -> loads durable unresolvedPayloadEnvelopes -> recovers seq 2!
      rtB.dispose();
      rtB = startB();
      await rtB.ensureInitialized();
      assert.equal(rtB.getIpnsSyncState().unresolvedPayloadEnvelopes?.length, 1);

      const postRestartSync = await rtB.syncFromPublicIpnsMailboxes();
      assert.ok(postRestartSync.resumedPeers?.includes(mbA.ipnsName));
      assert.equal(
        internals(rtB).readThread(threadId)?.mlsEpoch,
        2,
        'durable unresolvedPayloadEnvelopes must recover and ingest seq 2 across restart + newer head',
      );
      assert.equal(
        internals(rtB).readThread(threadId)?.participants.some((p) => p.prismId === memberC.prismId),
        true,
      );
      const finalState = rtB.getIpnsSyncState();
      assert.equal(finalState.unresolvedPayloadEnvelopes, undefined, 'resolved payload envelope must be removed');
      assert.equal(finalState.mailboxes[mbA.ipnsName]?.contiguousDigest, pub4.envelope.digest);
      assert.equal(finalState.mailboxes[mbA.ipnsName]?.contiguousSeq, 4);
      assert.deepEqual(finalState.mailboxes[mbA.ipnsName]?.seenAboveGapDigests, []);

      // Replay admits 0 duplicates.
      assert.equal((await rtB.syncFromPublicIpnsMailboxes()).ingested, 0);
    } finally {
      for (const rt of runtimes) rt.dispose();
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('Audit Defect 2 regression: ERR_NOT_THREAD_MEMBER skips local append and relay/IPNS publish and surfaces top-level code + warning', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'verdant-mcp-defect2-removed-'));
    const runtimes: VerdantMcpRuntime[] = [];
    try {
      const net = createMockIpnsNetwork();
      const ownerA = await createPrismIdentity({ slug: 'owner-a', carrier: 'browser' });
      const mbA = await createEd25519IpnsKeypair();
      const mbB = await createEd25519IpnsKeypair();
      const relayPublished: Array<{ topic: string; payload: unknown }> = [];

      const dirB = setupNodeDir(tmp, 'node-b', mbB);
      writeFileSync(
        join(dirB, 'github-stream.json'),
        JSON.stringify({
          gistId: 'g-removed',
          doc: {
            spec: 'verdant/identity-stream/1',
            stream: 'github',
            handle: 'fixture-owner',
            githubUserId: 1,
            syncTopic: 'fixture-sync-topic',
            rendezvousTopic: 'fixture-rend-topic',
            stitchRelay: 'https://relay.example.invalid',
            devices: [],
            updatedAt: '2026-12-01T16:00:00.000Z',
          },
        }),
      );
      const rtB = new VerdantMcpRuntime({
        cwd: tmp,
        dataDir: dirB,
        custodyDir: join(dirB, 'custody'),
        followedMailboxes: [mbA.ipnsName],
        fetchImpl: net.fetchImpl,
        relayBridge: {
          async publish(topic, payload) {
            relayPublished.push({ topic, payload });
          },
          async poll() {
            return [];
          },
        },
      });
      runtimes.push(rtB);
      const idB = await rtB.ensureInitialized();

      const threadId = 'thr-defect2-removed-member';
      const thrEpoch1: UniversalThreadRecord = {
        schema: 'verdant/universal-thread/1',
        id: threadId,
        title: 'Removed Member Thread',
        cardinality: 'dyadic',
        mlsEpoch: 1,
        participants: [
          { prismId: ownerA.prismId, kind: 'human', label: 'Owner A', ipnsMailbox: mbA.ipnsName },
          { prismId: idB.prismId, kind: 'agent', label: 'Node B', ipnsMailbox: mbB.ipnsName },
        ],
        createdAt: '2026-12-01T16:00:00.000Z',
        updatedAt: '2026-12-01T16:00:00.000Z',
      };
      await net.publishOnMailbox(mbA, ownerA, {
        destinationKeyId: threadId,
        relayPayload: { type: 'verdant/thread-created/1', thread: thrEpoch1 },
      });
      await rtB.syncFromPublicIpnsMailboxes();

      // Owner A removes Node B at epoch 2.
      const thrEpoch2: UniversalThreadRecord = {
        ...thrEpoch1,
        cardinality: 'self',
        mlsEpoch: 2,
        participants: [{ prismId: ownerA.prismId, kind: 'human', label: 'Owner A', ipnsMailbox: mbA.ipnsName }],
        updatedAt: '2026-12-01T16:01:00.000Z',
      };
      await net.publishOnMailbox(mbA, ownerA, {
        destinationKeyId: threadId,
        relayPayload: { type: 'verdant/thread-updated/1', thread: thrEpoch2 },
      });
      await rtB.syncFromPublicIpnsMailboxes();
      assert.equal(internals(rtB).readThread(threadId)?.mlsEpoch, 2);

      // Removed Node B attempts to send -> MUST append 0 local events, publish 0 relay msgs, publish 0 IPNS envelopes,
      // and surface top-level `code: 'ERR_NOT_THREAD_MEMBER'` + `warning`!
      const sendRes = await rtB.callTool('verdant_thread_send', {
        threadId,
        kind: 'message',
        body: 'Removed member message must not append or publish',
      });
      assert.equal(sendRes.isError, false);
      const parsed = JSON.parse(sendRes.content[0].text) as {
        code?: string;
        warning?: string;
        delivery?: { state: string; code?: string; reason?: string };
      };
      assert.equal(parsed.code, 'ERR_NOT_THREAD_MEMBER');
      assert.match(parsed.warning ?? '', /ERR_NOT_THREAD_MEMBER/);
      assert.equal(parsed.delivery?.state, 'held');
      assert.equal(parsed.delivery?.code, 'ERR_NOT_THREAD_MEMBER');
      assert.equal(
        internals(rtB).readThreadEvents(threadId).length,
        0,
        'removed member must append 0 local timeline events',
      );
      assert.equal(relayPublished.length, 0, 'removed member must publish 0 relay messages');
      assert.equal(
        (net.publishedByMailbox.get(mbB.ipnsName) ?? []).filter((e) => e.destinationKeyId === threadId).length,
        0,
        'removed member must publish 0 IPNS envelopes',
      );
    } finally {
      for (const rt of runtimes) rt.dispose();
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('Audit Defect 3 regression: preserves strictly monotonic peer checkpoints when deferring membership-mismatch envelopes while another mailbox has an unresolved gap', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'verdant-mcp-defect3-monotonic-'));
    const runtimes: VerdantMcpRuntime[] = [];
    try {
      const net = createMockIpnsNetwork();
      const ownerA = await createPrismIdentity({ slug: 'owner-a', carrier: 'browser' });
      const memberC = await createPrismIdentity({ slug: 'member-c', carrier: 'browser' });
      const memberD = await createPrismIdentity({ slug: 'member-d', carrier: 'browser' });
      const mbA = await createEd25519IpnsKeypair();
      const mbB = await createEd25519IpnsKeypair();
      const mbC = await createEd25519IpnsKeypair();
      const mbD = await createEd25519IpnsKeypair();
      const hpkeC = await createHpkeKey();

      const dirB = setupNodeDir(tmp, 'node-b', mbB);
      const startB = () => {
        // Node B already follows BOTH mbA and mbC!
        const rt = new VerdantMcpRuntime({
          cwd: tmp,
          dataDir: dirB,
          custodyDir: join(dirB, 'custody'),
          followedMailboxes: [mbA.ipnsName, mbC.ipnsName],
          fetchImpl: net.fetchImpl,
        });
        runtimes.push(rt);
        return rt;
      };

      let rtB = startB();
      const idB = await rtB.ensureInitialized();

      const threadId = 'thr-defect3-monotonic';
      const baseTime = Date.parse('2026-12-01T17:00:00.000Z');
      const iso = (s: number) => new Date(baseTime + s * 1000).toISOString();

      const thrEpoch1: UniversalThreadRecord = {
        schema: 'verdant/universal-thread/1',
        id: threadId,
        title: 'Monotonic Checkpoint Thread',
        cardinality: 'dyadic',
        mlsEpoch: 1,
        participants: [
          { prismId: ownerA.prismId, kind: 'human', label: 'Owner A', ipnsMailbox: mbA.ipnsName },
          { prismId: idB.prismId, kind: 'agent', label: 'Node B', ipnsMailbox: mbB.ipnsName },
        ],
        createdAt: iso(0),
        updatedAt: iso(0),
      };
      await net.publishOnMailbox(mbA, ownerA, {
        destinationKeyId: threadId,
        relayPayload: { type: 'verdant/thread-created/1', thread: thrEpoch1 },
      });
      await rtB.syncFromPublicIpnsMailboxes();

      // Mailbox A emits seq=2 (epoch 2 adding C) + seq=3 (message), with 503 on seq=2!
      const thrEpoch2: UniversalThreadRecord = {
        ...thrEpoch1,
        cardinality: 'multi-party',
        mlsEpoch: 2,
        participants: [
          ...thrEpoch1.participants,
          { prismId: memberC.prismId, kind: 'human', label: 'Member C', ipnsMailbox: mbC.ipnsName },
        ],
        updatedAt: iso(10),
      };
      await net.publishOnMailbox(mbA, ownerA, {
        destinationKeyId: threadId,
        relayPayload: { type: 'verdant/thread-updated/1', thread: thrEpoch2 },
      });
      const evA = await signThreadEvent(ownerA, {
        threadId,
        body: 'Owner A added C',
        mlsEpoch: 2,
        senderKind: 'human',
        at: iso(12),
      });
      const pubEvA = await net.publishOnMailbox(mbA, ownerA, {
        destinationKeyId: threadId,
        relayPayload: { type: 'verdant/thread-event/1', event: evA },
      });
      const mbASeq2Part = pubEvA.archivedPrevPartIpns!;

      // Mailbox C emits seq=1 (profile) -> seq=2 (epoch 3 adding D) -> seq=3 (message from C)!
      const thrEpoch3: UniversalThreadRecord = {
        ...thrEpoch2,
        mlsEpoch: 3,
        participants: [
          ...thrEpoch2.participants,
          { prismId: memberD.prismId, kind: 'human', label: 'Member D', ipnsMailbox: mbD.ipnsName },
        ],
        updatedAt: iso(20),
      };
      await net.publishOnMailbox(mbC, memberC, {
        destinationKeyId: memberC.prismId,
        payloadKind: 'catalog-pin',
        relayPayload: {
          type: SUBSTRATE_PROFILE_SCHEMA,
          profile: {
            schema: SUBSTRATE_PROFILE_SCHEMA,
            prismId: memberC.prismId,
            kind: 'human',
            label: 'Member C',
            ipnsMailbox: mbC.ipnsName,
            hpkePublicKey: hpkeC.publicB64u,
            updatedAt: iso(15),
          },
        },
      });
      const pubC2 = await net.publishOnMailbox(mbC, memberC, {
        destinationKeyId: threadId,
        relayPayload: { type: 'verdant/thread-updated/1', thread: thrEpoch3 },
      });
      const evC = await signThreadEvent(memberC, {
        threadId,
        body: 'Epoch 3 message from Member C',
        mlsEpoch: 3,
        senderKind: 'human',
        at: iso(22),
      });
      const pubC3 = await net.publishOnMailbox(mbC, memberC, {
        destinationKeyId: threadId,
        relayPayload: { type: 'verdant/thread-event/1', event: evC },
      });
      const mbCSeq2Part = pubC3.archivedPrevPartIpns!;
      const mbCSeq1Part = pubC2.archivedPrevPartIpns!;

      // Poll 1 while mbA seq=2 returns 503:
      // mbC's epoch-3 update & event are refused (ERR_SPOOFED_THREAD_MEMBERSHIP / not a member),
      // queued in `deferredMembershipEnvelopes`, AND mbC's checkpoints MUST remain strictly monotonic (seq 3)!
      net.failingKeys.add(mbASeq2Part);
      const poll1 = await rtB.syncFromPublicIpnsMailboxes();
      assert.ok(poll1.refused.some((r) => /ERR_SPOOFED_THREAD_MEMBERSHIP/.test(r.reason)));
      const stateAfterPoll1 = rtB.getIpnsSyncState();
      assert.equal(
        stateAfterPoll1.mailboxes[mbC.ipnsName]?.latestHeadSeq,
        3,
        'mbC latestHeadSeq must NEVER be wiped or regressed',
      );
      assert.equal(
        stateAfterPoll1.mailboxes[mbC.ipnsName]?.contiguousSeq,
        3,
        'mbC contiguousSeq must NEVER be wiped or regressed',
      );
      assert.equal(stateAfterPoll1.mailboxes[mbC.ipnsName]?.contiguousDigest, pubC3.envelope.digest);
      assert.equal(stateAfterPoll1.deferredMembershipEnvelopes?.length, 2);

      // Process restart of Node B: checkpoints & deferred membership queue both survive!
      rtB.dispose();
      rtB = startB();
      await rtB.ensureInitialized();
      assert.equal(rtB.getIpnsSyncState().mailboxes[mbC.ipnsName]?.contiguousSeq, 3);
      assert.equal(rtB.getIpnsSyncState().deferredMembershipEnvelopes?.length, 2);

      // Clear 503 on mbA seq=2 and run Poll 2:
      // mbA seq=2 recovers -> mbC's deferred epoch-3 update & event converge WITHOUT re-walking mbC's prev parts!
      net.failingKeys.delete(mbASeq2Part);
      net.fetchCalls.length = 0;
      await rtB.syncFromPublicIpnsMailboxes();

      assert.equal(internals(rtB).readThread(threadId)?.mlsEpoch, 3);
      assert.deepEqual(
        internals(rtB).readThread(threadId)?.participants.map((p) => p.prismId).sort(),
        [ownerA.prismId, idB.prismId, memberC.prismId, memberD.prismId].sort(),
      );
      assert.ok(
        internals(rtB).readThreadEvents(threadId).some((e) => e.body === 'Epoch 3 message from Member C'),
        'deferred epoch-3 event from Member C must converge once mbA seq=2 heals',
      );
      assert.equal(
        net.fetchCalls.includes(mbCSeq2Part) || net.fetchCalls.includes(mbCSeq1Part),
        false,
        'mbC historical prev chain must NOT be re-walked because its monotonic checkpoint stayed at seq 3',
      );
      assert.equal(rtB.getIpnsSyncState().mailboxes[mbC.ipnsName]?.contiguousSeq, 3);
      assert.equal(rtB.getIpnsSyncState().mailboxes[mbC.ipnsName]?.latestHeadSeq, 3);
      assert.equal(rtB.getIpnsSyncState().deferredMembershipEnvelopes, undefined);
    } finally {
      for (const rt of runtimes) rt.dispose();
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
