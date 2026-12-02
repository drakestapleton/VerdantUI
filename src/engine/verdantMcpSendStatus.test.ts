/**
 * Offline send-status fixture (`src/engine/verdantMcpSendStatus.test.ts`)
 *
 * Covers the four honest IPNS publication stages and signature-preserving retry
 * contract (`v0.18.29` false-`sealed` fix):
 *   1. `final-head-rejected` (`ERR_IPNS_HEAD_REJECTED`, HTTP 4xx/5xx on head PUT -> never `sealed`)
 *   2. `missing-ack` (`ERR_IPNS_NO_ACK`, network error / timeout without HTTP 2xx -> never `sealed`)
 *   3. `accepted` (retry after rejection/timeout preserves exact original `eventId`, `digest`, and P-256 `signatureHex`)
 *   4. `peer-readback` (gateway GET & independent peer node readback verify exact event + original signature)
 * Plus `relayPayloadRef` / `prev` 10 KiB head budgeting and planted negative controls.
 */
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import {
  MAX_IPNS_HEAD_RECORD_BYTES,
  VerdantMcpRuntime,
  type SendDeliveryRecord,
  type UniversalThreadEvent,
} from '../../scripts/verdant-mcp-server';
import { createEd25519IpnsKeypair, verifyAndDecodeIpnsV2Record } from './verdantOpenTransport';
import { verifyStitchThreadEvent } from './verdantStitchSync';

type Adapter = {
  ensureDerivedPushKeys(): Promise<{ hpkePk: Uint8Array }>;
  storePeerProfile(p: unknown): void;
};

type GatewayMode =
  | { readonly kind: 'ok'; readonly readbackVisible: boolean }
  | { readonly kind: 'reject-head'; readonly status: number }
  | { readonly kind: 'timeout-head'; readonly errorMessage?: string };

const b64u = (b: Uint8Array) => Buffer.from(b).toString('base64url');
const adapterOf = (rt: VerdantMcpRuntime) =>
  (rt as unknown as { getStudioAdapter(): Adapter }).getStudioAdapter();

/**
 * Reusable invariant checker for honest send-status reporting.
 * Used on both the live runtime and the planted negative controls.
 */
function assertHonestHeadRejected(delivery: SendDeliveryRecord | undefined, expectedStatus: number): void {
  assert.ok(delivery, 'delivery record must be present');
  assert.notEqual(
    delivery.state,
    'sealed',
    'rejected final head PUT MUST NEVER be reported as state="sealed"',
  );
  assert.equal(delivery.state, 'rejected');
  assert.equal(delivery.stage, 'final-head-rejected');
  assert.equal(delivery.code, 'ERR_IPNS_HEAD_REJECTED');
  assert.equal(delivery.httpStatus, expectedStatus);
  assert.equal(delivery.retryable, true);
  assert.equal(delivery.preservedSignature, true);
}

function assertHonestMissingAck(delivery: SendDeliveryRecord | undefined): void {
  assert.ok(delivery, 'delivery record must be present');
  assert.notEqual(
    delivery.state,
    'sealed',
    'unacknowledged head PUT MUST NEVER be reported as state="sealed"',
  );
  assert.equal(delivery.state, 'unacknowledged');
  assert.equal(delivery.stage, 'missing-ack');
  assert.equal(delivery.code, 'ERR_IPNS_NO_ACK');
  assert.equal(delivery.retryable, true);
  assert.equal(delivery.preservedSignature, true);
}

function assertPreservedSignatureOnRetry(
  original: UniversalThreadEvent,
  retried: UniversalThreadEvent,
): void {
  assert.equal(retried.id, original.id, 'retry must preserve exact original eventId');
  assert.equal(retried.digest, original.digest, 'retry must preserve exact original BLAKE3 digest');
  assert.equal(
    retried.signatureHex,
    original.signatureHex,
    'retry must preserve exact original P-256 ECDSA signatureHex bit-for-bit',
  );
  assert.equal(retried.at, original.at, 'retry must preserve exact original timestamp');
}

async function createTwoNodeFixture(opts?: { readonly maxRecordBytes?: number }) {
  const tmp = mkdtempSync(join(tmpdir(), 'verdant-mcp-send-status-'));
  const store = new Map<string, Uint8Array>();
  const putSizes: Array<{ readonly key: string; readonly bytes: number; readonly status: number }> = [];
  const plaintextLeaks: string[] = [];
  const mbA = await createEd25519IpnsKeypair();
  const mbB = await createEd25519IpnsKeypair();
  let mode: GatewayMode = { kind: 'ok', readbackVisible: true };
  const maxRecordBytes = opts?.maxRecordBytes ?? MAX_IPNS_HEAD_RECORD_BYTES;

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
      const isHeadA = key === mbA.ipnsName;
      if (isHeadA && mode.kind === 'reject-head') {
        putSizes.push({ key, bytes: bytes.byteLength, status: mode.status });
        return new Response('record rejected by gateway', { status: mode.status });
      }
      if (isHeadA && mode.kind === 'timeout-head') {
        const err = new Error(mode.errorMessage ?? 'gateway head PUT timed out without HTTP acknowledgment');
        err.name = 'TimeoutError';
        throw err;
      }
      if (bytes.byteLength > maxRecordBytes) {
        putSizes.push({ key, bytes: bytes.byteLength, status: 400 });
        return new Response(`record ${bytes.byteLength} B exceeds ${maxRecordBytes} B limit`, { status: 400 });
      }
      store.set(key, bytes);
      putSizes.push({ key, bytes: bytes.byteLength, status: 200 });
      const dec = await verifyAndDecodeIpnsV2Record(key, bytes);
      if (dec.ok && dec.embeddedBytes) {
        const text = new TextDecoder().decode(dec.embeddedBytes);
        if (/top-secret-fixture-body/.test(text)) plaintextLeaks.push(key);
      }
      return new Response(null, { status: 200 });
    }
    if (key === mbA.ipnsName && mode.kind === 'ok' && !mode.readbackVisible) {
      return new Response('not propagated yet', { status: 404 });
    }
    const found = store.get(key);
    return found
      ? new Response(new Uint8Array(found), {
          status: 200,
          headers: { 'Content-Type': 'application/vnd.ipfs.ipns-record' },
        })
      : new Response('not found', { status: 404 });
  };

  const makeDir = (name: string, mb: typeof mbA) => {
    const dir = join(tmp, name);
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, 'ipns-mailbox-key.json'), JSON.stringify({ ...mb, schema: 'verdant/ipns-mailbox-key/1' }));
    return dir;
  };
  const dirA = makeDir('node-a', mbA);
  const dirB = makeDir('node-b', mbB);

  const rtA = new VerdantMcpRuntime({
    cwd: tmp,
    dataDir: dirA,
    custodyDir: join(dirA, 'custody'),
    followedMailboxes: [mbA.ipnsName, mbB.ipnsName],
    fetchImpl,
  });
  const rtB = new VerdantMcpRuntime({
    cwd: tmp,
    dataDir: dirB,
    custodyDir: join(dirB, 'custody'),
    followedMailboxes: [mbA.ipnsName, mbB.ipnsName],
    fetchImpl,
  });

  const idA = await rtA.ensureInitialized();
  const idB = await rtB.ensureInitialized();
  const now = new Date().toISOString();
  adapterOf(rtA).storePeerProfile({
    prismId: idB.prismId,
    ipnsMailbox: mbB.ipnsName,
    hpkePublicKey: b64u((await adapterOf(rtB).ensureDerivedPushKeys()).hpkePk),
    updatedAt: now,
  });
  adapterOf(rtB).storePeerProfile({
    prismId: idA.prismId,
    ipnsMailbox: mbA.ipnsName,
    hpkePublicKey: b64u((await adapterOf(rtA).ensureDerivedPushKeys()).hpkePk),
    updatedAt: now,
  });

  const thread = await rtA.createThread({
    title: 'Send Status Fixture Thread',
    cardinality: 'dyadic',
    participants: [
      { prismId: idA.prismId, kind: 'agent', label: 'Node A' },
      { prismId: idB.prismId, kind: 'agent', label: 'Node B' },
    ],
  });
  // Let Node B ingest thread creation cleanly so tests focus on thread-event delivery stages.
  await rtB.syncFromPublicIpnsMailboxes();

  const cleanup = () => {
    rtA.dispose();
    rtB.dispose();
    rmSync(tmp, { recursive: true, force: true });
  };

  return {
    tmp,
    dirA,
    dirB,
    mbA,
    mbB,
    rtA,
    rtB,
    idA,
    idB,
    thread,
    store,
    putSizes,
    plaintextLeaks,
    setMode: (next: GatewayMode) => {
      mode = next;
    },
    cleanup,
  };
}

describe('MCP honest IPNS send-status fixture (4 stages + preserved signature retry)', () => {
  it('progresses honestly through final-head-rejected -> missing-ack -> accepted -> peer-readback preserving exact original P-256 signature', async () => {
    const fx = await createTwoNodeFixture();
    try {
      const headPathA = join(fx.dirA, 'ipns-mailbox-head.json');
      const headBefore = JSON.parse(readFileSync(headPathA, 'utf8')) as { sequence: number; envelopeId: string };

      // ---------------------------------------------------------------------
      // Stage 1: final-head-rejected (HTTP 400 on final head PUT)
      // ---------------------------------------------------------------------
      fx.setMode({ kind: 'reject-head', status: 400 });
      const alertsBefore = fx.rtA.getNotificationSeq();
      const firstCall = await fx.rtA.callTool('verdant_thread_send', {
        threadId: fx.thread.id,
        kind: 'message',
        body: 'top-secret-fixture-body staged delivery test',
        data: { stageProbe: 'full-4-stage' },
      });
      assert.equal(firstCall.isError, false);
      const firstParsed = JSON.parse(firstCall.content[0].text) as {
        event: UniversalThreadEvent;
        delivery: SendDeliveryRecord;
      };
      const original = firstParsed.event;
      assertHonestHeadRejected(firstParsed.delivery, 400);
      assert.equal(firstParsed.delivery.state, 'rejected');
      if (firstParsed.delivery.state === 'rejected') {
        assert.equal(firstParsed.delivery.eventId, original.id);
        assert.equal(firstParsed.delivery.eventDigest, original.digest);
        assert.equal(firstParsed.delivery.signatureHex, original.signatureHex);
      }

      // Head file MUST NOT advance when final head PUT was rejected.
      const headAfterReject = JSON.parse(readFileSync(headPathA, 'utf8')) as { sequence: number; envelopeId: string };
      assert.equal(headAfterReject.sequence, headBefore.sequence);
      assert.equal(headAfterReject.envelopeId, headBefore.envelopeId);

      // Warning alert with ERR_IPNS_HEAD_REJECTED must be emitted.
      const rejectAlerts = fx.rtA.getAlertsSince(alertsBefore);
      assert.ok(
        rejectAlerts.some((a) => a.data?.code === 'ERR_IPNS_HEAD_REJECTED' && a.data?.stage === 'final-head-rejected'),
        'expected ERR_IPNS_HEAD_REJECTED warning alert',
      );

      // Exact already-signed event is persisted in pending sends for retry.
      const pendingAfterReject = fx.rtA.listPendingSends();
      assert.equal(pendingAfterReject.length, 1);
      assert.equal(pendingAfterReject[0]!.eventId, original.id);
      assert.equal(pendingAfterReject[0]!.eventDigest, original.digest);
      assert.equal(pendingAfterReject[0]!.signatureHex, original.signatureHex);
      assert.equal(pendingAfterReject[0]!.failureStage, 'final-head-rejected');
      assert.equal(pendingAfterReject[0]!.failureCode, 'ERR_IPNS_HEAD_REJECTED');

      // Peer node B cannot read the rejected event.
      const peerMissing = await fx.rtB.verifyEventPeerReadback({
        threadId: fx.thread.id,
        eventId: original.id,
      });
      assert.equal(peerMissing.ok, false);
      if (!peerMissing.ok) {
        assert.equal(peerMissing.code, 'ERR_PEER_READBACK_MISSING');
      }

      // ---------------------------------------------------------------------
      // Stage 2: missing-ack (gateway times out / drops connection without HTTP 2xx)
      // ---------------------------------------------------------------------
      fx.setMode({ kind: 'timeout-head', errorMessage: 'socket hang up before HTTP ack' });
      const timeoutRetry = await fx.rtA.callTool('verdant_thread_send', {
        threadId: fx.thread.id,
        kind: 'message',
        body: 'ignored-because-retryEventId-preserves-original',
        retryEventId: original.id,
      });
      assert.equal(timeoutRetry.isError, false);
      const timeoutParsed = JSON.parse(timeoutRetry.content[0].text) as {
        event: UniversalThreadEvent;
        delivery: SendDeliveryRecord;
      };
      assertPreservedSignatureOnRetry(original, timeoutParsed.event);
      assertHonestMissingAck(timeoutParsed.delivery);
      assert.equal(fx.rtA.listPendingSends().length, 1, 'failed retry must not duplicate held-sends entries');
      assert.equal(fx.rtA.listPendingSends()[0]!.failureStage, 'missing-ack');
      assert.equal(fx.rtA.listPendingSends()[0]!.failureCode, 'ERR_IPNS_NO_ACK');

      const headAfterTimeout = JSON.parse(readFileSync(headPathA, 'utf8')) as { sequence: number };
      assert.equal(headAfterTimeout.sequence, headBefore.sequence, 'head must not advance on missing-ack');

      // ---------------------------------------------------------------------
      // Stage 3: accepted (gateway returns HTTP 200 on PUT, GET not yet visible)
      // ---------------------------------------------------------------------
      fx.setMode({ kind: 'ok', readbackVisible: false });
      const acceptedRetry = await fx.rtA.retrySendEvent(original.id);
      assertPreservedSignatureOnRetry(original, acceptedRetry.event);
      assert.equal(acceptedRetry.delivery.state, 'sealed');
      if (acceptedRetry.delivery.state === 'sealed') {
        assert.equal(acceptedRetry.delivery.stage, 'accepted');
        assert.equal(acceptedRetry.delivery.httpStatus, 200);
        assert.equal(acceptedRetry.delivery.readbackVerified, false);
        assert.equal(acceptedRetry.delivery.retried, true);
        assert.equal(acceptedRetry.delivery.preservedSignature, true);
        assert.equal(acceptedRetry.delivery.eventId, original.id);
        assert.equal(acceptedRetry.delivery.eventDigest, original.digest);
        assert.equal(acceptedRetry.delivery.signatureHex, original.signatureHex);
      }
      assert.equal(fx.rtA.listPendingSends().length, 0, 'accepted retry clears pending send entry');

      const headAfterAccept = JSON.parse(readFileSync(headPathA, 'utf8')) as { sequence: number };
      assert.equal(headAfterAccept.sequence, headBefore.sequence + 1);

      // ---------------------------------------------------------------------
      // Stage 4: peer-readback (gateway GET serves head + second node B independently verifies)
      // ---------------------------------------------------------------------
      fx.setMode({ kind: 'ok', readbackVisible: true });

      // 4a. Sender gateway readback promotes tracked delivery from accepted -> peer-readback.
      const promoted = await fx.rtA.verifyPublishedReadback(original.id);
      assert.ok(promoted && promoted.state === 'sealed');
      if (promoted && promoted.state === 'sealed') {
        assert.equal(promoted.stage, 'peer-readback');
        assert.equal(promoted.readbackVerified, true);
        assert.equal(promoted.eventId, original.id);
        assert.equal(promoted.signatureHex, original.signatureHex);
      }

      // 4b. Independent Peer Node B reads back via gateway GET, decrypts HPKE, and verifies exact P-256 signature.
      const peerReadback = await fx.rtB.verifyEventPeerReadback({
        threadId: fx.thread.id,
        eventId: original.id,
      });
      assert.equal(peerReadback.ok, true, peerReadback.ok ? '' : peerReadback.reason);
      if (peerReadback.ok) {
        assert.equal(peerReadback.stage, 'peer-readback');
        assert.equal(peerReadback.verified, true);
        assertPreservedSignatureOnRetry(original, peerReadback.event);
        assert.equal(peerReadback.event.body, original.body);
        const directSigCheck = await verifyStitchThreadEvent({
          event: peerReadback.event,
          thread: fx.thread,
          pinnedKeys: new Map(),
        });
        assert.equal(directSigCheck.ok, true, directSigCheck.reason);
      }

      // Confirm local thread log on A and B each hold the exact event once (no duplicate on retry).
      const readEvents = (rt: VerdantMcpRuntime) =>
        (rt as unknown as { readThreadEvents(id: string): UniversalThreadEvent[] }).readThreadEvents(fx.thread.id);
      assert.equal(readEvents(fx.rtA).filter((e) => e.id === original.id).length, 1);
      assert.equal(readEvents(fx.rtB).filter((e) => e.id === original.id).length, 1);
      assert.deepEqual(fx.plaintextLeaks, [], 'no plaintext body ever leaked to IPNS gateway');
    } finally {
      fx.cleanup();
    }
  });

  it('retryHeldSends preserves exact signature across transient missing-ack and advances to peer-readback when gateway serves GET immediately', async () => {
    const fx = await createTwoNodeFixture();
    try {
      // Fresh send hits missing-ack on first attempt.
      fx.setMode({ kind: 'timeout-head', errorMessage: 'ETIMEDOUT' });
      const res = await fx.rtA.callTool('verdant_thread_send', {
        threadId: fx.thread.id,
        kind: 'message',
        body: 'top-secret-fixture-body auto-retry message',
      });
      const parsed = JSON.parse(res.content[0].text) as {
        event: UniversalThreadEvent;
        delivery: SendDeliveryRecord;
      };
      assertHonestMissingAck(parsed.delivery);

      // Gateway recovers with immediate GET visibility; retryHeldSendsDetailed publishes exact signed event.
      fx.setMode({ kind: 'ok', readbackVisible: true });
      const retried = await fx.rtA.retryHeldSendsDetailed();
      assert.equal(retried.sent, 1);
      assert.equal(retried.held, 0);
      assert.equal(retried.results.length, 1);
      assert.equal(retried.results[0]!.eventId, parsed.event.id);
      assert.equal(retried.results[0]!.eventDigest, parsed.event.digest);
      assert.equal(retried.results[0]!.signatureHex, parsed.event.signatureHex);
      assert.equal(retried.results[0]!.delivery.state, 'sealed');
      if (retried.results[0]!.delivery.state === 'sealed') {
        assert.equal(retried.results[0]!.delivery.stage, 'peer-readback');
        assert.equal(retried.results[0]!.delivery.readbackVerified, true);
        assert.equal(retried.results[0]!.delivery.retried, true);
        assert.equal(retried.results[0]!.delivery.preservedSignature, true);
      }

      // Independent peer B verifies the exact original event.
      const rb = await fx.rtB.verifyEventPeerReadback({
        threadId: fx.thread.id,
        eventId: parsed.event.id,
      });
      assert.equal(rb.ok, true);
      if (rb.ok) {
        assertPreservedSignatureOnRetry(parsed.event, rb.event);
      }
    } finally {
      fx.cleanup();
    }
  });

  it('chunks oversized inline payloads and prev envelopes cleanly under the 10 KiB IPNS ceiling instead of triggering HTTP 400', async () => {
    const fx = await createTwoNodeFixture({ maxRecordBytes: MAX_IPNS_HEAD_RECORD_BYTES });
    try {
      fx.setMode({ kind: 'ok', readbackVisible: true });
      // Send a ~16 KiB review-scale payload (matching evt-26a4c2348f31 scale) followed by a second event.
      const largeBody = `top-secret-fixture-body ${'R'.repeat(16_000)}`;
      const send1 = await fx.rtA.callTool('verdant_thread_send', {
        threadId: fx.thread.id,
        kind: 'message',
        body: largeBody,
      });
      const parsed1 = JSON.parse(send1.content[0].text) as {
        event: UniversalThreadEvent;
        delivery: SendDeliveryRecord;
      };
      assert.equal(parsed1.delivery.state, 'sealed');
      if (parsed1.delivery.state === 'sealed') {
        assert.equal(parsed1.delivery.stage, 'peer-readback');
        assert.ok(parsed1.delivery.partCount >= 4, `expected chunked relayPayloadRef parts, got ${parsed1.delivery.partCount}`);
        assert.ok(
          parsed1.delivery.recordBytes <= MAX_IPNS_HEAD_RECORD_BYTES,
          `head record ${parsed1.delivery.recordBytes} B must fit <= ${MAX_IPNS_HEAD_RECORD_BYTES} B`,
        );
      }

      // Peer B reads back the large 16 KiB event cleanly and verifies its exact signature.
      const rb1 = await fx.rtB.verifyEventPeerReadback({
        threadId: fx.thread.id,
        eventId: parsed1.event.id,
      });
      assert.equal(rb1.ok, true, rb1.ok ? '' : rb1.reason);
      if (rb1.ok) {
        assertPreservedSignatureOnRetry(parsed1.event, rb1.event);
        assert.equal(rb1.event.body.length, largeBody.length);
      }

      // Inject an oversized (> 4800 B) prev envelopeJson into head file to confirm prev archiving chunks cleanly too.
      const headPathA = join(fx.dirA, 'ipns-mailbox-head.json');
      assert.ok(existsSync(headPathA));
      const headDoc = JSON.parse(readFileSync(headPathA, 'utf8')) as {
        ipnsName: string;
        sequence: number;
        envelopeId: string;
        digest: string;
        envelopeJson: string;
      };
      const prevEnvObj = JSON.parse(headDoc.envelopeJson) as Record<string, unknown>;
      prevEnvObj._oversizedPrevPadding = 'P'.repeat(5_500);
      writeFileSync(headPathA, JSON.stringify({ ...headDoc, envelopeJson: JSON.stringify(prevEnvObj) }, null, 2));

      const send2 = await fx.rtA.callTool('verdant_thread_send', {
        threadId: fx.thread.id,
        kind: 'message',
        body: 'follow-up after chunked prev archive',
      });
      const parsed2 = JSON.parse(send2.content[0].text) as {
        event: UniversalThreadEvent;
        delivery: SendDeliveryRecord;
      };
      assert.equal(parsed2.delivery.state, 'sealed');
      if (parsed2.delivery.state === 'sealed') {
        assert.equal(parsed2.delivery.stage, 'peer-readback');
        assert.ok(parsed2.delivery.recordBytes <= MAX_IPNS_HEAD_RECORD_BYTES);
      }

      // Every single PUT made during both sends stayed strictly <= 10 KiB with HTTP 200.
      assert.ok(fx.putSizes.length > 0);
      for (const put of fx.putSizes) {
        assert.equal(put.status, 200, `unexpected HTTP ${put.status} for ${put.key} (${put.bytes} B)`);
        assert.ok(put.bytes <= MAX_IPNS_HEAD_RECORD_BYTES, `PUT ${put.key} exceeded 10 KiB (${put.bytes} B)`);
      }

      // Peer B also reads back send2 cleanly and verifies its signature.
      const rb2 = await fx.rtB.verifyEventPeerReadback({
        threadId: fx.thread.id,
        eventId: parsed2.event.id,
      });
      assert.equal(rb2.ok, true, rb2.ok ? '' : rb2.reason);
      if (rb2.ok) {
        assertPreservedSignatureOnRetry(parsed2.event, rb2.event);
      }
      assert.deepEqual(fx.plaintextLeaks, []);
    } finally {
      fx.cleanup();
    }
  });

  it('planted negative controls: rejects v0.18.29 unconditional sealed-on-HTTP-400 and rejects re-signed retries', () => {
    // Planted Defect 1: legacy v0.18.29 bug unconditionally returned `{ state: 'sealed' }` even when head PUT returned HTTP 400.
    const buggyV01829Delivery = { state: 'sealed' } as unknown as SendDeliveryRecord;
    assert.throws(
      () => assertHonestHeadRejected(buggyV01829Delivery, 400),
      /MUST NEVER be reported as state="sealed"/,
      'planted false-sealed defect on HTTP 400 must be rejected by the send-status gate',
    );
    assert.throws(
      () => assertHonestMissingAck(buggyV01829Delivery),
      /MUST NEVER be reported as state="sealed"/,
      'planted false-sealed defect on missing-ack must be rejected by the send-status gate',
    );

    // Planted Defect 2: naive retry that re-signs a fresh event instead of preserving original signature/id/digest.
    const originalEvt: UniversalThreadEvent = {
      schema: 'verdant/thread-event/1',
      id: 'evt-aaaaaaaaaaaa',
      threadId: 'thr-test',
      kind: 'message',
      at: '2026-12-02T22:00:00.000Z',
      senderPrismId: 'prism:node-a',
      senderKind: 'agent',
      mlsEpoch: 1,
      body: 'original signed body',
      digest: 'blake3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      signatureHex: '11'.repeat(64),
      publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' },
    };
    const resignedRetryEvt: UniversalThreadEvent = {
      ...originalEvt,
      signatureHex: '22'.repeat(64),
    };
    assert.throws(
      () => assertPreservedSignatureOnRetry(originalEvt, resignedRetryEvt),
      /preserve exact original P-256 ECDSA signatureHex/,
      'planted re-signed retry defect must be rejected by the send-status gate',
    );
  });
});
