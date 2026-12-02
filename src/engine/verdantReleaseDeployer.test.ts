import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { startVerdantOpenPeerServer } from '../../scripts/verdant-open-peer';
import { LIVE_BUNDLE_SCHEMA, type LiveBundleManifest, type PeerRolloutReceipt } from './verdantLiveUpdater';
import {
  computeCidV1Raw,
  createEd25519IpnsKeypair,
  createSignedIpnsV2Record,
} from './verdantOpenTransport';
import {
  DEFAULT_RELEASE_IPFS_GATEWAYS,
  RELEASE_PIN_SCHEMA,
  createIpfsGatewayProbeReceipt,
  createReleasePin,
  evaluateRolloutPromotion,
  probeReleaseIpfsGateways,
  projectRolloutStage,
  projectTargetDeployment,
  summarizeReleaseDeployment,
  verifyReleasePin,
} from './verdantReleaseDeployer';

const sha = (s: string) => createHash('sha256').update(s).digest('hex');

const SAMPLE_BUNDLE: LiveBundleManifest = {
  schema: LIVE_BUNDLE_SCHEMA,
  rev: 'rev-rel-0.16.0',
  version: '0.16.0',
  entryJs: './assets/appEntry-abc123.js',
  entryJsSha256: sha('entry-js'),
  entryCss: ['./assets/appEntry-abc123.css'],
  cssSha256: { './assets/appEntry-abc123.css': sha('entry-css') },
  workerSha256: sha('worker-js'),
};

describe('verdantReleaseDeployer — multi-target Verdant release & staged rollout', () => {
  it('projects per-target deployment receipts across all 7 monotonic replay & conflict cases', () => {
    const id = { releasePin: 'vrel-0123456789abcdef', attempt: '1', target: 'ipfs-gateway' as const };

    // 1. Empty -> awaiting-evidence
    assert.equal(projectTargetDeployment(id, []), 'awaiting-evidence');

    // 2. Wrong releasePin, attempt, or target -> awaiting-evidence
    assert.equal(
      projectTargetDeployment(id, [
        { releasePin: 'vrel-other', attempt: '1', target: 'ipfs-gateway', ordinal: 1, state: 'verified' },
        { releasePin: id.releasePin, attempt: '2', target: 'ipfs-gateway', ordinal: 1, state: 'verified' },
        { releasePin: id.releasePin, attempt: '1', target: 'github-mirror', ordinal: 1, state: 'verified' },
      ]),
      'awaiting-evidence',
    );

    // 3. Staged at ordinal 0
    assert.equal(
      projectTargetDeployment(id, [{ ...id, ordinal: 0, state: 'staged' }]),
      'staged',
    );

    // 4. Duplicate verified at ordinal 2 converges cleanly
    assert.equal(
      projectTargetDeployment(id, [
        { ...id, ordinal: 0, state: 'staged' },
        { ...id, ordinal: 1, state: 'deployed' },
        { ...id, ordinal: 2, state: 'verified' },
        { ...id, ordinal: 2, state: 'verified' },
      ]),
      'verified',
    );

    // 5. Out-of-order / stale replayed verified (ordinal 2) NEVER overrides rolled-back (ordinal 3)
    assert.equal(
      projectTargetDeployment(id, [
        { ...id, ordinal: 3, state: 'rolled-back' },
        { ...id, ordinal: 2, state: 'verified' },
        { ...id, ordinal: 1, state: 'deployed' },
      ]),
      'rolled-back',
    );

    // 6. Conflicting states at the same highest ordinal -> unresolved
    assert.equal(
      projectTargetDeployment(id, [
        { ...id, ordinal: 1, state: 'deployed' },
        { ...id, ordinal: 2, state: 'verified' },
        { ...id, ordinal: 2, state: 'failed' },
      ]),
      'unresolved',
    );

    // 7. Invalid ordinal -> unresolved; missing identity throws
    assert.equal(
      projectTargetDeployment(id, [{ ...id, ordinal: -1, state: 'staged' }]),
      'unresolved',
    );
    assert.equal(
      projectTargetDeployment(id, [{ ...id, ordinal: 2.5, state: 'verified' }]),
      'unresolved',
    );
    assert.throws(
      () => projectTargetDeployment({ releasePin: '', attempt: '1', target: 'ipfs-gateway' }, []),
      /Missing deployment target identity/,
    );
  });

  it('isolates optional target failures (GitHub mirror offline never blocks live Verdant peers)', () => {
    const summary = summarizeReleaseDeployment({
      releasePin: 'vrel-0123456789abcdef',
      attempt: '1',
      requiredTargets: ['live-browser-peers', 'live-mcp-peers', 'ipfs-gateway'],
      optionalTargets: ['archive-tier', 'github-mirror'],
      observations: [
        { releasePin: 'vrel-0123456789abcdef', attempt: '1', target: 'live-browser-peers', ordinal: 1, state: 'verified' },
        { releasePin: 'vrel-0123456789abcdef', attempt: '1', target: 'live-mcp-peers', ordinal: 1, state: 'verified' },
        { releasePin: 'vrel-0123456789abcdef', attempt: '1', target: 'ipfs-gateway', ordinal: 1, state: 'verified' },
        { releasePin: 'vrel-0123456789abcdef', attempt: '1', target: 'archive-tier', ordinal: 1, state: 'deployed' },
        { releasePin: 'vrel-0123456789abcdef', attempt: '1', target: 'github-mirror', ordinal: 1, state: 'failed' },
      ],
    });

    assert.equal(summary.overall, 'degraded');
    assert.deepEqual(summary.haltedRequiredTargets, []);
    assert.deepEqual(summary.degradedOptionalTargets, ['github-mirror']);
    assert.ok(summary.liveTargets.includes('live-browser-peers'));
    assert.ok(summary.liveTargets.includes('ipfs-gateway'));

    // Required target failure DOES halt the release
    const halted = summarizeReleaseDeployment({
      releasePin: 'vrel-0123456789abcdef',
      attempt: '1',
      requiredTargets: ['live-browser-peers', 'ipfs-gateway'],
      optionalTargets: ['github-mirror'],
      observations: [
        { releasePin: 'vrel-0123456789abcdef', attempt: '1', target: 'live-browser-peers', ordinal: 1, state: 'rolled-back' },
        { releasePin: 'vrel-0123456789abcdef', attempt: '1', target: 'ipfs-gateway', ordinal: 1, state: 'verified' },
        { releasePin: 'vrel-0123456789abcdef', attempt: '1', target: 'github-mirror', ordinal: 1, state: 'verified' },
      ],
    });
    assert.equal(halted.overall, 'halted');
    assert.deepEqual(halted.haltedRequiredTargets, ['live-browser-peers']);
  });

  it('halts canary promotion if any peer rolled back even when a stale healthy receipt replays', () => {
    const canaryPeers = ['prism:afflom-27bcb0c3', 'prism:agent-28d9a2eb'];
    const baseReceipts: PeerRolloutReceipt[] = [
      { peer: 'prism:afflom-27bcb0c3', attempt: '1', pin: 'vrel-1', ordinal: 0, state: 'staged', at: '2026-11-29T20:00:00Z' },
      { peer: 'prism:afflom-27bcb0c3', attempt: '1', pin: 'vrel-1', ordinal: 1, state: 'healthy', at: '2026-11-29T20:00:01Z' },
      { peer: 'prism:agent-28d9a2eb', attempt: '1', pin: 'vrel-1', ordinal: 0, state: 'staged', at: '2026-11-29T20:00:00Z' },
      { peer: 'prism:agent-28d9a2eb', attempt: '1', pin: 'vrel-1', ordinal: 1, state: 'healthy', at: '2026-11-29T20:00:02Z' },
    ];

    const ready = evaluateRolloutPromotion({
      currentStage: 'canary',
      attempt: '1',
      pin: 'vrel-1',
      canaryPeers,
      receipts: baseReceipts,
    });
    assert.equal(ready.allowed, true);
    assert.equal(ready.nextStage, 'staged');
    assert.equal(ready.healthyCanaryCount, 2);

    // Peer 1 crashes & rolls back at ordinal 2, then stale healthy (ordinal 1) replays after it
    const withRollback: PeerRolloutReceipt[] = [
      ...baseReceipts,
      { peer: 'prism:afflom-27bcb0c3', attempt: '1', pin: 'vrel-1', ordinal: 2, state: 'rolled-back', at: '2026-11-29T20:00:05Z', reason: 'render crash' },
      baseReceipts[1], // stale replayed healthy!
    ];
    const blocked = evaluateRolloutPromotion({
      currentStage: 'canary',
      attempt: '1',
      pin: 'vrel-1',
      canaryPeers,
      receipts: withRollback,
    });
    assert.equal(blocked.allowed, false);
    assert.deepEqual(blocked.blockedPeers, ['prism:afflom-27bcb0c3']);
  });

  it('cuts and verifies deterministic QA-gated Verdant Release Pins and refuses tampered pins', async () => {
    await assert.rejects(
      () =>
        createReleasePin({
          version: '0.16.0',
          rev: 'rev-rel-0.16.0',
          commit: '6714747',
          issuerPrismId: 'prism:agent-28d9a2eb',
          stage: 'canary',
          qa: { gatesPassed: 10, gatesFailed: 1, holoVerdict: 'refused', ratchetPassed: true },
          bundle: SAMPLE_BUNDLE,
          targets: ['live-browser-peers', 'ipfs-gateway'],
        }),
      /incomplete QA/,
    );

    const pin = await createReleasePin({
      version: '0.16.0',
      rev: 'rev-rel-0.16.0',
      commit: '6714747',
      issuerPrismId: 'prism:agent-28d9a2eb',
      stage: 'canary',
      qa: { gatesPassed: 11, gatesFailed: 0, holoVerdict: 'approved', ratchetPassed: true },
      bundle: SAMPLE_BUNDLE,
      blankFrameCar: {
        rootCid: 'bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy',
        carSha256: sha('car-bytes'),
        carBytes: 123456,
      },
      targets: ['live-browser-peers', 'live-mcp-peers', 'ipfs-gateway'],
      issuedAt: '2026-11-29T20:30:00.000Z',
    });

    assert.equal(pin.schema, RELEASE_PIN_SCHEMA);
    assert.match(pin.pinId, /^vrel-[0-9a-f]{16}$/);

    const verified = await verifyReleasePin(pin);
    assert.equal(verified.pinId, pin.pinId);

    // Tampering with entryJsSha256 must be refused
    await assert.rejects(
      () =>
        verifyReleasePin({
          ...pin,
          bundle: { ...pin.bundle, entryJsSha256: sha('evil') },
        }),
      /digest mismatch/,
    );
  });

  it('projects rollout stage readiness across all 8 Codex evt-589ddad4a97b assertions', () => {
    const stage = { peers: ['anchor', 'browser'], attempt: '2', pin: 'B' };
    const anchor = { peer: 'anchor', attempt: '2', pin: 'B', state: 'healthy', ordinal: 1 };
    const browser = { ...anchor, peer: 'browser' };
    const rollback = { ...anchor, ordinal: 2, state: 'rolled-back' };
    const replay = (...observations: Array<typeof anchor>) => projectRolloutStage(stage, observations);

    assert.deepEqual(
      replay(anchor, anchor).members.map((m) => m.state),
      ['healthy', 'awaiting-evidence'],
    );
    assert.equal(replay(anchor, { ...browser, attempt: '1' }, { ...browser, pin: 'A' }).ready, false);
    assert.equal(replay(anchor, browser).ready, true);
    assert.equal(replay(rollback, browser, anchor).ready, false);
    assert.equal(replay(anchor, browser, { ...browser, state: 'refused' }).ready, false);
    assert.equal(replay(anchor, { ...browser, peer: 'outsider' }).ready, false);
    assert.throws(() => projectRolloutStage({ ...stage, peers: [] }, []));
    assert.throws(() => projectRolloutStage({ ...stage, peers: ['anchor', 'anchor'] }, []));
  });
});

function flipIpnsSignatureBit(record: Uint8Array): Uint8Array {
  const copy = new Uint8Array(record);
  for (let i = 0; i < copy.length - 66; i++) {
    if (copy[i] === 0x42 && copy[i + 1] === 0x40) {
      copy[i + 10] ^= 0x01;
      return copy;
    }
  }
  throw new Error('Could not locate SignatureV2 field in IPNS V2 record');
}

describe('verdantReleaseDeployer — multi-gateway IPFS smoke-boot probe & fail-closed negative controls', () => {
  it('defaults to multiple independent public trustless gateways rather than a single trustless-gateway.link point of failure', () => {
    assert.ok(DEFAULT_RELEASE_IPFS_GATEWAYS.length >= 4);
    assert.ok(DEFAULT_RELEASE_IPFS_GATEWAYS.includes('https://trustless-gateway.link'));
    assert.ok(DEFAULT_RELEASE_IPFS_GATEWAYS.some((u) => u !== 'https://trustless-gateway.link'));
  });

  it('reports live (not degraded) when trustless-gateway.link returns HTTP 521/525 or tampered bytes but another gateway serves CIDv1-verified bytes', async () => {
    const payload = new TextEncoder().encode(JSON.stringify({ schema: 'verdant/blank-frame-car/1', version: '0.18.30' }));
    const { cid: rootCid } = await computeCidV1Raw(payload);
    const tampered = new Uint8Array(payload);
    tampered[0] ^= 0x01;

    const mockFetch: typeof fetch = async (input) => {
      const u = String(input);
      if (u.startsWith('https://trustless-gateway.link/')) {
        return new Response('Origin Web Server Is Down', { status: 521 });
      }
      if (u.startsWith('https://dweb.link/')) {
        return new Response('SSL Handshake Failed', { status: 525 });
      }
      if (u.startsWith('https://gw-tampered.example/')) {
        return new Response(tampered, { status: 200 });
      }
      if (u.startsWith('https://ipfs.filebase.io/')) {
        return new Response(payload, { status: 200, headers: { 'Content-Type': 'application/vnd.ipld.raw' } });
      }
      return new Response('not found', { status: 404 });
    };

    const outcome = await probeReleaseIpfsGateways({
      rootCid,
      gateways: [
        'https://trustless-gateway.link',
        'https://dweb.link',
        'https://gw-tampered.example',
        'https://ipfs.filebase.io',
      ],
      fetchImpl: mockFetch,
    });

    assert.equal(outcome.ok, true);
    assert.equal(outcome.state, 'verified');
    assert.deepEqual(outcome.confirmingGateways, ['https://ipfs.filebase.io']);
    assert.equal(outcome.verifiedUrl, `https://ipfs.filebase.io/ipfs/${rootCid}?format=raw`);
    assert.equal(outcome.tamperedGateways.length, 1);
    assert.equal(outcome.tamperedGateways[0].url, 'https://gw-tampered.example');
    assert.equal(outcome.failedGateways.length, 3);

    const receipt = createIpfsGatewayProbeReceipt(
      { releasePin: 'vrel-0123456789abcdef', attempt: '1', target: 'ipfs-gateway' },
      1,
      outcome,
      '2026-12-02T22:00:00.000Z',
    );
    assert.equal(receipt.state, 'verified');
    assert.equal(receipt.url, outcome.verifiedUrl);
    assert.equal(receipt.reason, undefined);

    const summary = summarizeReleaseDeployment({
      releasePin: 'vrel-0123456789abcdef',
      attempt: '1',
      requiredTargets: ['live-browser-peers', 'live-mcp-peers'],
      optionalTargets: ['ipfs-gateway', 'archive-tier', 'github-mirror'],
      observations: [
        { releasePin: 'vrel-0123456789abcdef', attempt: '1', target: 'live-browser-peers', ordinal: 1, state: 'deployed' },
        { releasePin: 'vrel-0123456789abcdef', attempt: '1', target: 'live-mcp-peers', ordinal: 1, state: 'deployed' },
        { releasePin: 'vrel-0123456789abcdef', attempt: '1', target: 'ipfs-gateway', ordinal: 0, state: 'staged' },
        receipt,
        { releasePin: 'vrel-0123456789abcdef', attempt: '1', target: 'archive-tier', ordinal: 1, state: 'deployed' },
        { releasePin: 'vrel-0123456789abcdef', attempt: '1', target: 'github-mirror', ordinal: 2, state: 'verified' },
      ],
    });
    assert.equal(summary.overall, 'live');
    assert.deepEqual(summary.degradedOptionalTargets, []);
    assert.ok(summary.liveTargets.includes('ipfs-gateway'));
  });

  it('discovers public HTTPS HTTP-gateway providers via Delegated Routing V1 while refusing loopback provider SSRF', async () => {
    const payload = new TextEncoder().encode('verdant-frame-via-delegated-provider');
    const { cid: rootCid } = await computeCidV1Raw(payload);
    const seenUrls: string[] = [];

    const mockFetch: typeof fetch = async (input) => {
      const u = String(input);
      seenUrls.push(u);
      if (u.startsWith('https://trustless-gateway.link/')) {
        return new Response('down', { status: 521 });
      }
      if (u.startsWith('https://delegated-ipfs.dev/routing/v1/providers/')) {
        return new Response(
          JSON.stringify({
            Providers: [
              {
                Schema: 'peer',
                ID: 'peer-evil-ssrf',
                Addrs: ['/dns4/localhost/tcp/443/https', '/dns4/127.0.0.1/tcp/443/https'],
                Protocols: ['transport-ipfs-gateway-http'],
              },
              {
                Schema: 'peer',
                ID: 'peer-healthy-gw',
                Addrs: ['/dns4/gw-provider.example/tcp/443/https'],
                Protocols: ['transport-ipfs-gateway-http'],
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (u.startsWith('https://gw-provider.example/ipfs/')) {
        return new Response(payload, { status: 200 });
      }
      return new Response('not found', { status: 404 });
    };

    const outcome = await probeReleaseIpfsGateways({
      rootCid,
      gateways: ['https://trustless-gateway.link'],
      delegatedRoutingEndpoints: ['https://delegated-ipfs.dev'],
      fetchImpl: mockFetch,
    });

    assert.equal(outcome.ok, true);
    assert.equal(outcome.state, 'verified');
    assert.deepEqual(outcome.confirmingGateways, ['https://gw-provider.example']);
    assert.equal(
      seenUrls.some((u) => u.includes('localhost') || u.includes('127.0.0.1')),
      false,
    );
  });

  it('planted negative controls: fails closed (degraded/halted) when zero gateways verify, bytes are tampered, or config/CID is invalid', async () => {
    const payload = new TextEncoder().encode('verdant-release-authentic-frame');
    const { cid: rootCid } = await computeCidV1Raw(payload);
    const flipped = new Uint8Array(payload);
    flipped[flipped.byteLength - 1] ^= 0xff;

    // 1. All gateways return 521 / 525 / network error -> MUST fail closed
    const allDown = await probeReleaseIpfsGateways({
      rootCid,
      gateways: ['https://trustless-gateway.link', 'https://dweb.link', 'https://inbrowser.link'],
      fetchImpl: (async (input: RequestInfo | URL) => {
        const u = String(input);
        if (u.startsWith('https://trustless-gateway.link')) return new Response('down', { status: 521 });
        if (u.startsWith('https://dweb.link')) return new Response('ssl', { status: 525 });
        throw new Error('connect ETIMEDOUT');
      }) as typeof fetch,
    });
    assert.equal(allDown.ok, false);
    assert.equal(allDown.state, 'failed');
    assert.match(allDown.reason ?? '', /HTTP 521/);
    assert.match(allDown.reason ?? '', /HTTP 525/);
    assert.match(allDown.reason ?? '', /ETIMEDOUT/);

    const downReceipt = createIpfsGatewayProbeReceipt(
      { releasePin: 'vrel-0123456789abcdef', attempt: '2', target: 'ipfs-gateway' },
      1,
      allDown,
    );
    const degradedSummary = summarizeReleaseDeployment({
      releasePin: 'vrel-0123456789abcdef',
      attempt: '2',
      requiredTargets: ['live-browser-peers', 'live-mcp-peers'],
      optionalTargets: ['ipfs-gateway', 'github-mirror'],
      observations: [
        { releasePin: 'vrel-0123456789abcdef', attempt: '2', target: 'live-browser-peers', ordinal: 1, state: 'deployed' },
        { releasePin: 'vrel-0123456789abcdef', attempt: '2', target: 'live-mcp-peers', ordinal: 1, state: 'deployed' },
        downReceipt,
        { releasePin: 'vrel-0123456789abcdef', attempt: '2', target: 'github-mirror', ordinal: 2, state: 'verified' },
      ],
    });
    assert.equal(degradedSummary.overall, 'degraded');
    assert.deepEqual(degradedSummary.degradedOptionalTargets, ['ipfs-gateway']);

    // When ipfs-gateway is required (--require-ipfs-gateway), zero verified gateways MUST halt the release
    const haltedSummary = summarizeReleaseDeployment({
      releasePin: 'vrel-0123456789abcdef',
      attempt: '2',
      requiredTargets: ['live-browser-peers', 'ipfs-gateway'],
      optionalTargets: ['github-mirror'],
      observations: [
        { releasePin: 'vrel-0123456789abcdef', attempt: '2', target: 'live-browser-peers', ordinal: 1, state: 'deployed' },
        downReceipt,
        { releasePin: 'vrel-0123456789abcdef', attempt: '2', target: 'github-mirror', ordinal: 2, state: 'verified' },
      ],
    });
    assert.equal(haltedSummary.overall, 'halted');
    assert.deepEqual(haltedSummary.haltedRequiredTargets, ['ipfs-gateway']);

    // 2. Planted tamper control: HTTP 200 with 1-bit-flipped bytes + HTTP 200 HTML page -> MUST fail closed
    const tamperedOnly = await probeReleaseIpfsGateways({
      rootCid,
      gateways: ['https://gw-bitflip.example', 'https://gw-html-200.example'],
      fetchImpl: (async (input: RequestInfo | URL) => {
        if (String(input).startsWith('https://gw-bitflip.example')) {
          return new Response(flipped, { status: 200 });
        }
        return new Response('<html>Gateway Error</html>', { status: 200 });
      }) as typeof fetch,
    });
    assert.equal(tamperedOnly.ok, false);
    assert.equal(tamperedOnly.state, 'failed');
    assert.equal(tamperedOnly.tamperedGateways.length, 2);
    assert.match(tamperedOnly.reason ?? '', /CIDv1 SHA-256 verification failed/);

    // 3. Planted invalid CID & explicit empty gateway list -> fail closed with zero network calls
    let fetchCalls = 0;
    const countingFetch: typeof fetch = async () => {
      fetchCalls++;
      return new Response(payload, { status: 200 });
    };
    const emptyGw = await probeReleaseIpfsGateways({ rootCid, gateways: [], fetchImpl: countingFetch });
    assert.equal(emptyGw.ok, false);
    assert.equal(emptyGw.state, 'failed');
    assert.match(emptyGw.reason ?? '', /zero configured trustless gateways/);

    const badCid = await probeReleaseIpfsGateways({
      rootCid: 'not-a-valid-cid',
      gateways: ['https://gw.example'],
      fetchImpl: countingFetch,
    });
    assert.equal(badCid.ok, false);
    assert.equal(badCid.state, 'failed');
    assert.match(badCid.reason ?? '', /invalid rootCid/);
    assert.equal(fetchCalls, 0);
  });

  it('verifies optional Ed25519 IPNS V2 release pointer alongside CIDv1 and fails closed on bit-flip, conflict, or mismatch', async () => {
    const payload = new TextEncoder().encode('verdant-ipns-bound-frame');
    const { cid: rootCid } = await computeCidV1Raw(payload);
    const { cid: otherCid } = await computeCidV1Raw(new TextEncoder().encode('other-frame'));
    const kp = await createEd25519IpnsKeypair();

    const validRec = await createSignedIpnsV2Record({
      privateKeyJwk: kp.privateKeyJwk,
      value: `/ipfs/${rootCid}`,
      sequence: 5,
      ttlMs: 60_000,
      v2Only: true,
    });
    const flippedRec = flipIpnsSignatureBit(validRec);
    const conflictingRec = await createSignedIpnsV2Record({
      privateKeyJwk: kp.privateKeyJwk,
      value: `/ipfs/${otherCid}`,
      sequence: 5,
      ttlMs: 60_000,
      v2Only: true,
    });

    // Positive: gw-bad returns 521 for CID & bit-flipped IPNS; gw-good returns valid CID + valid IPNS -> verified
    const okOutcome = await probeReleaseIpfsGateways({
      rootCid,
      gateways: ['https://gw-bad.example', 'https://gw-good.example'],
      ipnsPointer: { ipnsName: kp.ipnsName },
      fetchImpl: (async (input: RequestInfo | URL) => {
        const u = String(input);
        if (u.startsWith('https://gw-bad.example/ipfs/')) return new Response('down', { status: 521 });
        if (u.startsWith('https://gw-bad.example/ipns/')) return new Response(new Uint8Array(flippedRec), { status: 200 });
        if (u.startsWith('https://gw-good.example/ipfs/')) return new Response(payload, { status: 200 });
        if (u.startsWith('https://gw-good.example/ipns/')) return new Response(new Uint8Array(validRec), { status: 200 });
        return new Response('missing', { status: 404 });
      }) as typeof fetch,
    });
    assert.equal(okOutcome.ok, true);
    assert.equal(okOutcome.state, 'verified');
    assert.equal(okOutcome.ipnsVerified, true);

    // Negative control 1: CID verifies, but IPNS signature is 1-bit-flipped on all gateways -> fail closed
    const badSig = await probeReleaseIpfsGateways({
      rootCid,
      gateways: ['https://gw-good.example'],
      ipnsPointer: { ipnsName: kp.ipnsName },
      fetchImpl: (async (input: RequestInfo | URL) => {
        if (String(input).includes('/ipfs/')) return new Response(payload, { status: 200 });
        return new Response(new Uint8Array(flippedRec), { status: 200 });
      }) as typeof fetch,
    });
    assert.equal(badSig.ok, false);
    assert.equal(badSig.state, 'failed');
    assert.equal(badSig.ipnsVerified, false);

    // Negative control 2: CID verifies, but two valid IPNS records conflict at seq=5 -> fail closed
    const conflict = await probeReleaseIpfsGateways({
      rootCid,
      gateways: ['https://gw-a.example', 'https://gw-b.example'],
      ipnsPointer: { ipnsName: kp.ipnsName },
      fetchImpl: (async (input: RequestInfo | URL) => {
        const u = String(input);
        if (u.includes('/ipfs/')) return new Response(payload, { status: 200 });
        return u.startsWith('https://gw-a.example/')
          ? new Response(new Uint8Array(validRec), { status: 200 })
          : new Response(new Uint8Array(conflictingRec), { status: 200 });
      }) as typeof fetch,
    });
    assert.equal(conflict.ok, false);
    assert.equal(conflict.state, 'failed');
    assert.equal(conflict.ipnsVerified, false);
    assert.match(conflict.reason ?? '', /conflict/i);

    // Negative control 3: CID verifies, but valid IPNS points to a different CID -> fail closed
    const mismatch = await probeReleaseIpfsGateways({
      rootCid,
      gateways: ['https://gw-b.example'],
      ipnsPointer: { ipnsName: kp.ipnsName },
      fetchImpl: (async (input: RequestInfo | URL) => {
        if (String(input).includes('/ipfs/')) return new Response(payload, { status: 200 });
        return new Response(new Uint8Array(conflictingRec), { status: 200 });
      }) as typeof fetch,
    });
    assert.equal(mismatch.ok, false);
    assert.equal(mismatch.state, 'failed');
    assert.equal(mismatch.ipnsVerified, false);
    assert.match(mismatch.reason ?? '', /mismatch/i);
  });

  it('verifies end-to-end against a real loopback verdant-open-peer HTTP Trustless Gateway alongside a failing peer', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'verdant-release-gw-'));
    const peer = await startVerdantOpenPeerServer({ dataDir: tmp, host: '127.0.0.1', port: 0 });
    try {
      const frameBytes = new TextEncoder().encode(JSON.stringify({ schema: 'verdant/blank-frame-car/1', rev: 'e2e-live' }));
      const rootCid = await peer.putBlock(frameBytes);
      const missingCid = (await computeCidV1Raw(new TextEncoder().encode('never-published'))).cid;

      // 1 failing gateway + 1 live open-peer serving the verified block -> verified / live
      const liveOutcome = await probeReleaseIpfsGateways({
        rootCid,
        gateways: ['http://127.0.0.1:1', peer.url],
        timeoutMs: 2_000,
      });
      assert.equal(liveOutcome.ok, true);
      assert.equal(liveOutcome.state, 'verified');
      assert.deepEqual(liveOutcome.confirmingGateways, [peer.url]);
      assert.equal(liveOutcome.failedGateways.length, 1);

      // Missing CID on live open-peer returns 404 -> fails closed
      const missingOutcome = await probeReleaseIpfsGateways({
        rootCid: missingCid,
        gateways: [peer.url],
        timeoutMs: 2_000,
      });
      assert.equal(missingOutcome.ok, false);
      assert.equal(missingOutcome.state, 'failed');
      assert.match(missingOutcome.reason ?? '', /HTTP 404/);
    } finally {
      await peer.close();
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
