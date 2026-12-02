import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, it } from 'node:test';
import { createPrismIdentity } from './stitchKernelCustody';
import { createSignedEnvelopeV2 } from './verdantEnvelopeV2';
import {
  DEFAULT_VERDANT_GATEWAYS,
  extractHttpsGatewayUrlsFromProviders,
  getTrustlessCidGateways,
  raceGatewaysForLatestBundle,
  raceGatewaysForNewestIpnsRecord,
  raceGatewaysForVerifiedCid,
  type VerdantGatewayEntry,
} from './verdantGatewayRegistry';
import { VerdantIpnsMailboxClient } from './verdantIpnsMailbox';
import { LIVE_BUNDLE_SCHEMA, type LiveBundleManifest } from './verdantLiveUpdater';
import {
  computeCidV1Raw,
  createEd25519IpnsKeypair,
  createSignedIpnsV2Record,
  encodeIdentityCidV1,
} from './verdantOpenTransport';

const sha = (s: string) => createHash('sha256').update(s).digest('hex');

/**
 * Flips one bit inside the Ed25519 `SignatureV2` protobuf field (tag 0x42, field 8)
 * of a signed IPNS V2 record, matching Codex's `evt-ecd4efb13ee5` adversarial fixture.
 */
function flipOneBitInSignatureV2(record: Uint8Array): Uint8Array {
  const copy = new Uint8Array(record);
  // Protobuf field 8 (wire type 2 = length-delimited) has tag byte 0x42 followed by length 0x40 (64 bytes)
  for (let i = 0; i < copy.length - 66; i++) {
    if (copy[i] === 0x42 && copy[i + 1] === 0x40) {
      copy[i + 10] ^= 0x01;
      return copy;
    }
  }
  throw new Error('Could not locate SignatureV2 field (0x42 0x40) in IPNS V2 record');
}

describe('verdantGatewayRegistry — multi-gateway parallel discovery & Codex adversarial IPNS fixtures', () => {
  it('excludes localhost / loopback gateways from the default public gateway list', () => {
    assert.ok(DEFAULT_VERDANT_GATEWAYS.length >= 4);
    for (const gw of DEFAULT_VERDANT_GATEWAYS) {
      const host = new URL(gw.url).hostname;
      assert.notEqual(host, '127.0.0.1');
      assert.notEqual(host, 'localhost');
      assert.notEqual(host, '::1');
    }
  });

  it('assertion 1 & signature bit-flip: discards 1-bit-flipped SignatureV2 + wrong signer, and picks valid seq=11 regardless of response order', async () => {
    const honestKey = await createEd25519IpnsKeypair();
    const wrongKey = await createEd25519IpnsKeypair();

    const cid9 = encodeIdentityCidV1(new TextEncoder().encode(JSON.stringify({ rev: 'rev-9' })));
    const cid11 = encodeIdentityCidV1(new TextEncoder().encode(JSON.stringify({ rev: 'rev-11' })));
    const cid99 = encodeIdentityCidV1(new TextEncoder().encode(JSON.stringify({ rev: 'rev-evil-99' })));

    const rec9 = await createSignedIpnsV2Record({
      privateKeyJwk: honestKey.privateKeyJwk,
      value: `/ipfs/${cid9}`,
      sequence: 9,
      ttlMs: 60_000,
      v2Only: true,
    });
    const rec11 = await createSignedIpnsV2Record({
      privateKeyJwk: honestKey.privateKeyJwk,
      value: `/ipfs/${cid11}`,
      sequence: 11,
      ttlMs: 60_000,
      v2Only: true,
    });
    const rec11BitFlip = flipOneBitInSignatureV2(rec11);
    const rec99WrongName = await createSignedIpnsV2Record({
      privateKeyJwk: wrongKey.privateKeyJwk,
      value: `/ipfs/${cid99}`,
      sequence: 99,
      ttlMs: 60_000,
      v2Only: true,
    });

    const mockFetch: typeof fetch = async (input, init) => {
      const headerKeys = Object.keys((init?.headers ?? {}) as Record<string, string>).map((k) =>
        k.toLowerCase(),
      );
      assert.equal(headerKeys.includes('cache-control'), false);
      const u = String(input);
      if (u.startsWith('https://gw-fast-stale.example')) {
        // Responds immediately with stale seq=9
        return new Response(new Uint8Array(rec9), { status: 200 });
      }
      if (u.startsWith('https://gw-bitflip.example')) {
        return new Response(new Uint8Array(rec11BitFlip), { status: 200 });
      }
      if (u.startsWith('https://gw-wrong-name.example')) {
        return new Response(new Uint8Array(rec99WrongName), { status: 200 });
      }
      if (u.startsWith('https://gw-slow-fresh.example')) {
        // Slower gateway responds later with valid seq=11 — must still win!
        await new Promise((r) => setTimeout(r, 25));
        return new Response(new Uint8Array(rec11), { status: 200 });
      }
      return new Response('offline', { status: 503 });
    };

    const race = await raceGatewaysForNewestIpnsRecord(
      honestKey.ipnsName,
      [
        { url: 'https://gw-fast-stale.example', kind: 'delegated-routing' },
        { url: 'https://gw-bitflip.example', kind: 'trustless-gateway' },
        { url: 'https://gw-wrong-name.example', kind: 'trustless-gateway' },
        { url: 'https://gw-slow-fresh.example', kind: 'trustless-gateway' },
        { url: 'https://gw-offline.example', kind: 'delegated-routing' },
      ],
      { fetchImpl: mockFetch },
    );

    assert.ok(race.winner);
    assert.equal(race.conflictAtHighestSequence, false);
    assert.equal(race.winner.gatewayUrl, 'https://gw-slow-fresh.example');
    assert.equal(race.winner.sequence, 11);
    assert.equal(race.winner.value, `/ipfs/${cid11}`);
    assert.equal(race.winner.pointerVerifiedOnly, true);
    assert.equal(race.verifiedCount, 2);
    assert.deepEqual(race.staleGateways, [{ url: 'https://gw-fast-stale.example', sequence: 9 }]);
    assert.ok(race.refusedGateways.some((r) => r.url === 'https://gw-bitflip.example'));
    assert.ok(race.refusedGateways.some((r) => r.url === 'https://gw-wrong-name.example'));
    assert.ok(race.refusedGateways.some((r) => r.url === 'https://gw-offline.example'));
  });

  it('assertion 2 (duplicates): deduplicates identical highest-sequence records across multiple gateways cleanly', async () => {
    const honestKey = await createEd25519IpnsKeypair();
    const cid11 = encodeIdentityCidV1(new TextEncoder().encode('same-11'));
    const rec11 = await createSignedIpnsV2Record({
      privateKeyJwk: honestKey.privateKeyJwk,
      value: `/ipfs/${cid11}`,
      sequence: 11,
      ttlMs: 60_000,
      v2Only: true,
    });

    const race = await raceGatewaysForNewestIpnsRecord(
      honestKey.ipnsName,
      [
        { url: 'https://gw-a.example', kind: 'delegated-routing' },
        { url: 'https://gw-b.example', kind: 'trustless-gateway' },
      ],
      { fetchImpl: (async () => new Response(new Uint8Array(rec11), { status: 200 })) as typeof fetch },
    );

    assert.ok(race.winner);
    assert.equal(race.conflictAtHighestSequence, false);
    assert.equal(race.winner.sequence, 11);
    assert.equal(race.winner.confirmingGateways.length, 2);
  });

  it('assertion 3 (cached retention & mandatory revalidation): retains newer valid cache over stale gateways, and discards corrupted cache', async () => {
    const honestKey = await createEd25519IpnsKeypair();
    const cid9 = encodeIdentityCidV1(new TextEncoder().encode('stale-9'));
    const cid11 = encodeIdentityCidV1(new TextEncoder().encode('cached-11'));

    const rec9 = await createSignedIpnsV2Record({
      privateKeyJwk: honestKey.privateKeyJwk,
      value: `/ipfs/${cid9}`,
      sequence: 9,
      ttlMs: 60_000,
      v2Only: true,
    });
    const rec11 = await createSignedIpnsV2Record({
      privateKeyJwk: honestKey.privateKeyJwk,
      value: `/ipfs/${cid11}`,
      sequence: 11,
      ttlMs: 60_000,
      v2Only: true,
    });
    const staleOnlyFetch = (async () => new Response(new Uint8Array(rec9), { status: 200 })) as typeof fetch;

    // 3a. Valid cached seq=11 beats stale live gateway seq=9
    const retained = await raceGatewaysForNewestIpnsRecord(
      honestKey.ipnsName,
      [{ url: 'https://gw-stale.example', kind: 'delegated-routing' }],
      { fetchImpl: staleOnlyFetch, cached: { recordBytes: rec11, gatewayUrl: 'cache' } },
    );
    assert.ok(retained.winner);
    assert.equal(retained.winner.source, 'cache');
    assert.equal(retained.winner.sequence, 11);
    assert.equal(retained.winner.value, `/ipfs/${cid11}`);

    // 3b. Corrupted (1-bit-flipped) cached seq=11 fails revalidation -> live valid seq=9 wins
    const revalidated = await raceGatewaysForNewestIpnsRecord(
      honestKey.ipnsName,
      [{ url: 'https://gw-stale.example', kind: 'delegated-routing' }],
      {
        fetchImpl: staleOnlyFetch,
        cached: { recordBytes: flipOneBitInSignatureV2(rec11), gatewayUrl: 'cache' },
      },
    );
    assert.ok(revalidated.winner);
    assert.equal(revalidated.winner.source, 'gateway');
    assert.equal(revalidated.winner.sequence, 9);
    assert.ok(revalidated.refusedGateways.some((r) => r.url === 'cache'));
  });

  it('assertion 4 (conflicting values at same highest sequence): fails closed instead of arbitrarily choosing', async () => {
    const honestKey = await createEd25519IpnsKeypair();
    const cidA = encodeIdentityCidV1(new TextEncoder().encode('branch-A'));
    const cidB = encodeIdentityCidV1(new TextEncoder().encode('branch-B'));

    const rec11A = await createSignedIpnsV2Record({
      privateKeyJwk: honestKey.privateKeyJwk,
      value: `/ipfs/${cidA}`,
      sequence: 11,
      ttlMs: 60_000,
      v2Only: true,
    });
    const rec11B = await createSignedIpnsV2Record({
      privateKeyJwk: honestKey.privateKeyJwk,
      value: `/ipfs/${cidB}`,
      sequence: 11,
      ttlMs: 60_000,
      v2Only: true,
    });

    const race = await raceGatewaysForNewestIpnsRecord(
      honestKey.ipnsName,
      [
        { url: 'https://gw-a.example', kind: 'delegated-routing' },
        { url: 'https://gw-b.example', kind: 'trustless-gateway' },
      ],
      {
        fetchImpl: (async (input: RequestInfo | URL) =>
          String(input).startsWith('https://gw-a.example')
            ? new Response(new Uint8Array(rec11A), { status: 200 })
            : new Response(new Uint8Array(rec11B), { status: 200 })) as typeof fetch,
      },
    );

    assert.equal(race.winner, null);
    assert.equal(race.conflictAtHighestSequence, true);
    assert.equal(race.conflictingValues.length, 2);
  });

  it('assertion 5 (no valid records): returns winner=null when every gateway fails or serves invalid signatures', async () => {
    const honestKey = await createEd25519IpnsKeypair();
    const cid11 = encodeIdentityCidV1(new TextEncoder().encode('bad-11'));
    const rec11 = await createSignedIpnsV2Record({
      privateKeyJwk: honestKey.privateKeyJwk,
      value: `/ipfs/${cid11}`,
      sequence: 11,
      ttlMs: 60_000,
      v2Only: true,
    });
    const flipped = flipOneBitInSignatureV2(rec11);

    const race = await raceGatewaysForNewestIpnsRecord(
      honestKey.ipnsName,
      [
        { url: 'https://gw-flipped.example', kind: 'trustless-gateway' },
        { url: 'https://gw-down.example', kind: 'delegated-routing' },
      ],
      {
        fetchImpl: (async (input: RequestInfo | URL) =>
          String(input).startsWith('https://gw-flipped.example')
            ? new Response(new Uint8Array(flipped), { status: 200 })
            : new Response('err', { status: 503 })) as typeof fetch,
      },
    );

    assert.equal(race.winner, null);
    assert.equal(race.verifiedCount, 0);
    assert.equal(race.conflictAtHighestSequence, false);
    assert.equal(race.refusedGateways.length, 2);
  });

  it('assertion 6 (browser update path replay): VerdantIpnsMailboxClient concurrently races gateways, rejects 1-bit flip, and retains newer cached head against stale polls', async () => {
    const peerKey = await createEd25519IpnsKeypair();
    const peerId = await createPrismIdentity({ slug: 'peer', carrier: 'browser' });

    const env9 = await createSignedEnvelopeV2(peerId, {
      deliveryClass: 'persistent',
      payloadKind: 'thread-event',
      destinationKeyId: 'thr-test',
      payload: { seqNote: 'msg-9' },
    });
    const env11 = await createSignedEnvelopeV2(peerId, {
      deliveryClass: 'persistent',
      payloadKind: 'thread-event',
      destinationKeyId: 'thr-test',
      payload: { seqNote: 'msg-11' },
    });

    const rec9 = await createSignedIpnsV2Record({
      privateKeyJwk: peerKey.privateKeyJwk,
      value: `/ipfs/${encodeIdentityCidV1(new TextEncoder().encode(JSON.stringify(env9)))}`,
      sequence: 9,
      ttlMs: 60_000,
      v2Only: true,
    });
    const rec11 = await createSignedIpnsV2Record({
      privateKeyJwk: peerKey.privateKeyJwk,
      value: `/ipfs/${encodeIdentityCidV1(new TextEncoder().encode(JSON.stringify(env11)))}`,
      sequence: 11,
      ttlMs: 60_000,
      v2Only: true,
    });
    const rec11Flipped = flipOneBitInSignatureV2(rec11);

    let allStaleNow = false;
    const client = new VerdantIpnsMailboxClient({
      readGateways: [
        { url: 'https://gw-stale.example', kind: 'delegated-routing' },
        { url: 'https://gw-corrupt.example', kind: 'trustless-gateway' },
        { url: 'https://gw-fresh.example', kind: 'trustless-gateway' },
      ],
      fetchImpl: (async (input: RequestInfo | URL) => {
        const u = String(input);
        if (allStaleNow) return new Response(new Uint8Array(rec9), { status: 200 });
        if (u.startsWith('https://gw-stale.example')) return new Response(new Uint8Array(rec9), { status: 200 });
        if (u.startsWith('https://gw-corrupt.example')) {
          return new Response(new Uint8Array(rec11Flipped), { status: 200 });
        }
        return new Response(new Uint8Array(rec11), { status: 200 });
      }) as typeof fetch,
    });

    const first = await client.pollPeerMailbox(peerKey.ipnsName);
    assert.equal(first.headSeq, 11);
    assert.equal(first.envelopes.length, 1);
    assert.equal((first.envelopes[0].payload as { seqNote?: string }).seqNote, 'msg-11');
    assert.ok(first.refused.some((r) => r.includes('gw-corrupt.example')));

    // Next poll: every gateway serves stale seq=9 -> client revalidates & retains seq=11, never regresses!
    allStaleNow = true;
    const second = await client.pollPeerMailbox(peerKey.ipnsName);
    assert.equal(second.headSeq, 11);
    assert.equal(second.envelopes.length, 0);
  });

  it('races public app-site gateways in parallel and discovers the newest verified live-bundle.json', async () => {
    const oldManifest: LiveBundleManifest = {
      schema: LIVE_BUNDLE_SCHEMA,
      rev: 'rev-old',
      version: '0.15.3',
      builtAt: '2026-11-29T20:00:00.000Z',
      entryJs: './assets/app-old.js',
      entryJsSha256: sha('old'),
      entryCss: [],
      cssSha256: {},
    };
    const newManifest: LiveBundleManifest = {
      schema: LIVE_BUNDLE_SCHEMA,
      rev: 'rev-new',
      version: '0.15.4',
      builtAt: '2026-11-29T22:30:00.000Z',
      entryJs: './assets/app-new.js',
      entryJsSha256: sha('new'),
      entryCss: [],
      cssSha256: {},
    };

    const gateways: VerdantGatewayEntry[] = [
      { id: 'mirror-a', label: 'Public Mirror A', url: 'https://mirror-a.example/', kind: 'app-site' },
      { id: 'mirror-b', label: 'Public Mirror B', url: 'https://mirror-b.example/', kind: 'app-site' },
    ];

    const res = await raceGatewaysForLatestBundle(gateways, {
      fetchImpl: (async (input: RequestInfo | URL) => {
        if (String(input).startsWith('https://mirror-b.example/')) {
          return new Response(JSON.stringify(newManifest), { status: 200 });
        }
        return new Response(JSON.stringify(oldManifest), { status: 200 });
      }) as typeof fetch,
    });

    assert.equal(res.probes.length, 2);
    assert.equal(res.freshest?.gatewayId, 'mirror-b');
    assert.equal(res.freshest?.rev, 'rev-new');
  });

  it('races multiple trustless gateways for CIDv1 raw blocks, rejects HTTP 521/525 and tampered bytes, and fails closed when zero verify', async () => {
    const builtInTrustless = getTrustlessCidGateways(DEFAULT_VERDANT_GATEWAYS);
    assert.ok(builtInTrustless.length >= 4);
    assert.ok(builtInTrustless.includes('https://ipfs.filebase.io'));

    const bytes = new TextEncoder().encode('verdant-cidv1-race-fixture');
    const { cid } = await computeCidV1Raw(bytes);
    const corrupted = new Uint8Array(bytes);
    corrupted[3] ^= 0x01;

    const race = await raceGatewaysForVerifiedCid(
      cid,
      [
        'https://trustless-gateway.link',
        'https://gw-tampered.example',
        'https://gw-healthy.example',
      ],
      {
        fetchImpl: (async (input: RequestInfo | URL, init?: RequestInit) => {
          const headerKeys = Object.keys((init?.headers ?? {}) as Record<string, string>).map((k) =>
            k.toLowerCase(),
          );
          assert.equal(headerKeys.includes('cache-control'), false);
          const u = String(input);
          if (u.startsWith('https://trustless-gateway.link/')) return new Response('down', { status: 521 });
          if (u.startsWith('https://gw-tampered.example/')) return new Response(corrupted, { status: 200 });
          return new Response(bytes, { status: 200 });
        }) as typeof fetch,
      },
    );

    assert.equal(race.ok, true);
    assert.equal(race.verifiedCount, 1);
    assert.equal(race.winner?.gatewayUrl, 'https://gw-healthy.example');
    assert.deepEqual(race.winner?.bytes, bytes);
    assert.equal(race.tamperedGateways.length, 1);
    assert.equal(race.tamperedGateways[0].url, 'https://gw-tampered.example');
    assert.equal(race.refusedGateways.length, 2);

    // Planted negative control: zero verified gateways MUST return ok=false, winner=null
    const noneValid = await raceGatewaysForVerifiedCid(
      cid,
      ['https://trustless-gateway.link', 'https://gw-tampered.example'],
      {
        fetchImpl: (async (input: RequestInfo | URL) =>
          String(input).startsWith('https://trustless-gateway.link/')
            ? new Response('ssl', { status: 525 })
            : new Response(corrupted, { status: 200 })) as typeof fetch,
      },
    );
    assert.equal(noneValid.ok, false);
    assert.equal(noneValid.winner, null);
    assert.equal(noneValid.verifiedCount, 0);
    assert.equal(noneValid.tamperedGateways.length, 1);
  });

  it('extractHttpsGatewayUrlsFromProviders accepts public HTTPS HTTP-gateway multiaddrs and refuses loopback, RFC1918, plain HTTP, and bitswap-only peers', () => {
    const urls = extractHttpsGatewayUrlsFromProviders([
      {
        Schema: 'peer',
        ID: 'p-valid',
        Addrs: ['/dns4/gw1.example/tcp/443/https', '/dns/gw2.example/tcp/8443/https'],
        Protocols: ['transport-ipfs-gateway-http'],
      },
      {
        Schema: 'peer',
        ID: 'p-unsafe',
        Addrs: [
          '/dns4/localhost/tcp/443/https',
          '/dns4/127.0.0.1/tcp/443/https',
          '/dns4/10.0.0.5/tcp/443/https',
          '/dns4/192.168.1.10/tcp/443/https',
          '/dns4/172.16.0.2/tcp/443/https',
          '/dns4/plain.example/tcp/80/http',
        ],
        Protocols: ['transport-ipfs-gateway-http'],
      },
      {
        Schema: 'peer',
        ID: 'p-bitswap-only',
        Addrs: ['/dns4/bitswap.example/tcp/443/https'],
        Protocols: ['transport-bitswap'],
      },
    ]);
    assert.deepEqual(urls, ['https://gw1.example', 'https://gw2.example:8443']);
  });
});
