import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { blake3 as studioBlake3, jcs as studioJcs } from '../generated/studio/history-envelope.mjs';
import { RELEASE_LEDGER_PATH, buildReleaseLedger, finalTargetStates, writeReleaseLedger } from '../../scripts/release-ledger';
import type { GrantEvent, OwnerKey } from '../../scripts/verdant-mcp-release';
import {
  RELEASE_RECEIPTS_SCHEMA,
  SPACE_PANELS,
  attachReleaseReceipts,
  checkReleaseGrant,
  fetchSpacePanelText,
  parseReleaseLedger,
  releaseFeatures,
  summarizeTargets,
  type LedgerEntry,
  type ReleaseLedger,
} from './verdantUiProgram';

const te = new TextEncoder();

async function signedGrant(keys: CryptoKeyPair, prismId: string, proposalDigest: string): Promise<GrantEvent> {
  const jwk = await crypto.subtle.exportKey('jwk', keys.publicKey);
  const unsigned = {
    schema: 'verdant/thread-event/1' as const,
    threadId: 'thr-test',
    kind: 'approval',
    at: '2026-11-30T17:00:00.000Z',
    senderPrismId: prismId,
    senderKind: 'human',
    mlsEpoch: 1,
    body: 'Approved',
    data: { proposalDigest, decision: 'grant' },
  };
  const digest = `blake3:${studioBlake3(te.encode(studioJcs(unsigned)))}`;
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keys.privateKey, te.encode(studioJcs({ ...unsigned, digest }))),
  );
  return {
    ...unsigned,
    id: `evt-${digest.slice(7, 19)}`,
    digest,
    signatureHex: Array.from(sig, (b) => b.toString(16).padStart(2, '0')).join(''),
    publicKeyJwk: { x: jwk.x, y: jwk.y },
  };
}

describe('VerdantUI Space release ledger', () => {
  it('publishes each release with its gates and final target states, never the personal grant', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'ledger-'));
    const dist = mkdtempSync(join(tmpdir(), 'ledger-dist-'));
    try {
      const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
      const grant = await signedGrant(keys, 'prism:human-test', `verdantui-v1.0.0@${'a'.repeat(40)}`);
      writeFileSync(
        join(dir, 'vrel-aaaa.json'),
        JSON.stringify({
          version: '1.0.0', rev: 'r1', commit: 'a'.repeat(40), issuedAt: '2026-11-30T10:00:00Z', stage: 'production',
          qa: { gatesPassed: 2, gatesFailed: 0, gates: [{ name: 'lint', ok: true, ms: 1000 }, { name: 'test', ok: true, ms: 2000 }] },
          mcpSha256: 'f'.repeat(64),
        }),
      );
      writeFileSync(join(dir, 'vrel-aaaa-grant.json'), JSON.stringify(grant));
      writeFileSync(
        join(dir, 'vrel-aaaa-receipts.json'),
        JSON.stringify({
          summary: { overall: 'degraded' },
          receipts: [
            { target: 'live-browser-peers', ordinal: 0, state: 'staged' },
            { target: 'live-browser-peers', ordinal: 1, state: 'deployed' },
            { target: 'ipfs-gateway', ordinal: 0, state: 'staged' },
            { target: 'ipfs-gateway', ordinal: 1, state: 'failed', reason: 'not provided on the DHT' },
          ],
        }),
      );
      // A later release still being published has no receipts yet.
      writeFileSync(
        join(dir, 'vrel-bbbb.json'),
        JSON.stringify({ version: '1.0.1', rev: 'r2', commit: 'b'.repeat(40), issuedAt: '2026-11-30T11:00:00Z', stage: 'production', qa: { gatesPassed: 11, gatesFailed: 0 } }),
      );

      writeReleaseLedger(dir, dist);
      const ledger = parseReleaseLedger(JSON.parse(readFileSync(join(dist, RELEASE_LEDGER_PATH), 'utf8')));
      assert.deepEqual(ledger.releases.map((r) => r.version), ['1.0.1', '1.0.0']);
      const [pending, done] = ledger.releases as LedgerEntry[];
      assert.equal(pending.targets, null);
      assert.equal(summarizeTargets(pending).pending, true);
      assert.deepEqual(summarizeTargets(done).live, ['live-browser-peers']);
      assert.equal(summarizeTargets(done).degraded[0].reason, 'not provided on the DHT');
      assert.equal(done.gates?.length, 2);
      assert.equal(done.mcpSha256, 'f'.repeat(64));

      // The approval stays out of the public file; a member checks their own copy of it.
      assert.equal(done.grant, null);
      assert.doesNotMatch(readFileSync(join(dist, RELEASE_LEDGER_PATH), 'utf8'), /prism:human-test/);
      const jwk = await crypto.subtle.exportKey('jwk', keys.publicKey);
      const human: OwnerKey = { prismId: 'prism:human-test', publicKeyXY: [jwk.x!, jwk.y!] };
      const asMember = { ...done, grant };
      assert.equal((await checkReleaseGrant(asMember, [human])).state, 'verified');
      // The same grant does not verify under a key that did not sign it.
      const other = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
      const ojwk = await crypto.subtle.exportKey('jwk', other.publicKey);
      assert.equal((await checkReleaseGrant(asMember, [{ prismId: 'prism:human-test', publicKeyXY: [ojwk.x!, ojwk.y!] }])).state, 'refused');
      // A grant for another version never authorizes this one.
      assert.equal((await checkReleaseGrant({ ...asMember, version: '9.9.9' }, [human])).state, 'refused');
      assert.equal((await checkReleaseGrant(pending, [human])).state, 'absent');
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(dist, { recursive: true, force: true });
    }
  });

  it('keeps each target at its last state and refuses a malformed ledger', () => {
    assert.deepEqual(
      finalTargetStates([
        { target: 'github-mirror', ordinal: 0, state: 'staged' },
        { target: 'github-mirror', ordinal: 2, state: 'verified' },
        { target: 'github-mirror', ordinal: 1, state: 'deployed' },
      ]),
      [{ target: 'github-mirror', state: 'verified' }],
    );
    // Conflicting states at the same highest ordinal fail closed to `unresolved`
    const conflict = finalTargetStates([
      { target: 'ipfs-gateway', ordinal: 1, state: 'verified' },
      { target: 'ipfs-gateway', ordinal: 1, state: 'failed' },
    ]);
    assert.equal(conflict[0]?.state, 'unresolved');
    assert.deepEqual(
      summarizeTargets({
        version: '0.18.29',
        pin: 'vrel-00aa11bb22cc33dd',
        rev: 'r',
        commit: 'c0ffee',
        issuedAt: '2026-12-02T00:00:00.000Z',
        stage: 'production',
        gatesPassed: 12,
        gatesFailed: 0,
        gates: null,
        mcpSha256: null,
        grant: null,
        overall: 'degraded',
        targets: [
          { target: 'live-browser-peers', state: 'deployed', required: true },
          { target: 'ipfs-gateway', state: 'refused', required: false },
          { target: 'github-mirror', state: 'rolled-back', required: false },
          { target: 'archive-tier', state: 'unresolved', required: false },
        ],
      }).degraded.map((d) => d.target).sort(),
      ['archive-tier', 'github-mirror', 'ipfs-gateway'].sort(),
    );
    assert.throws(() => parseReleaseLedger({ schema: 'other', releases: [] }), /ERR_LEDGER_SCHEMA/);
    assert.throws(
      () => parseReleaseLedger({ schema: 'verdant-ui/release-ledger/1', releases: [{ version: '1', pin: 'nope' }] }),
      /ERR_LEDGER_ENTRY/,
    );
    assert.equal(buildReleaseLedger(join(tmpdir(), 'no-such-releases-dir')).releases.length, 0);
  });
});

describe('VerdantUI Space target receipts and contributed panels', () => {
  const entry: LedgerEntry = {
    version: '0.18.6',
    pin: 'vrel-00aa11bb22cc33dd',
    rev: 'r',
    commit: 'c0ffee',
    issuedAt: '2026-11-30T18:00:00.000Z',
    stage: 'production',
    gatesPassed: 1,
    gatesFailed: 0,
    gates: [{ name: 'test:unit', ok: true, ms: 1000 }],
    mcpSha256: null,
    grant: null,
    targets: null,
    overall: null,
  };
  const ledger: ReleaseLedger = { schema: 'verdant-ui/release-ledger/1', releases: [entry] };
  const receipts = (sender: string, digest: string) => ({
    id: 'evt-r',
    senderPrismId: sender,
    data: {
      schema: RELEASE_RECEIPTS_SCHEMA,
      pin: entry.pin,
      version: entry.version,
      releaseDigest: digest,
      overall: 'degraded',
      targets: [
        { target: 'live-browser-peers', state: 'deployed', required: true },
        { target: 'ipfs-gateway', state: 'failed', required: false },
      ],
    },
  });

  it('shows awaiting receipts until a publisher signs them, then attaches them to the same pin', () => {
    assert.equal(summarizeTargets(entry).pending, true);
    const publishers = new Set(['prism:publisher']);
    const got = attachReleaseReceipts(ledger, [receipts('prism:publisher', 'verdantui-v0.18.6@c0ffee+mcp.sha256-ab')], publishers);
    const t = summarizeTargets(got.releases[0]!);
    assert.deepEqual(t.live, ['live-browser-peers']);
    assert.equal(t.degraded[0]?.required, false);
    // Planted defects: an unanchored sender, or receipts naming another commit, attach nothing.
    assert.equal(attachReleaseReceipts(ledger, [receipts('prism:mallory', 'verdantui-v0.18.6@c0ffee')], publishers).releases[0]!.targets, null);
    assert.equal(attachReleaseReceipts(ledger, [receipts('prism:publisher', 'verdantui-v0.18.6@beef')], publishers).releases[0]!.targets, null);
  });

  it('feeds the release view one feature per release, holding publish on the signed grant', () => {
    const [f] = releaseFeatures(ledger, { [entry.pin]: { state: 'verified', signer: 'prism:alex', eventId: 'evt-g' } });
    assert.equal(f!.name, 'v0.18.6');
    assert.deepEqual(f!.gates.map((g) => [g.id, g.state]), [['gate:test:unit', 'passed'], ['grant', 'passed']]);
    assert.deepEqual(f!.automations[0]!.requires, ['gate:test:unit', 'grant']);
    const [unsigned] = releaseFeatures(ledger, {});
    assert.equal(unsigned!.gates.find((g) => g.id === 'grant')!.state, 'pending');
  });

  it('serves each contributed panel only with the bytes that were approved', async () => {
    for (const [path, { sha256 }] of Object.entries(SPACE_PANELS)) {
      const bytes = readFileSync(join('public', 'space', path));
      const serve: typeof fetch = async () => new Response(bytes);
      await fetchSpacePanelText(path as keyof typeof SPACE_PANELS, 'http://localhost/', serve);
      assert.equal(sha256.length, 64);
    }
    // Planted defect: one changed byte is refused before it can run.
    const tampered = Buffer.from(readFileSync(join('public', 'space', 'release-view.mjs')));
    tampered[0] ^= 1;
    await assert.rejects(
      fetchSpacePanelText('release-view.mjs', 'http://localhost/', async () => new Response(tampered)),
      /ERR_PANEL_DIGEST/,
    );
  });
});
