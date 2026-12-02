import assert from 'node:assert/strict';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { startVerdantHost } from '../../scripts/verdant-host';
import {
  judgeMirrorPublish,
  resolveDelegatedRoutingEndpoints,
  resolveIpfsGatewayUrls,
} from '../../scripts/mirror-publish';
import { KERNEL_PIN_SPEC, createPrismIdentity, shardStch2KofN, signJournalBatch } from './stitchKernelCustody';

async function createTempDistFixture(baseDir: string): Promise<string> {
  const distDir = join(baseDir, 'dist-fixture');
  mkdirSync(join(distDir, 'holos'), { recursive: true });
  mkdirSync(join(distDir, 'shards/kernel'), { recursive: true });
  writeFileSync(join(distDir, 'index.html'), '<!doctype html><html><body>VerdantUI</body></html>\n', 'utf8');
  copyFileSync(join(process.cwd(), 'app/.prism/build/verdant-ui.holo'), join(distDir, 'holos/verdant-ui.holo'));

  const capsule = new TextEncoder().encode('verdant-ui-kernel-fixture');
  const shards = await shardStch2KofN(capsule, 4, 8);
  const shardFiles: string[] = [];
  for (const s of shards) {
    const name = `shard-${s.index}.stch`;
    writeFileSync(join(distDir, 'shards/kernel', name), s.rawBytes);
    shardFiles.push(`kernel/${name}`);
  }
  writeFileSync(
    join(distDir, 'verdant-pin.json'),
    `${JSON.stringify(
      {
        spec: KERNEL_PIN_SPEC,
        name: 'stitch://verdant/verdant-ui',
        capsuleKappa: shards[0].manifestRootHex,
        capsuleByteLen: capsule.byteLength,
        dataShardsK: 4,
        totalShardsN: 8,
        mirrors: ['https://github.com/afflom/VerdantUI'],
        shardFiles,
      },
      null,
      2,
    )}\n`,
    'utf8',
  );
  return distDir;
}

describe('VerdantUI local host (npm run host), PR #565 MCP relay, & mirror-only judge', () => {
  it('refuses starting local host when github is the sole carrier', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'verdant-host-refuse-'));
    try {
      const distDir = await createTempDistFixture(tmp);
      await assert.rejects(
        () =>
          startVerdantHost({
            host: '127.0.0.1',
            port: 0,
            distDir,
            dataDir: join(tmp, 'data'),
            carriers: ['github'],
          }),
        /github is mirror only/,
      );
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('serves dist with COOP/COEP, 5 Studio journeys, PR #565 MCP relay admissions/refusals, VE-24 sync, and OTLP/JSONL', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'verdant-host-live-'));
    const distDir = await createTempDistFixture(tmp);
    const dataDir = join(tmp, 'data');
    const running = await startVerdantHost({
      host: '127.0.0.1',
      port: 0,
      distDir,
      dataDir,
      carriers: ['local', 'browser'],
    });
    try {
      // 1. Root page carries COOP/COEP headers for SharedArrayBuffer
      const rootRes = await fetch(running.url);
      assert.equal(rootRes.status, 200);
      assert.equal(rootRes.headers.get('cross-origin-opener-policy'), 'same-origin');
      assert.equal(rootRes.headers.get('cross-origin-embedder-policy'), 'credentialless');

      // 2. Local Stitch shard relay serves STCH2_RS shards cleanly
      const shardRes = await fetch(`${running.url}shards/kernel/shard-4.stch`);
      assert.equal(shardRes.status, 200);
      const shardBuf = new Uint8Array(await shardRes.arrayBuffer());
      assert.equal(new TextDecoder().decode(shardBuf.subarray(0, 8)), 'STCH2_RS');

      // 3. Health endpoint confirms mirror-only GitHub role
      const health = (await (await fetch(`${running.url}_verdant/health`)).json()) as Record<string, unknown>;
      assert.equal(health.ok, true);
      assert.equal(health.verdantUri, 'stitch://verdant/verdant-ui');
      assert.equal(health.githubRole, 'mirror');

      // 3b. Custody relay imports a verified pin+shard and serves it cleanly on /_verdant/custody/*
      const fixturePin = JSON.parse(readFileSync(join(distDir, 'verdant-pin.json'), 'utf8')) as Record<string, unknown>;
      const fixtureShard4 = readFileSync(join(distDir, 'shards/kernel/shard-4.stch'));
      const importRes = await fetch(`${running.url}_verdant/custody/import`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          pin: fixturePin,
          shardsBase64: [fixtureShard4.toString('base64')],
        }),
      });
      assert.equal(importRes.status, 200);
      const custodyList = (await (await fetch(`${running.url}_verdant/custody`)).json()) as {
        ok: boolean;
        packages: Array<{ name: string; capsuleKappa: string; held: number[] }>;
      };
      assert.equal(custodyList.ok, true);
      assert.equal(custodyList.packages.length, 1);
      assert.deepEqual(custodyList.packages[0].held, [4]);
      const servedShard = await fetch(
        `${running.url}_verdant/custody/${custodyList.packages[0].capsuleKappa}/shard-4.stch`,
      );
      assert.equal(servedShard.status, 200);
      assert.deepEqual(Buffer.from(await servedShard.arrayBuffer()), fixtureShard4);

      // 4. All 5 canonical Studio journeys answer with Observer parity; unknown journey refused
      for (const j of ['coordination', 'creator', 'approval', 'instances', 'mirror']) {
        const jRes = await fetch(`${running.url}_verdant/gui/${j}?role=agent&participant=prism:agent`);
        assert.equal(jRes.status, 200);
        const body = (await jRes.json()) as { ok: boolean; uri: string; observed: string };
        assert.equal(body.ok, true);
        assert.equal(body.uri, `verdant-ui://gui/${j}`);
        assert.equal(body.observed, `observed\tagent\t${j}`);
      }
      const badJourney = await fetch(`${running.url}_verdant/gui/unknown-surface`);
      assert.equal(badJourney.status, 400);

      // 5. POST /_verdant/mcp: valid signed call admitted + all 7 PR #565 refusal classes return MCP CallToolResult isError: true
      const callMcp = async (payload: Record<string, unknown>) => {
        const res = await fetch(`${running.url}_verdant/mcp`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        return (await res.json()) as {
          content: Array<{ type: string; text: string }>;
          isError: boolean;
          resultType: string;
        };
      };

      const baseCall = () => ({
        tool: 'verdant_instance_status',
        agent: 'prism:agent',
        maintainer: running.prismId,
        audience: 'verdant-ui',
        nonce: `nonce-${Math.random().toString(16).slice(2)}`,
        issuedMs: Date.now(),
        relay: {
          frames: 2,
          receivedFrames: 2,
          bytes: 128,
          receivedBytes: 128,
          digestVerified: true,
          utf8Verified: true,
          envelopeVerified: true,
          sessionVerified: true,
          consentVerified: true,
        },
      });

      const validNonce = 'nonce-replay-check-1';
      const okRes = await callMcp({ ...baseCall(), nonce: validNonce });
      assert.equal(okRes.isError, false);
      assert.equal(okRes.resultType, 'complete');
      assert.match(okRes.content[0].text, /stitch:\/\/verdant\/verdant-ui/);

      const replayRes = await callMcp({ ...baseCall(), nonce: validNonce });
      assert.equal(replayRes.isError, true);
      assert.match(replayRes.content[0].text, /replayed mcp nonce/);

      const incompleteRes = await callMcp({
        ...baseCall(),
        relay: { frames: 2, receivedFrames: 1, bytes: 128, receivedBytes: 64 },
      });
      assert.equal(incompleteRes.isError, true);
      assert.match(incompleteRes.content[0].text, /relay not assembled/);

      const unverifiedRes = await callMcp({
        ...baseCall(),
        relay: { frames: 1, receivedFrames: 1, bytes: 64, receivedBytes: 64, consentVerified: false },
      });
      assert.equal(unverifiedRes.isError, true);
      assert.match(unverifiedRes.content[0].text, /relay checks unverified/);

      const unlinkedRes = await callMcp({ ...baseCall(), agent: 'prism:rogue' });
      assert.equal(unlinkedRes.isError, true);
      assert.match(unlinkedRes.content[0].text, /unlinked agent/);

      const wrongAudRes = await callMcp({ ...baseCall(), audience: 'verdant-engine' });
      assert.equal(wrongAudRes.isError, true);
      assert.match(wrongAudRes.content[0].text, /wrong mcp audience/);

      const staleRes = await callMcp({ ...baseCall(), issuedMs: Date.now() - 120_000 });
      assert.equal(staleRes.isError, true);
      assert.match(staleRes.content[0].text, /stale mcp timestamp/);

      const scopeRes = await callMcp({ ...baseCall(), grantedScope: ['verdant_perceive'] });
      assert.equal(scopeRes.isError, true);
      assert.match(scopeRes.content[0].text, /tool outside granted scope/);

      // 6. VE-24 sync accepts same prism:id and refuses foreign prism:id
      const savedIdentity = JSON.parse(readFileSync(join(dataDir, 'identity.json'), 'utf8')).identity;
      const ownBatch = await signJournalBatch(savedIdentity, [
        { seq: 1, at: new Date().toISOString(), kind: 'note', payload: { ok: true } },
      ]);
      const syncOk = await fetch(`${running.url}_verdant/sync`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(ownBatch),
      });
      assert.equal(syncOk.status, 200);

      const stranger = await createPrismIdentity({ slug: 'stranger', carrier: 'phone' });
      const foreignBatch = await signJournalBatch(stranger, [
        { seq: 1, at: new Date().toISOString(), kind: 'note', payload: { ok: false } },
      ]);
      const syncRefused = await fetch(`${running.url}_verdant/sync`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(foreignBatch),
      });
      assert.equal(syncRefused.status, 403);

      // 7. OTLP/JSONL telemetry sink carries valid newline-delimited W3C OTLP/JSON lines
      assert.equal(existsSync(running.telemetryPath), true);
      const otlpLines = readFileSync(running.telemetryPath, 'utf8').trim().split('\n');
      assert.ok(otlpLines.length >= 3);
      const parsedLines = otlpLines.map((l) => JSON.parse(l) as Record<string, unknown>);
      assert.ok(parsedLines.some((l) => 'resourceSpans' in l));
      assert.ok(parsedLines.some((l) => 'resourceLogs' in l));
      assert.ok(parsedLines.some((l) => 'resourceMetrics' in l));
    } finally {
      await running.close();
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('judges mirror releases through VerdantUI.Mirror (approves maintainer + green gates, refuses failures/non-maintainers)', async () => {
    const approved = await judgeMirrorPublish({
      viewerPrismId: 'prism:alex',
      maintainerPrismId: 'prism:alex',
      gatesPassed: 11,
      gatesFailed: 0,
      semver: '0.15.0',
    });
    assert.equal(approved.ok, true);
    assert.equal(approved.verdict, 'ok\tmirror\tpublish');

    const nonMaint = await judgeMirrorPublish({
      viewerPrismId: 'prism:bob',
      maintainerPrismId: 'prism:alex',
      gatesPassed: 11,
      gatesFailed: 0,
      semver: '0.15.0',
    });
    assert.equal(nonMaint.ok, false);
    assert.match(nonMaint.verdict, /only maintainer publishes mirror/);

    const failedGate = await judgeMirrorPublish({
      viewerPrismId: 'prism:alex',
      maintainerPrismId: 'prism:alex',
      gatesPassed: 10,
      gatesFailed: 1,
      semver: '0.15.0',
    });
    assert.equal(failedGate.ok, false);
    assert.match(failedGate.verdict, /mirror gates failed/);

    const badSemver = await judgeMirrorPublish({
      viewerPrismId: 'prism:alex',
      maintainerPrismId: 'prism:alex',
      gatesPassed: 11,
      gatesFailed: 0,
      semver: '01.15.0',
    });
    assert.equal(badSemver.ok, false);
    assert.match(badSemver.verdict, /mirror requires semver/);
  });

  it('resolves multi-gateway IPFS probe configuration cleanly with explicit override isolation', () => {
    const defaults = resolveIpfsGatewayUrls([], {});
    assert.equal(defaults.explicit, false);
    assert.ok(defaults.gateways.length >= 4);
    assert.ok(defaults.gateways.includes('https://ipfs.filebase.io'));
    assert.ok(resolveDelegatedRoutingEndpoints([], defaults.explicit, {}).includes('https://delegated-ipfs.dev'));

    const cliMulti = resolveIpfsGatewayUrls(
      ['--ipfs-gateway', 'https://a.example/,https://b.example', '--ipfs-gateways=https://b.example,https://c.example/'],
      {},
    );
    assert.equal(cliMulti.explicit, true);
    assert.deepEqual(cliMulti.gateways, ['https://a.example', 'https://b.example', 'https://c.example']);
    assert.deepEqual(resolveDelegatedRoutingEndpoints([], cliMulti.explicit, {}), []);

    const envMulti = resolveIpfsGatewayUrls([], { VERDANT_IPFS_GATEWAYS: 'https://env1.example/, https://env2.example' });
    assert.equal(envMulti.explicit, true);
    assert.deepEqual(envMulti.gateways, ['https://env1.example', 'https://env2.example']);

    // Explicit empty flag fails closed to [] rather than silently falling back
    const explicitEmpty = resolveIpfsGatewayUrls(['--ipfs-gateway='], {});
    assert.equal(explicitEmpty.explicit, true);
    assert.deepEqual(explicitEmpty.gateways, []);
  });
});
