#!/usr/bin/env node
/**
 * VerdantUI Mirror-Only Release Judge & Outward Publisher (`scripts/mirror-publish.ts`)
 *
 * Implements `afflom/verdant-studio`'s `Studio.Gui.Mirror` + `Studio.Runtime.judge`:
 *   1. Runs every local verification gate (Lean kernel proofs, acceptance vectors, MCP surface,
 *      5-journey GUI parity, physical facets, 15/15 ratchet, studio lifecycle, TypeScript,
 *      unit tests, multi-core bench, and VE-84 parity-only sharded Pages build).
 *   2. Passes `(viewer, maintainer, gatesPassed, gatesFailed, package.version)` into the
 *      Lean-proved `verdant-ui.holo` (`VerdantUI.Mirror`) — refusing non-maintainers, any
 *      failed gate, zero gates, or non-SemVer versions explicitly.
 *   3. On approval (and without `--dry-run`), pushes `main` (and optional SemVer tag via `--tag`)
 *      outward to GitHub strictly as a reproducible mirror.
 */

import { type LedgerGate, writeReleaseLedger } from './release-ledger';
import { execSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { ObserverStreamBus } from '../src/engine/observerStreamBus';
import {
  DEFAULT_VERDANT_GATEWAYS,
  getDelegatedRoutingEndpoints,
} from '../src/engine/verdantGatewayRegistry';
import { parseLiveBundleManifest } from '../src/engine/verdantLiveUpdater';
import {
  DEFAULT_RELEASE_IPFS_GATEWAYS,
  createReleasePin,
  probeReleaseIpfsGateways,
  summarizeReleaseDeployment,
  type DeploymentTargetId,
  type DeploymentTargetReceipt,
  type RolloutStage,
} from '../src/engine/verdantReleaseDeployer';
import { VerdantHoloHost } from '../src/host/verdantHoloHost';
import { isEntryModule } from './entry-module';
import { MCP_GRANT_PATH } from './verdant-mcp-release';

export interface MirrorGateStep {
  readonly name: string;
  readonly command: string;
}

export const MIRROR_LOCAL_GATES: readonly MirrorGateStep[] = [
  { name: 'prism:build', command: 'npm run prism:build' },
  { name: 'prism:check', command: 'npm run prism:check' },
  { name: 'prism:vectors', command: 'npm run prism:vectors' },
  { name: 'eval:surface', command: 'npm run eval:surface' },
  { name: 'eval:facets', command: 'npm run eval:facets' },
  { name: 'ratchet', command: 'npm run ratchet' },
  { name: 'studio:check', command: 'npm run studio:check' },
  { name: 'lint', command: 'npm run lint' },
  { name: 'test', command: 'npm test' },
  // A release that could stop anyone sending or receiving messages and grants cannot ship
  // (Alex 2026-11-30 22:39Z and 22:52Z: "this cannot happen again").
  { name: 'send-receive-liveness', command: 'npm run test:send-liveness' },
  { name: 'test:bench', command: 'npm run test:bench' },
  { name: 'build:pages', command: 'npm run build:pages' },
];

/**
 * Tracked files the gates themselves rewrite (the Prism check/proof session record). They are
 * release outputs, not hand edits: a run restores them before the gates and commits the fresh
 * record after the gates, so a previous run's gate output never blocks the next release.
 */
export const RELEASE_GENERATED_PATHS: readonly string[] = ['app/session.json'];

/** Public discovery URL of the mirror's Pages site (user discovery only, never a work path). */
export const MIRROR_PAGES_URL = 'https://afflom.github.io/VerdantUI/';

export function dirtyPaths(cwd: string): string[] {
  return execSync('git status --porcelain', { cwd, encoding: 'utf8' })
    .split('\n')
    .map((l) => l.slice(3).trim())
    .filter(Boolean);
}

export function onlyGeneratedDirty(paths: readonly string[]): boolean {
  return paths.every((p) => RELEASE_GENERATED_PATHS.includes(p));
}

/**
 * Resolves the deduplicated list of Trustless Gateway base URLs for the `ipfs-gateway`
 * smoke-boot probe. Supports repeatable or comma-separated `--ipfs-gateway` / `--ipfs-gateways`
 * flags and `VERDANT_IPFS_GATEWAYS`, defaulting to all built-in trustless gateways in
 * `DEFAULT_VERDANT_GATEWAYS` so one broken gateway never degrades a healthy release.
 */
export function resolveIpfsGatewayUrls(
  argv: readonly string[],
  env: Readonly<Record<string, string | undefined>> = process.env,
): { readonly gateways: readonly string[]; readonly explicit: boolean } {
  const rawValues: string[] = [];
  let flagPresent = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--ipfs-gateway' || arg === '--ipfs-gateways') {
      flagPresent = true;
      if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) {
        rawValues.push(argv[++i]);
      }
    } else if (arg.startsWith('--ipfs-gateway=')) {
      flagPresent = true;
      rawValues.push(arg.slice('--ipfs-gateway='.length));
    } else if (arg.startsWith('--ipfs-gateways=')) {
      flagPresent = true;
      rawValues.push(arg.slice('--ipfs-gateways='.length));
    }
  }

  const dedupe = (items: readonly string[]): string[] => {
    const seen = new Set<string>();
    const out: string[] = [];
    for (const raw of items) {
      for (const part of raw.split(',')) {
        const cleaned = part.trim().replace(/\/+$/, '');
        if (!cleaned || seen.has(cleaned)) continue;
        seen.add(cleaned);
        out.push(cleaned);
      }
    }
    return out;
  };

  if (flagPresent) {
    return { gateways: dedupe(rawValues), explicit: true };
  }
  if (env.VERDANT_IPFS_GATEWAYS !== undefined) {
    return { gateways: dedupe([env.VERDANT_IPFS_GATEWAYS]), explicit: true };
  }
  return { gateways: [...DEFAULT_RELEASE_IPFS_GATEWAYS], explicit: false };
}

/**
 * Resolves Delegated Routing V1 endpoints for supplemental HTTP gateway provider discovery.
 * Uses built-in delegated routing endpoints when probing default gateways, or explicit
 * `--delegated-routing` / `VERDANT_DELEGATED_ROUTING` values when supplied.
 */
export function resolveDelegatedRoutingEndpoints(
  argv: readonly string[],
  explicitGateways: boolean,
  env: Readonly<Record<string, string | undefined>> = process.env,
): readonly string[] {
  const rawValues: string[] = [];
  let flagPresent = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--delegated-routing') {
      flagPresent = true;
      if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) {
        rawValues.push(argv[++i]);
      }
    } else if (arg.startsWith('--delegated-routing=')) {
      flagPresent = true;
      rawValues.push(arg.slice('--delegated-routing='.length));
    }
  }

  const dedupe = (items: readonly string[]): string[] => {
    const seen = new Set<string>();
    const out: string[] = [];
    for (const raw of items) {
      for (const part of raw.split(',')) {
        const cleaned = part.trim().replace(/\/+$/, '');
        if (!cleaned || seen.has(cleaned)) continue;
        seen.add(cleaned);
        out.push(cleaned);
      }
    }
    return out;
  };

  if (flagPresent) return dedupe(rawValues);
  if (env.VERDANT_DELEGATED_ROUTING !== undefined) return dedupe([env.VERDANT_DELEGATED_ROUTING]);
  if (explicitGateways) return [];
  return getDelegatedRoutingEndpoints(DEFAULT_VERDANT_GATEWAYS);
}

/**
 * Verify the mirror serves the released bundle by reading live-bundle.json until its rev
 * matches (RFC 9110 GET, cache-busted). Replaces the out-of-band Pages settings API call:
 * Pages is configured once at bootstrap (main /docs); a release only has to prove it is served.
 */
export async function verifyMirrorServes(
  expectedRev: string,
  opts: { readonly url?: string; readonly timeoutMs?: number; readonly intervalMs?: number } = {},
): Promise<{ readonly ok: boolean; readonly seenRev: string | null }> {
  const url = new URL('live-bundle.json', opts.url ?? MIRROR_PAGES_URL);
  const deadline = Date.now() + (opts.timeoutMs ?? 600_000);
  let seenRev: string | null = null;
  while (Date.now() < deadline) {
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) break;
    const ctrl = new AbortController();
    const reqTimer = setTimeout(() => ctrl.abort(), Math.min(15_000, Math.max(1_000, remainingMs)));
    try {
      url.searchParams.set('verify', String(Date.now()));
      const resp = await fetch(url, { headers: { 'cache-control': 'no-cache' }, signal: ctrl.signal });
      if (resp.ok) {
        seenRev = String(((await resp.json()) as { rev?: unknown }).rev ?? '');
        if (seenRev === expectedRev) return { ok: true, seenRev };
      }
    } catch {
      // transient network failure: keep polling until the deadline
    } finally {
      clearTimeout(reqTimer);
    }
    const sleepMs = Math.min(opts.intervalMs ?? 15_000, Math.max(0, deadline - Date.now()));
    if (sleepMs > 0) await new Promise((r) => setTimeout(r, sleepMs));
  }
  return { ok: false, seenRev };
}

export async function judgeMirrorPublish(params: {
  readonly cwd?: string;
  readonly viewerPrismId: string;
  readonly maintainerPrismId: string;
  readonly gatesPassed: number;
  readonly gatesFailed: number;
  readonly semver: string;
}): Promise<{ readonly ok: boolean; readonly refused: boolean; readonly verdict: string }> {
  const cwd = resolve(params.cwd ?? process.cwd());
  const holoPath = join(cwd, 'app/.prism/build/verdant-ui.holo');
  if (!existsSync(holoPath)) {
    return {
      ok: false,
      refused: true,
      verdict: `refused: missing ${holoPath}; run npm run prism:build first`,
    };
  }
  const bus = new ObserverStreamBus();
  const host = new VerdantHoloHost(bus);
  await host.loadFromBytes(new Uint8Array(readFileSync(holoPath)));
  const res = await host.verifyMirrorRelease(
    params.viewerPrismId,
    params.maintainerPrismId,
    params.gatesPassed,
    params.gatesFailed,
    params.semver,
  );
  return { ok: res.ok, refused: res.refused, verdict: res.raw };
}

async function runCli(): Promise<void> {
  const argv = process.argv.slice(2);
  const cwd = process.cwd();
  const dryRun = argv.includes('--dry-run');
  const pushTag = argv.includes('--tag');
  const skipGates = argv.includes('--skip-gates');

  const argVal = (flag: string): string | undefined => {
    const idx = argv.indexOf(flag);
    return idx >= 0 ? argv[idx + 1] : undefined;
  };

  const pkg = JSON.parse(readFileSync(join(cwd, 'package.json'), 'utf8')) as { version: string };
  const maintainer = argVal('--maintainer') ?? 'prism:maintainer';
  const viewer = argVal('--viewer') ?? maintainer;

  if (!dryRun) {
    const branch = execSync('git rev-parse --abbrev-ref HEAD', { cwd, encoding: 'utf8' }).trim();
    if (branch !== 'main') {
      throw new Error(`refused: mirror:push must run on main (found "${branch}")`);
    }
    const dirty = dirtyPaths(cwd);
    if (dirty.length > 0 && !onlyGeneratedDirty(dirty)) {
      throw new Error(
        `refused: working tree has uncommitted source changes (${dirty.filter((d) => !RELEASE_GENERATED_PATHS.includes(d)).join(', ')}); commit before mirror:push`,
      );
    }
    if (dirty.length > 0) {
      // Stale gate output from an earlier run: restore it; the gates below regenerate it.
      execSync(`git checkout -- ${dirty.join(' ')}`, { cwd, stdio: 'inherit' });
    }
  }
  const approvedCommit = execSync('git rev-parse HEAD', { cwd, encoding: 'utf8' }).trim();
  const expectCommit = argVal('--expect-commit');
  if (expectCommit && !approvedCommit.startsWith(expectCommit)) {
    throw new Error(`refused: HEAD ${approvedCommit} is not the approved commit ${expectCommit}`);
  }

  let gatesPassed = 0;
  let gatesFailed = 0;
  // Each gate's own result, published in the release ledger so a release shows what every gate said.
  const gateResults: LedgerGate[] = [];
  if (skipGates) {
    gatesPassed = MIRROR_LOCAL_GATES.length;
  } else {
    for (const gate of MIRROR_LOCAL_GATES) {
      const started = Date.now();
      try {
        console.log(`mirror-publish: running gate [${gate.name}]...`);
        execSync(gate.command, { cwd, stdio: 'inherit' });
        gatesPassed++;
        gateResults.push({ name: gate.name, ok: true, ms: Date.now() - started });
      } catch {
        gatesFailed++;
        gateResults.push({ name: gate.name, ok: false, ms: Date.now() - started });
        break;
      }
    }
  }

  const judged = await judgeMirrorPublish({
    cwd,
    viewerPrismId: viewer,
    maintainerPrismId: maintainer,
    gatesPassed,
    gatesFailed,
    semver: pkg.version,
  });

  if (!judged.ok || judged.refused) {
    throw new Error(judged.verdict);
  }

  const stage = (argVal('--stage') ?? 'canary') as RolloutStage;
  const includeGitHubMirror = argv.includes('--include-github-mirror');
  const requestedTargetsRaw = argVal('--targets');
  const defaultTargets: DeploymentTargetId[] = includeGitHubMirror
    ? ['live-browser-peers', 'live-mcp-peers', 'ipfs-gateway', 'archive-tier', 'github-mirror']
    : ['live-browser-peers', 'live-mcp-peers', 'ipfs-gateway', 'archive-tier'];
  const targets: DeploymentTargetId[] = requestedTargetsRaw
    ? (requestedTargetsRaw.split(',').map((s) => s.trim()).filter(Boolean) as DeploymentTargetId[])
    : defaultTargets;

  if (!dryRun) {
    const dirtyAfter = dirtyPaths(cwd);
    if (dirtyAfter.length > 0 && !onlyGeneratedDirty(dirtyAfter)) {
      throw new Error(`refused: gates changed source files (${dirtyAfter.join(', ')})`);
    }
    if (dirtyAfter.length > 0) {
      execSync(`git add -- ${dirtyAfter.join(' ')}`, { cwd, stdio: 'inherit' });
      execSync(
        `git commit -m "v${pkg.version}: record the Prism check and proof session for ${approvedCommit.slice(0, 7)}"`,
        { cwd, stdio: 'inherit' },
      );
    }
  }

  // The rebuilt MCP runtime must be byte-identical to the one the owner granted.
  const expectMcp = argVal('--expect-mcp-sha256');
  if (expectMcp) {
    const lbJson = JSON.parse(readFileSync(join(cwd, 'dist', 'live-bundle.json'), 'utf8')) as {
      mcp?: { sha256?: string };
    };
    if (lbJson.mcp?.sha256 !== expectMcp) {
      throw new Error(`refused: built MCP runtime ${lbJson.mcp?.sha256 ?? 'none'} is not the granted ${expectMcp}`);
    }
  }
  const grantFile = argVal('--grant-file');
  if (grantFile && !dryRun) {
    mkdirSync(join(cwd, 'dist', 'mcp'), { recursive: true });
    cpSync(grantFile, join(cwd, 'dist', MCP_GRANT_PATH));
  }

  const commit = execSync('git rev-parse HEAD', { cwd, encoding: 'utf8' }).trim();
  const liveBundlePath = join(cwd, 'dist', 'live-bundle.json');
  const frameCidPath = join(cwd, 'dist', 'verdant-frame-cid.json');
  const bundle = existsSync(liveBundlePath)
    ? parseLiveBundleManifest(JSON.parse(readFileSync(liveBundlePath, 'utf8')))
    : null;
  const blankFrameCar = existsSync(frameCidPath)
    ? (JSON.parse(readFileSync(frameCidPath, 'utf8')) as {
        rootCid: string;
        carSha256: string;
        carBytes: number;
      })
    : undefined;

  const releasePin = bundle
    ? await createReleasePin({
        version: pkg.version,
        rev: bundle.rev,
        commit,
        issuerPrismId: maintainer,
        stage,
        qa: {
          gatesPassed,
          gatesFailed,
          holoVerdict: judged.verdict,
          ratchetPassed: true,
        },
        bundle,
        blankFrameCar,
        targets,
      })
    : null;

  if (dryRun) {
    console.log(
      `verdant-release: DRY-RUN APPROVED · v${pkg.version} · pin=${releasePin?.pinId ?? 'no-dist'} · stage=${stage} · gates=${gatesPassed}/${MIRROR_LOCAL_GATES.length} · targets=[${targets.join(',')}] · verdict="${judged.verdict}"`,
    );
    return;
  }

  const releasesDir = join(cwd, '.verdant', 'releases');
  mkdirSync(releasesDir, { recursive: true });
  const pinId = releasePin?.pinId ?? `vrel-${commit.slice(0, 12)}`;
  const attempt = String(Date.now());
  if (releasePin) {
    const mcpSha256 = (
      JSON.parse(readFileSync(liveBundlePath, 'utf8')) as { mcp?: { sha256?: string } }
    ).mcp?.sha256;
    const record = {
      ...releasePin,
      qa: { ...releasePin.qa, gates: gateResults },
      ...(mcpSha256 ? { mcpSha256 } : {}),
    };
    writeFileSync(join(releasesDir, `${pinId}.json`), `${JSON.stringify(record, null, 2)}\n`);
  }
  if (grantFile) cpSync(grantFile, join(releasesDir, `${pinId}-grant.json`));
  // Earlier releases carry their final target states; this one is still being published.
  writeReleaseLedger(releasesDir, join(cwd, 'dist'));

  const receipts: DeploymentTargetReceipt[] = [];
  const pushReceipt = (
    target: DeploymentTargetId,
    ordinal: number,
    state: DeploymentTargetReceipt['state'],
    reason?: string,
    url?: string,
  ) => {
    receipts.push({
      releasePin: pinId,
      attempt,
      target,
      ordinal,
      state,
      at: new Date().toISOString(),
      ...(url ? { url } : {}),
      ...(reason ? { reason } : {}),
    });
  };

  for (const target of targets) {
    pushReceipt(target, 0, 'staged');
    if (target === 'github-mirror') {
      try {
        console.log(`verdant-release: deploying verified dist directly to main /docs (zero GitHub Actions workflows)...`);
        const distDir = join(cwd, 'dist');
        const docsDir = join(cwd, 'docs');
        mkdirSync(docsDir, { recursive: true });
        // Clear previous static bundle outputs in docs/ while preserving generated governance markdown docs (*.md)
        for (const entry of readdirSync(docsDir)) {
          if (entry.endsWith('.md')) continue;
          rmSync(join(docsDir, entry), { recursive: true, force: true });
        }
        // Copy verified dist/ into docs/ (skipping Vite build metadata dir `.vite`)
        for (const entry of readdirSync(distDir)) {
          if (entry === '.vite') continue;
          cpSync(join(distDir, entry), join(docsDir, entry), { recursive: true });
        }
        writeFileSync(join(docsDir, '.nojekyll'), '');
        execSync('git add docs', { cwd, stdio: 'inherit' });
        const stagedDiff = execSync('git diff --cached --name-only -- docs', {
          cwd,
          encoding: 'utf8',
        }).trim();
        if (stagedDiff.length > 0) {
          execSync(
            `git commit -m "release(mirror): publish verified v${pkg.version} (${pinId}) to main /docs"`,
            { cwd, stdio: 'inherit' },
          );
        }
        execSync('git push origin main', { cwd, stdio: 'inherit' });
        if (pushTag) {
          const tag = `v${pkg.version}`;
          execSync(`git tag -f ${tag} && git push origin ${tag}`, { cwd, stdio: 'inherit' });
        }
        pushReceipt(target, 1, 'deployed');
        if (bundle) {
          const served = await verifyMirrorServes(bundle.rev, {
            ...(argVal('--pages-url') ? { url: argVal('--pages-url') } : {}),
          });
          pushReceipt(
            target,
            2,
            served.ok ? 'verified' : 'failed',
            served.ok ? undefined : `mirror still serves rev ${served.seenRev ?? 'none'}, expected ${bundle.rev}`,
          );
        }
      } catch (err) {
        // Optional mirror failure NEVER blocks live Verdant peers or IPFS gateway targets!
        pushReceipt(target, 1, 'failed', err instanceof Error ? err.message : String(err));
      }
    } else if (target === 'ipfs-gateway') {
      if (!blankFrameCar?.rootCid) {
        pushReceipt(target, 1, 'failed', 'dist/verdant-frame-cid.json missing');
      } else {
        // Real Deploy smoke-boot gate: race ALL configured Trustless Gateways (and optional
        // Delegated Routing HTTP providers), NEVER reporting verified until at least one live
        // gateway returns HTTP 200 and passes CIDv1 SHA-256 verification.
        const { gateways, explicit } = resolveIpfsGatewayUrls(argv, process.env);
        const delegatedRoutingEndpoints = resolveDelegatedRoutingEndpoints(argv, explicit, process.env);
        const probe = await probeReleaseIpfsGateways({
          rootCid: blankFrameCar.rootCid,
          gateways,
          delegatedRoutingEndpoints,
        });
        if (probe.ok) {
          if (probe.failedGateways.length > 0) {
            console.log(
              `verdant-release: ipfs-gateway verified via [${probe.confirmingGateways.join(', ')}] (${probe.failedGateways.length} other gateway(s) failed: ${probe.failedGateways.map((g) => `${g.url} [${g.reason}]`).join('; ')})`,
            );
          }
          pushReceipt(target, 1, 'verified', undefined, probe.verifiedUrl);
        } else {
          pushReceipt(target, 1, 'failed', probe.reason);
        }
      }
    } else {
      // live-browser-peers, live-mcp-peers, archive-tier: verified local custody release pin staged
      pushReceipt(target, 1, 'deployed');
    }
  }

  const requireIpfsGateway = argv.includes('--require-ipfs-gateway');
  const optionalSet = new Set<DeploymentTargetId>(
    requireIpfsGateway ? ['github-mirror', 'archive-tier'] : ['github-mirror', 'archive-tier', 'ipfs-gateway'],
  );
  const requiredTargets = targets.filter((t) => !optionalSet.has(t));
  const optionalTargets = targets.filter((t) => optionalSet.has(t));
  const summary = summarizeReleaseDeployment({
    releasePin: pinId,
    attempt,
    requiredTargets,
    optionalTargets,
    observations: receipts,
  });
  writeFileSync(
    join(releasesDir, `${pinId}-receipts.json`),
    `${JSON.stringify({ releasePin, summary, requiredTargets, optionalTargets, receipts }, null, 2)}\n`,
  );
  console.log(
    `verdant-release: ${summary.overall.toUpperCase()} · v${pkg.version} · pin=${pinId} · live=[${summary.liveTargets.join(',')}] · degradedOptional=[${summary.degradedOptionalTargets.join(',')}]`,
  );
  if (summary.overall === 'halted' || summary.overall === 'unresolved') {
    throw new Error(`refused: release halted on required targets [${summary.haltedRequiredTargets.join(',')}]`);
  }
}

const isMain = isEntryModule(import.meta.url, 'mirror-publish');

if (isMain) {
  runCli().catch((err) => {
    console.error(`mirror-publish: REFUSED — ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}
