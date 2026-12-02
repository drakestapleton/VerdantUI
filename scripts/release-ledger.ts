/**
 * The public release ledger (`releases/ledger.json` in every published dist): one entry per
 * VerdantUI release, with what each gate said, which human-signed grant authorized it, and
 * where it went live. The VerdantUI Space renders it, so anyone can see why a release is
 * trusted without access to the private thread it was approved in.
 */
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export const RELEASE_LEDGER_SCHEMA = 'verdant-ui/release-ledger/1' as const;
export const RELEASE_LEDGER_PATH = 'releases/ledger.json';
/** Schema of the signed thread event the publisher posts once a release's targets are final. */
export const RELEASE_RECEIPTS_SCHEMA = 'verdant-ui/release-receipts/1' as const;
/** Targets a release may lose without halting, when a receipts file predates recording them. */
const DEFAULT_OPTIONAL_TARGETS: ReadonlySet<string> = new Set(['github-mirror', 'archive-tier', 'ipfs-gateway']);

export interface LedgerGate {
  readonly name: string;
  readonly ok: boolean;
  readonly ms: number;
}

export interface LedgerTarget {
  readonly target: string;
  readonly state: string;
  readonly reason?: string;
  /** Whether losing this target halts the release; optional targets only degrade it. */
  readonly required?: boolean;
}

export interface LedgerEntry {
  readonly version: string;
  readonly pin: string;
  readonly rev: string;
  readonly commit: string;
  readonly issuedAt: string;
  readonly stage: string;
  readonly gatesPassed: number;
  readonly gatesFailed: number;
  /** Per-gate results; absent for releases published before gates were recorded one by one. */
  readonly gates: readonly LedgerGate[] | null;
  readonly mcpSha256: string | null;
  /**
   * Always null in the public ledger: a personal approval is not published to everyone. Members
   * of the thread it was given in verify it from their own copy.
   */
  readonly grant: Readonly<Record<string, unknown>> | null;
  /** Final target states; null while this release is still being published. */
  readonly targets: readonly LedgerTarget[] | null;
  readonly overall: string | null;
}

export interface ReleaseLedger {
  readonly schema: typeof RELEASE_LEDGER_SCHEMA;
  readonly releases: readonly LedgerEntry[];
}

function readJson<T>(path: string): T | null {
  try {
    return JSON.parse(readFileSync(path, 'utf8')) as T;
  } catch {
    return null;
  }
}

interface StoredPin {
  readonly version: string;
  readonly rev: string;
  readonly commit: string;
  readonly issuedAt: string;
  readonly stage: string;
  readonly qa?: { readonly gatesPassed?: number; readonly gatesFailed?: number; readonly gates?: readonly LedgerGate[] };
  readonly mcpSha256?: string;
}

interface StoredReceipts {
  readonly summary?: { readonly overall?: string };
  readonly requiredTargets?: readonly string[];
  readonly receipts?: readonly { readonly target: string; readonly ordinal: number; readonly state: string; readonly reason?: string }[];
}

/** The last state each target reached, in the order targets were first staged (conflicting states at the highest ordinal fail closed to `unresolved`). */
export function finalTargetStates(
  receipts: readonly { readonly target: string; readonly ordinal: number; readonly state: string; readonly reason?: string }[],
): LedgerTarget[] {
  const last = new Map<string, LedgerTarget & { ordinal: number }>();
  for (const r of receipts) {
    const prev = last.get(r.target);
    if (!prev || r.ordinal > prev.ordinal) {
      last.set(r.target, { target: r.target, state: r.state, ordinal: r.ordinal, ...(r.reason ? { reason: r.reason } : {}) });
    } else if (r.ordinal === prev.ordinal && prev.state !== r.state) {
      last.set(r.target, {
        target: r.target,
        state: 'unresolved',
        ordinal: r.ordinal,
        reason: `conflicting target states at ordinal ${r.ordinal} (${prev.state} vs ${r.state})`,
      });
    }
  }
  return [...last.values()].map(({ ordinal: _o, ...t }) => t);
}

function withRequired(targets: readonly LedgerTarget[], required: readonly string[] | undefined): LedgerTarget[] {
  const req = required ? new Set(required) : null;
  return targets.map((t) => ({ ...t, required: req ? req.has(t.target) : !DEFAULT_OPTIONAL_TARGETS.has(t.target) }));
}

/** The MCP runtime sha256 a signed release grant names (`…+mcp.sha256-<hex>`), if any. */
function grantedMcpSha256(grant: Readonly<Record<string, unknown>> | null): string | null {
  const digest = String((grant?.data as { proposalDigest?: unknown } | undefined)?.proposalDigest ?? '');
  return /\+mcp\.sha256-([0-9a-f]{64})$/.exec(digest)?.[1] ?? null;
}

/** Builds the ledger from the release records this host holds (`.verdant/releases`), newest first. */
export function buildReleaseLedger(releasesDir: string): ReleaseLedger {
  const entries: LedgerEntry[] = [];
  if (existsSync(releasesDir)) {
    for (const f of readdirSync(releasesDir)) {
      const m = /^(vrel-[0-9a-f]+)\.json$/.exec(f);
      if (!m) continue;
      const pin = readJson<StoredPin>(join(releasesDir, f));
      if (!pin?.version) continue;
      const rec = readJson<StoredReceipts>(join(releasesDir, `${m[1]}-receipts.json`));
      const grant = readJson<Record<string, unknown>>(join(releasesDir, `${m[1]}-grant.json`));
      entries.push({
        version: pin.version,
        pin: m[1],
        rev: pin.rev,
        commit: pin.commit,
        issuedAt: pin.issuedAt,
        stage: pin.stage,
        gatesPassed: pin.qa?.gatesPassed ?? 0,
        gatesFailed: pin.qa?.gatesFailed ?? 0,
        gates: pin.qa?.gates ?? null,
        mcpSha256: pin.mcpSha256 ?? grantedMcpSha256(grant),
        grant: null,
        targets: rec?.receipts ? withRequired(finalTargetStates(rec.receipts), rec.requiredTargets) : null,
        overall: rec?.summary?.overall ?? null,
      });
    }
  }
  entries.sort((a, b) => (a.issuedAt < b.issuedAt ? 1 : a.issuedAt > b.issuedAt ? -1 : 0));
  return { schema: RELEASE_LEDGER_SCHEMA, releases: entries };
}

export function writeReleaseLedger(releasesDir: string, distDir: string): ReleaseLedger {
  const ledger = buildReleaseLedger(releasesDir);
  mkdirSync(join(distDir, 'releases'), { recursive: true });
  writeFileSync(join(distDir, RELEASE_LEDGER_PATH), `${JSON.stringify(ledger, null, 2)}\n`);
  return ledger;
}
