/**
 * The VerdantUI Space: the built-in Verdant Studio Space that manages and publishes VerdantUI.
 * It cannot be removed. Every participant can find it and pin it. Its views read only public
 * release records (`releases/ledger.json` and `live-bundle.json`, served with every release)
 * and the viewer's own threads, so it never shows anyone content that was not shared with them.
 */
import {
  verifyOwnerGrant,
  type GrantEvent,
  type OwnerKey,
} from '../../scripts/verdant-mcp-release';
import { RELEASE_STEWARD_KEYS } from './verdantIpnsMailbox';

export const VERDANT_UI_SPACE_ID = 'verdant-space:verdantui';
export const VERDANT_UI_SPACE_NAME = 'VerdantUI';
export const RELEASE_LEDGER_SCHEMA = 'verdant-ui/release-ledger/1';
export const RELEASE_RECEIPTS_SCHEMA = 'verdant-ui/release-receipts/1';
const PIN_STORAGE_KEY = 'verdant-ui:pinned-spaces:v1';

export interface LedgerGate {
  readonly name: string;
  readonly ok: boolean;
  readonly ms: number;
}

export interface LedgerTarget {
  readonly target: string;
  readonly state: string;
  readonly reason?: string;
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
  readonly gates: readonly LedgerGate[] | null;
  readonly mcpSha256: string | null;
  readonly grant: GrantEvent | null;
  readonly targets: readonly LedgerTarget[] | null;
  readonly overall: string | null;
}

export interface ReleaseLedger {
  readonly schema: typeof RELEASE_LEDGER_SCHEMA;
  readonly releases: readonly LedgerEntry[];
}

/** Refuses anything that is not a well-formed ledger, so a bad file renders as a refusal. */
export function parseReleaseLedger(raw: unknown): ReleaseLedger {
  const r = raw as { schema?: unknown; releases?: unknown };
  if (!r || r.schema !== RELEASE_LEDGER_SCHEMA || !Array.isArray(r.releases)) {
    throw new Error('refused ERR_LEDGER_SCHEMA: not a verdant-ui/release-ledger/1 document');
  }
  for (const e of r.releases as LedgerEntry[]) {
    if (typeof e?.version !== 'string' || !/^vrel-[0-9a-f]+$/.test(String(e?.pin))) {
      throw new Error('refused ERR_LEDGER_ENTRY: a release entry has no version or pin');
    }
  }
  return r as ReleaseLedger;
}

export async function fetchReleaseLedger(
  base: string = './',
  fetchImpl: typeof fetch = fetch,
): Promise<ReleaseLedger> {
  const res = await fetchImpl(new URL('releases/ledger.json', new URL(base, globalThis.location?.href ?? 'http://localhost/')).href, {
    cache: 'no-store',
  });
  if (!res.ok) throw new Error(`refused ERR_LEDGER_UNAVAILABLE: HTTP ${res.status}`);
  return parseReleaseLedger(await res.json());
}

/** The release grant keys this build trusts, from the anchors (a signed grant names one of them). */
export function releaseGrantKeys(): readonly OwnerKey[] {
  return RELEASE_STEWARD_KEYS.map((k) => ({ role: k.role, publicKeyXY: k.publicKeyXY }));
}

export type GrantCheck =
  | { readonly state: 'verified'; readonly signer: string; readonly eventId: string }
  | { readonly state: 'refused'; readonly reason: string }
  | { readonly state: 'absent' };

/** Verifies a release's grant: signature, digest, signer key, and that it names this release. */
export async function checkReleaseGrant(
  entry: LedgerEntry,
  keys: readonly OwnerKey[] = releaseGrantKeys(),
): Promise<GrantCheck> {
  if (!entry.grant) return { state: 'absent' };
  const digest = String((entry.grant.data as { proposalDigest?: unknown } | undefined)?.proposalDigest ?? '');
  if (!digest.startsWith(`verdantui-v${entry.version}@`)) {
    return { state: 'refused', reason: `the grant names ${digest || 'nothing'}, not v${entry.version}` };
  }
  const res = await verifyOwnerGrant(entry.grant, keys, digest);
  return res.ok
    ? { state: 'verified', signer: entry.grant.senderPrismId, eventId: entry.grant.id }
    : { state: 'refused', reason: res.reason };
}

// Pinning is the viewer's own choice, kept on their device.
const pinListeners = new Set<() => void>();
let pinnedCache: ReadonlySet<string> | null = null;

function readPinned(): ReadonlySet<string> {
  if (pinnedCache) return pinnedCache;
  let ids: string[] = [];
  try {
    const raw = globalThis.localStorage?.getItem(PIN_STORAGE_KEY);
    const parsed = raw ? (JSON.parse(raw) as unknown) : [];
    if (Array.isArray(parsed)) ids = parsed.filter((x): x is string => typeof x === 'string');
  } catch {
    ids = [];
  }
  pinnedCache = new Set(ids);
  return pinnedCache;
}

export function getPinnedSpaces(): ReadonlySet<string> {
  return readPinned();
}

export function subscribePinnedSpaces(cb: () => void): () => void {
  pinListeners.add(cb);
  return () => pinListeners.delete(cb);
}

export function setSpacePinned(spaceId: string, pinned: boolean): void {
  const next = new Set(readPinned());
  if (pinned) next.add(spaceId);
  else next.delete(spaceId);
  pinnedCache = next;
  try {
    globalThis.localStorage?.setItem(PIN_STORAGE_KEY, JSON.stringify([...next]));
  } catch {
    // Pin still holds for this session
  }
  for (const l of pinListeners) l();
}

/** Every target's last state, summarized for the release row. */
export function summarizeTargets(entry: LedgerEntry): {
  readonly live: readonly string[];
  readonly degraded: readonly LedgerTarget[];
  readonly pending: boolean;
} {
  if (!entry.targets) return { live: [], degraded: [], pending: true };
  const live = entry.targets.filter((t) => t.state === 'verified' || t.state === 'deployed').map((t) => t.target);
  const degraded = entry.targets.filter(
    (t) =>
      t.state === 'failed' ||
      t.state === 'halted' ||
      t.state === 'refused' ||
      t.state === 'rolled-back' ||
      t.state === 'unresolved',
  );
  return { live, degraded, pending: false };
}

interface ReceiptsEventLike {
  readonly senderPrismId: string;
  readonly kind?: string;
  readonly data?: unknown;
}

/** Who proposed each release, from the release cards in the viewer's own threads. */
function releaseProposers(events: readonly ReceiptsEventLike[]): ReadonlySet<string> {
  return new Set(
    events
      .filter((e) => e.kind === 'proposal' && (e.data as { operation?: unknown } | undefined)?.operation === 'verdant_ui_publish')
      .map((e) => e.senderPrismId),
  );
}

/**
 * A release's own ledger row is written before deployment. The publisher later signs the final
 * target states into the grant's thread; this attaches them to the same pin when the event comes
 * from whoever proposed a release in the viewer's own threads (no publisher identity ships) and
 * names that exact release.
 */
export function attachReleaseReceipts(
  ledger: ReleaseLedger,
  events: readonly ReceiptsEventLike[],
  publishers: ReadonlySet<string> = releaseProposers(events),
): ReleaseLedger {
  const byPin = new Map<string, { targets: LedgerTarget[]; overall: string | null; digest: string }>();
  for (const e of events) {
    const d = e.data as
      | { schema?: unknown; pin?: unknown; releaseDigest?: unknown; overall?: unknown; targets?: unknown }
      | undefined;
    if (d?.schema !== RELEASE_RECEIPTS_SCHEMA || !publishers.has(e.senderPrismId)) continue;
    if (typeof d.pin !== 'string' || !Array.isArray(d.targets)) continue;
    const targets = d.targets.filter(
      (t): t is LedgerTarget => typeof t?.target === 'string' && typeof t?.state === 'string',
    );
    byPin.set(d.pin, {
      targets,
      overall: typeof d.overall === 'string' ? d.overall : null,
      digest: String(d.releaseDigest ?? ''),
    });
  }
  return {
    ...ledger,
    releases: ledger.releases.map((r) => {
      const rec = byPin.get(r.pin);
      if (r.targets || !rec) return r;
      if (!rec.digest.startsWith(`verdantui-v${r.version}@${r.commit}`)) return r;
      return { ...r, targets: rec.targets, overall: rec.overall };
    }),
  };
}

/** One feature per release for the release view: its gates, its signed grant, and the publish job. */
export interface ReleaseFeature {
  readonly id: string;
  readonly name: string;
  readonly gates: readonly { readonly id: string; readonly name: string; readonly state: string; readonly receipts: readonly string[] }[];
  readonly automations: readonly { readonly name: string; readonly requires: readonly string[] }[];
}

export function releaseFeatures(
  ledger: ReleaseLedger,
  checks: Readonly<Record<string, GrantCheck>>,
  limit = 8,
): ReleaseFeature[] {
  return ledger.releases.slice(0, limit).map((r) => {
    const check = checks[r.pin];
    const gates = [
      ...(r.gates ?? []).map((g) => ({
        id: `gate:${g.name}`,
        name: g.name,
        state: g.ok ? 'passed' : 'failed',
        receipts: [r.pin],
      })),
      {
        id: 'grant',
        name: 'Signed human grant',
        state: check?.state === 'verified' ? 'passed' : check?.state ?? 'pending',
        receipts: check?.state === 'verified' ? [check.eventId] : [],
      },
    ];
    const targets = summarizeTargets(r);
    return {
      id: r.pin,
      name: `v${r.version}`,
      gates,
      automations: [
        { name: 'Publish to every target', requires: gates.map((g) => g.id) },
        ...(targets.pending ? [{ name: 'Attach target receipts', requires: ['receipts'] }] : []),
      ],
    };
  });
}

/**
 * Space panels contributed through signed, approved proposals. Each is served release-relative and
 * runs only if its bytes hash to the digest that was approved.
 */
export const SPACE_PANELS = {
  'release-view.mjs': {
    sha256: '4e16689f9176a7a551f400b6f5553c49d33e1c40553f6bd27419798a9dc80cbd',
    source: 'evt-0547c368f1bb',
  },
  'release-view.css': {
    sha256: 'e1d308875965756e6e2a102756434729c4d1d12819b57370da603abadee7c2a3',
    source: 'evt-0547c368f1bb',
  },
  'verdant-visibility.mjs': {
    sha256: '0af41b88299633b9cb9bbceeb77a9c0f6c74139111902c93046e6176b22ec80c',
    source: 'evt-0ec647b5f5db',
  },
  'verdant-contributions-view.mjs': {
    sha256: '1bf9debcd4ae1e59b56785e4b0831b74696d5a1c8106542773174acd0e7870ff',
    source: 'evt-0ec647b5f5db',
  },
  'bootstrap-history.mjs': {
    sha256: '54c8c48405c9f3eb4213cf63d1befc23f32b545ba0d92c7092205efa2bca4677',
    source: 'evt-8240ab54000d',
  },
  'verdant-thread-cleanup.mjs': {
    sha256: 'acc73bb847d2dd5d2475e9cc708cde6a3854022ad7dd1718ff122baf42b9ded0',
    source: 'evt-0ec647b5f5db+evt-9ff966afa8f2',
  },
  'verdant-route-cia.mjs': {
    sha256: '2cdad7c7c1999d1a44c233c7ad296a7087db2c9d4d1e96a84e92717deed32868',
    source: 'evt-0ec647b5f5db',
  },
} as const;
export type SpacePanelPath = keyof typeof SPACE_PANELS;

async function sha256Hex(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  return [...d].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/** Fetches a panel file and refuses it unless its bytes match the approved digest. */
export async function fetchSpacePanelText(
  path: SpacePanelPath,
  base: string = './',
  fetchImpl: typeof fetch = fetch,
): Promise<string> {
  const url = new URL(`space/${path}`, new URL(base, globalThis.location?.href ?? 'http://localhost/')).href;
  const res = await fetchImpl(url, { cache: 'no-store' });
  if (!res.ok) throw new Error(`refused ERR_PANEL_UNAVAILABLE: ${path} HTTP ${res.status}`);
  const bytes = new Uint8Array(await res.arrayBuffer());
  const got = await sha256Hex(bytes);
  if (got !== SPACE_PANELS[path].sha256) {
    throw new Error(`refused ERR_PANEL_DIGEST: ${path} is sha256 ${got.slice(0, 12)}…, approved ${SPACE_PANELS[path].sha256.slice(0, 12)}… in ${SPACE_PANELS[path].source}`);
  }
  return new TextDecoder().decode(bytes);
}

const moduleCache = new Map<string, Promise<unknown>>();

/**
 * Imports a verified panel module from its exact approved bytes. Relative imports between panels
 * are resolved to the other verified panels, so no unverified byte is ever evaluated.
 */
export function loadSpacePanel<T>(path: SpacePanelPath, base: string = './'): Promise<T> {
  const hit = moduleCache.get(path);
  if (hit) return hit as Promise<T>;
  const p = (async () => {
    let text = await fetchSpacePanelText(path, base);
    const deps = [...text.matchAll(/from '\.\/([a-z-]+\.mjs)'/g)].map((m) => m[1]);
    for (const dep of deps) {
      if (!(dep in SPACE_PANELS)) throw new Error(`refused ERR_PANEL_IMPORT: ${path} imports unapproved ${dep}`);
      await loadSpacePanel(dep as SpacePanelPath, base);
      text = text.split(`from './${dep}'`).join(`from '${blobUrls.get(dep)}'`);
    }
    const url = URL.createObjectURL(new Blob([text], { type: 'text/javascript' }));
    blobUrls.set(path, url);
    return import(/* @vite-ignore */ url);
  })();
  moduleCache.set(path, p);
  p.catch(() => moduleCache.delete(path));
  return p as Promise<T>;
}
const blobUrls = new Map<string, string>();
