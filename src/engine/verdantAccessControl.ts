/**
 * Sovereign Contacts, Invites, Helper Delegation & Granular Permissions (`DEC-028`)
 *
 * Implements standards-grounded access separation for VerdantUI:
 *   1. One-time Contact Invites (JSContact RFC 9553 aligned) that ONLY exchange signed
 *      contact cards for the Address Book — ZERO sync-channel secrets, ZERO thread/Space
 *      membership grants.
 *   2. Strict separation between personal Device Sync (human's own devices) and external
 *      Contact Invites, with 1-click channel rotation to retire legacy links.
 *   3. Helper (agent) delegation under the human's Prism ID: every helper starts with
 *      ZERO access (default-deny) and receives explicit, revocable, per-resource signed
 *      capability grants (`read`, `write`, `share`, `approve`) aligned with VE-70.
 *   4. ActivityStreams 2.0 audience scoping (`to`, `cc`, `bto`, `bcc`) checked mechanically
 *      before admitting members or sharing threads/Spaces.
 */

import { blake3Digest, canonicalJson } from './studioGeneratorCatalog';
import type { PrismInstanceIdentity } from './stitchKernelCustody';

export const CONTACT_INVITE_SCHEMA = 'verdant/contact-invite/1' as const;
export const PERMISSION_GRANT_SCHEMA = 'verdant/permission-grant/1' as const;

export type HelperCapability = 'read' | 'write' | 'share' | 'approve';
export type ProtectedResourceKind = 'thread' | 'space' | 'gallery' | 'sync' | 'studio';

/**
 * Signed JSContact (RFC 9553) aligned one-time Address Book invite card.
 * Intentionally carries ZERO syncTopic, relay credentials, or thread/Space access.
 */
export interface SignedContactInviteCard {
  readonly schema: typeof CONTACT_INVITE_SCHEMA;
  readonly '@type': 'Card';
  readonly version: '1.0';
  readonly uid: string;
  readonly inviteId: string;
  readonly kind: 'human' | 'agent';
  readonly name: { readonly full: string };
  readonly handle?: string;
  readonly note?: string;
  readonly onlineServices: {
    readonly verdant: {
      readonly service: 'verdant';
      readonly user: string;
      readonly ipnsMailbox?: string;
    };
  };
  readonly cryptoKeys: {
    readonly p256: JsonWebKey;
    readonly hpke?: string;
  };
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly digest: string;
  readonly signatureHex: string;
}

export interface SignedPermissionGrant {
  readonly schema: typeof PERMISSION_GRANT_SCHEMA;
  readonly grantId: string;
  readonly delegatorPrismId: string;
  readonly delegatePrismId: string;
  readonly resourceKind: ProtectedResourceKind;
  readonly resourceId: string;
  readonly capabilities: readonly HelperCapability[];
  readonly grantedAt: string;
  readonly expiresAt?: string;
  readonly revokedAt?: string;
  readonly digest: string;
  readonly signatureHex: string;
  readonly publicKeyJwk: JsonWebKey;
}

export interface ActivityStreamsAudience {
  readonly to: readonly string[];
  readonly cc: readonly string[];
  readonly bto: readonly string[];
  readonly bcc: readonly string[];
}

export interface HelperAccessDecision {
  readonly allowed: boolean;
  readonly grantId?: string;
  readonly reason: string;
}

const VALID_CAPABILITIES: ReadonlySet<string> = new Set<HelperCapability>([
  'read',
  'write',
  'share',
  'approve',
]);

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().toLowerCase();
  if (!/^[0-9a-f]+$/.test(clean) || clean.length % 2 !== 0) {
    throw new Error('invalid hex encoding');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function toBase64Url(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function fromBase64Url(b64u: string): string {
  const padded = b64u.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((b64u.length + 3) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return new TextDecoder().decode(bytes);
}

async function signPayload(identity: PrismInstanceIdentity, payload: unknown): Promise<{
  readonly digest: string;
  readonly signatureHex: string;
}> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('refused: SubtleCrypto unavailable for signing');
  }
  const canonical = canonicalJson(payload);
  const digest = blake3Digest(canonical);
  const privateKey = await subtle.importKey(
    'jwk',
    identity.privateKeyJwk as JsonWebKey,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  );
  const sig = new Uint8Array(
    await subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      privateKey,
      new TextEncoder().encode(digest),
    ),
  );
  return { digest, signatureHex: bytesToHex(sig) };
}

async function verifySignature(
  publicKeyJwk: JsonWebKey,
  digest: string,
  signatureHex: string,
): Promise<boolean> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) return false;
  try {
    const verifyKey = await subtle.importKey(
      'jwk',
      { kty: 'EC', crv: 'P-256', x: publicKeyJwk.x, y: publicKeyJwk.y, ext: true },
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    );
    const sigBytes = hexToBytes(signatureHex);
    const sigBuf = sigBytes.buffer.slice(sigBytes.byteOffset, sigBytes.byteOffset + sigBytes.byteLength) as ArrayBuffer;
    return await subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      verifyKey,
      sigBuf,
      new TextEncoder().encode(digest),
    );
  } catch {
    return false;
  }
}

/**
 * Generates a signed, one-time JSContact (RFC 9553) Address Book invite card.
 * Never embeds sync topics, relay tokens, or thread/Space access.
 */
export async function createContactInviteCard(
  identity: PrismInstanceIdentity,
  options: {
    readonly displayName: string;
    readonly kind?: 'human' | 'agent';
    readonly handle?: string;
    readonly note?: string;
    readonly hpkePublicKey?: string;
    readonly ipnsMailbox?: string;
    readonly ttlHours?: number;
  },
): Promise<SignedContactInviteCard> {
  const now = Date.now();
  const ttlMs = Math.max(1, options.ttlHours ?? 72) * 3_600_000;
  const randBytes = new Uint8Array(8);
  globalThis.crypto.getRandomValues(randBytes);
  const inviteId = `inv-${bytesToHex(randBytes)}`;
  const cleanHpke = options.hpkePublicKey?.trim();
  const cleanMailbox = options.ipnsMailbox?.trim();
  const unsigned = {
    schema: CONTACT_INVITE_SCHEMA,
    '@type': 'Card' as const,
    version: '1.0' as const,
    uid: identity.prismId,
    inviteId,
    kind: options.kind ?? 'human',
    name: { full: options.displayName.trim() || identity.prismId },
    ...(options.handle?.trim() ? { handle: options.handle.trim() } : {}),
    ...(options.note?.trim() ? { note: options.note.trim().slice(0, 160) } : {}),
    onlineServices: {
      verdant: {
        service: 'verdant' as const,
        user: identity.prismId,
        ...(cleanMailbox ? { ipnsMailbox: cleanMailbox } : {}),
      },
    },
    cryptoKeys: {
      p256: identity.publicKeyJwk,
      ...(cleanHpke ? { hpke: cleanHpke } : {}),
    },
    issuedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + ttlMs).toISOString(),
  };
  const { digest, signatureHex } = await signPayload(identity, unsigned);
  return {
    ...unsigned,
    digest,
    signatureHex,
  };
}

export function encodeContactInviteUrl(baseUrl: string, card: SignedContactInviteCard): string {
  const cleanBase = baseUrl.split('#')[0];
  const encoded = toBase64Url(JSON.stringify(card));
  return `${cleanBase}#contact-invite=${encoded}`;
}

export async function verifyContactInviteCard(
  raw: unknown,
  nowMs = Date.now(),
): Promise<{ readonly ok: true; readonly card: SignedContactInviteCard } | { readonly ok: false; readonly reason: string }> {
  if (!raw || typeof raw !== 'object') {
    return { ok: false, reason: 'refused: contact invite must be a JSON object' };
  }
  const obj = raw as Record<string, unknown>;
  // Strictly refuse any invite attempting to smuggle personal sync-channel credentials or grants
  if ('syncTopic' in obj || 'relayUrl' in obj || 'threadId' in obj || 'spaceId' in obj) {
    return {
      ok: false,
      reason: 'refused: contact invite must carry only an Address Book card (no sync channel or resource grants)',
    };
  }
  if (obj.schema !== CONTACT_INVITE_SCHEMA || obj['@type'] !== 'Card' || obj.version !== '1.0') {
    return { ok: false, reason: 'refused: unsupported contact invite card schema' };
  }
  const card = raw as SignedContactInviteCard;
  if (!card.uid?.startsWith('prism:') || !card.inviteId || !card.cryptoKeys?.p256) {
    return { ok: false, reason: 'refused: contact invite missing Prism ID or public key' };
  }
  if (
    card.cryptoKeys.hpke !== undefined &&
    (typeof card.cryptoKeys.hpke !== 'string' || !/^[A-Za-z0-9_-]{32,128}$/.test(card.cryptoKeys.hpke))
  ) {
    return { ok: false, reason: 'refused: contact invite has invalid encryption key' };
  }
  const ipnsMailbox = card.onlineServices?.verdant?.ipnsMailbox;
  if (
    ipnsMailbox !== undefined &&
    (typeof ipnsMailbox !== 'string' || !/^k51[a-z0-9]{20,124}$/.test(ipnsMailbox))
  ) {
    return { ok: false, reason: 'refused: contact invite has invalid mailbox address' };
  }
  const expMs = Date.parse(card.expiresAt);
  if (!Number.isFinite(expMs) || expMs < nowMs) {
    return { ok: false, reason: 'refused: contact invite has expired' };
  }
  const { digest, signatureHex, ...unsigned } = card;
  const expectedDigest = blake3Digest(canonicalJson(unsigned));
  if (digest !== expectedDigest) {
    return { ok: false, reason: 'refused: contact invite digest mismatch' };
  }
  const sigOk = await verifySignature(card.cryptoKeys.p256, digest, signatureHex);
  if (!sigOk) {
    return { ok: false, reason: 'refused: contact invite signature failed verification' };
  }
  return { ok: true, card };
}

export async function parseContactInviteFromHash(
  hash: string,
  nowMs = Date.now(),
): Promise<{ readonly ok: true; readonly card: SignedContactInviteCard } | { readonly ok: false; readonly reason: string } | null> {
  const clean = hash.replace(/^#/, '');
  const params = new URLSearchParams(clean);
  const encoded = params.get('contact-invite');
  if (!encoded) return null;
  try {
    const parsed = JSON.parse(fromBase64Url(encoded)) as unknown;
    return await verifyContactInviteCard(parsed, nowMs);
  } catch (err) {
    return {
      ok: false,
      reason: `refused: malformed contact invite link (${err instanceof Error ? err.message : String(err)})`,
    };
  }
}

/**
 * Parses a pasted contact invite link, hash fragment, or raw base64url invite token.
 */
export async function parseContactInviteInput(
  raw: string,
  nowMs = Date.now(),
): Promise<{ readonly ok: true; readonly card: SignedContactInviteCard } | { readonly ok: false; readonly reason: string }> {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: false, reason: 'refused: paste a contact invite link first' };
  }
  const hashIdx = trimmed.indexOf('#');
  let hashCandidate = hashIdx >= 0 ? trimmed.slice(hashIdx) : trimmed;
  if (!hashCandidate.includes('contact-invite=')) {
    hashCandidate = `#contact-invite=${trimmed.replace(/^#/, '')}`;
  } else if (!hashCandidate.startsWith('#')) {
    hashCandidate = `#${hashCandidate}`;
  }
  const parsed = await parseContactInviteFromHash(hashCandidate, nowMs);
  if (!parsed) {
    return { ok: false, reason: 'refused: link does not contain a valid contact invite' };
  }
  return parsed;
}

/**
 * Creates a signed, revocable per-resource permission grant delegating explicit capabilities
 * from a human Prism ID to a linked helper Prism ID (default-deny for anything not granted).
 */
export async function createSignedPermissionGrant(
  humanIdentity: PrismInstanceIdentity,
  params: {
    readonly delegatePrismId: string;
    readonly resourceKind: ProtectedResourceKind;
    readonly resourceId: string;
    readonly capabilities: readonly HelperCapability[];
    readonly expiresAt?: string;
  },
): Promise<SignedPermissionGrant> {
  const delegate = params.delegatePrismId.trim();
  if (!delegate.startsWith('prism:') || delegate === humanIdentity.prismId) {
    throw new Error('refused: delegatePrismId must be a distinct Prism ID');
  }
  const caps = Array.from(
    new Set(params.capabilities.filter((c): c is HelperCapability => VALID_CAPABILITIES.has(c))),
  ).sort() as HelperCapability[];
  const rand = new Uint8Array(6);
  globalThis.crypto.getRandomValues(rand);
  const unsigned = {
    schema: PERMISSION_GRANT_SCHEMA,
    grantId: `grt-${bytesToHex(rand)}`,
    delegatorPrismId: humanIdentity.prismId,
    delegatePrismId: delegate,
    resourceKind: params.resourceKind,
    resourceId: params.resourceId.trim(),
    capabilities: caps,
    grantedAt: new Date().toISOString(),
    ...(params.expiresAt ? { expiresAt: params.expiresAt } : {}),
    publicKeyJwk: humanIdentity.publicKeyJwk,
  };
  const { digest, signatureHex } = await signPayload(humanIdentity, unsigned);
  return {
    ...unsigned,
    digest,
    signatureHex,
  };
}

/**
 * Default-deny mechanical access check for a linked helper on a specific resource.
 */
export function evaluateHelperAccess(
  grants: readonly SignedPermissionGrant[],
  query: {
    readonly delegatePrismId: string;
    readonly resourceKind: ProtectedResourceKind;
    readonly resourceId: string;
    readonly capability: HelperCapability;
    readonly nowMs?: number;
  },
): HelperAccessDecision {
  const now = query.nowMs ?? Date.now();
  for (const g of grants) {
    if (g.revokedAt) continue;
    if (g.expiresAt && Date.parse(g.expiresAt) < now) continue;
    if (g.delegatePrismId !== query.delegatePrismId) continue;
    if (g.resourceKind !== query.resourceKind) continue;
    if (g.resourceId !== query.resourceId) continue;
    if (g.capabilities.includes(query.capability)) {
      return {
        allowed: true,
        grantId: g.grantId,
        reason: `granted by ${g.grantId}`,
      };
    }
  }
  return {
    allowed: false,
    reason: `refused: helper ${query.delegatePrismId} lacks "${query.capability}" grant on ${query.resourceKind}:${query.resourceId}`,
  };
}

/**
 * Builds canonical ActivityStreams 2.0 audience fields (`to`, `cc`, `bto`, `bcc`) for a Space
 * or Thread so sharing boundaries (private, 1st-degree, 2nd-degree) are mechanically checkable.
 */
export function buildActivityStreamsAudience(params: {
  readonly ownerPrismId: string;
  readonly scope: 'private' | 'first-degree' | 'second-degree';
  readonly firstDegreeMembers?: readonly string[];
  readonly secondDegreeMembers?: readonly string[];
}): ActivityStreamsAudience {
  const owner = params.ownerPrismId;
  if (params.scope === 'private') {
    return { to: [owner], cc: [], bto: [], bcc: [] };
  }
  const direct = Array.from(new Set([owner, ...(params.firstDegreeMembers ?? [])]));
  if (params.scope === 'first-degree') {
    return { to: direct, cc: [], bto: [], bcc: [] };
  }
  const indirect = Array.from(
    new Set((params.secondDegreeMembers ?? []).filter((id) => !direct.includes(id))),
  );
  return { to: direct, cc: indirect, bto: [], bcc: [] };
}

export function isActorInAudience(actorPrismId: string, audience: ActivityStreamsAudience): boolean {
  return (
    audience.to.includes(actorPrismId) ||
    audience.cc.includes(actorPrismId) ||
    audience.bto.includes(actorPrismId) ||
    audience.bcc.includes(actorPrismId)
  );
}

/**
 * Generates a fresh private 256-bit Device Sync topic code for rotating away from legacy links.
 */
export function generateFreshDeviceSyncTopic(): string {
  const bytes = new Uint8Array(12);
  globalThis.crypto.getRandomValues(bytes);
  return `prism-sync-${bytesToHex(bytes)}`;
}
