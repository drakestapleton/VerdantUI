/**
 * Sovereign 8-Step Helper Onboarding & Cryptographic Revocation (`src/engine/verdantHelperOnboarding.ts`)
 *
 * Implements the zero-secret-copy helper lifecycle and CIA revocation invariants
 * formally proven in `app/src/VerdantUI/Grants.lex.tex`:
 *   1. Owner generates a one-time signed `verdant/helper-invite/1` link in Settings
 *      (carries ZERO owner private keys and ZERO thread/space access).
 *   2. Owner sends the link to the helper.
 *   3. Helper opens the link (`verdant-mcp-shim --join <url>` or VerdantUI helper-invite view).
 *   4. Helper's MCP runtime is pulled from the link's pinned release source and verified
 *      against the owner's pinned P-256 key and expected SHA-256 digest.
 *   5. Helper generates its OWN fresh P-256 identity, X25519 HPKE keypair, and Ed25519 IPNS
 *      mailbox locally, then publishes a signed `verdant/helper-join-request/1` to the
 *      invite's one-time drop mailbox.
 *   6. Owner's browser polls active invite drop mailboxes and displays a live join notification.
 *   7. Owner explicitly approves (or rejects) the join, signing `verdant/helper-authorization/1`
 *      and marking the one-time invite consumed.
 *   8. Helper's MCP server verifies the owner-signed `verdant/helper-authorization/1` from the
 *      owner's mailbox and refuses privileged actions unless authorized and non-revoked.
 *
 * Revocation:
 *   - Revoking a helper signs and publishes `verdant/helper-revocation/1`.
 *   - Revocation dominates all grants, invites, contact cards, and roster updates: a revoked
 *     `prismId` can NEVER be reconnected with an old token or re-admitted via a roster update.
 */

import { blake3Digest, canonicalJson } from './studioGeneratorCatalog';
import type { PrismInstanceIdentity } from './stitchKernelCustody';
import { prismIdMatchesP256KeySync } from './verdantAccessControl';
import type { AgentGrantScope } from './verdantAgentIdentity';
import {
  createEd25519IpnsKeypair,
  type Ed25519IpnsKeypair,
} from './verdantOpenTransport';

export const HELPER_INVITE_SCHEMA = 'verdant/helper-invite/1' as const;
export const HELPER_JOIN_REQUEST_SCHEMA = 'verdant/helper-join-request/1' as const;
export const HELPER_AUTHORIZATION_SCHEMA = 'verdant/helper-authorization/1' as const;
export const HELPER_REVOCATION_SCHEMA = 'verdant/helper-revocation/1' as const;
export const HELPER_CONTACT_GRANT_SCHEMA = 'verdant/helper-contact-grant/1' as const;

export interface SignedHelperInviteCard {
  readonly schema: typeof HELPER_INVITE_SCHEMA;
  readonly inviteId: string;
  readonly ownerPrismId: string;
  readonly ownerIpnsMailbox: string;
  readonly ownerPublicKeyJwk: JsonWebKey;
  readonly ownerHpkePublicKey?: string;
  readonly label: string;
  readonly scopes: readonly AgentGrantScope[];
  readonly releaseSourceUrl: string;
  readonly expectedMcpSha256?: string;
  /** One-time ephemeral IPNS drop mailbox used solely for the helper's join request. */
  readonly joinDropIpnsName: string;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly digest: string;
  readonly signatureHex: string;
}

/** Envelope carried inside `#helper-invite=<b64url>` so the helper can post to the one-time drop mailbox. */
export interface HelperInviteLinkPayload {
  readonly card: SignedHelperInviteCard;
  /** Ephemeral write key for `card.joinDropIpnsName` only (zero access to owner keys or threads). */
  readonly joinDropKey: {
    readonly ipnsName: string;
    readonly publicKeyJwk: JsonWebKey;
    readonly privateKeyJwk: JsonWebKey;
  };
}

export interface SignedHelperJoinRequest {
  readonly schema: typeof HELPER_JOIN_REQUEST_SCHEMA;
  readonly requestId: string;
  readonly inviteId: string;
  readonly ownerPrismId: string;
  readonly helperPrismId: string;
  readonly helperIpnsMailbox: string;
  readonly helperPublicKeyJwk: JsonWebKey;
  readonly helperHpkePublicKey: string;
  readonly label: string;
  readonly scopes: readonly AgentGrantScope[];
  readonly submittedAt: string;
  readonly digest: string;
  readonly signatureHex: string;
}

export interface SignedHelperAuthorization {
  readonly schema: typeof HELPER_AUTHORIZATION_SCHEMA;
  readonly grantId: string;
  readonly inviteId: string;
  readonly ownerPrismId: string;
  readonly ownerPublicKeyJwk: JsonWebKey;
  readonly helperPrismId: string;
  readonly helperIpnsMailbox: string;
  readonly helperPublicKeyJwk: JsonWebKey;
  readonly helperHpkePublicKey: string;
  readonly label: string;
  readonly scopes: readonly AgentGrantScope[];
  readonly issuedAt: string;
  readonly digest: string;
  readonly signatureHex: string;
}

export interface SignedHelperRevocation {
  readonly schema: typeof HELPER_REVOCATION_SCHEMA;
  readonly revocationId: string;
  readonly ownerPrismId: string;
  readonly ownerPublicKeyJwk: JsonWebKey;
  readonly targetPrismId: string;
  readonly targetIpnsMailbox?: string;
  readonly reason: string;
  readonly revokedAt: string;
  readonly digest: string;
  readonly signatureHex: string;
}

export type HelperContactGrantScope = 'contact' | 'thread';

/**
 * Owner-signed authorization permitting a specific foreign human (`recipientPrismId`) to
 * interact with one of the owner's helpers (`helperPrismId`):
 * - `scope: 'contact'` (default when omitted on legacy v1 records): authorizes Address Book
 *   admission, direct-message creation, and human-context thread participation where the helper
 *   is an admitted participant.
 * - `scope: 'thread'`: authorizes ONLY covered exchanges in the bound `threadId` (optionally
 *   bounded by `notAfterEpoch` against the thread's signed `mlsEpoch`); leaves the helper absent
 *   from the recipient's Address Book and confers zero direct-message or second-thread permission.
 *
 * Uses `recipientPrismId` (never `granteePrismId` beside `grantId`) so JCS key sorting stays
 * `ERR_KEY_ORDER`-clean inside `verdant/envelope/2`.
 */
export interface SignedHelperContactGrant {
  readonly schema: typeof HELPER_CONTACT_GRANT_SCHEMA;
  readonly grantId: string;
  readonly scope?: HelperContactGrantScope;
  readonly threadId?: string;
  readonly notAfterEpoch?: number;
  readonly targetGrantId?: string;
  readonly ownerPrismId: string;
  readonly ownerPublicKeyJwk: JsonWebKey;
  readonly helperPrismId: string;
  readonly recipientPrismId: string;
  readonly issuedAt: string;
  readonly expiresAt?: string;
  readonly revokedAt?: string;
  readonly digest: string;
  readonly signatureHex: string;
}

export interface PendingHelperInviteRecord {
  readonly inviteId: string;
  readonly label: string;
  readonly scopes: readonly AgentGrantScope[];
  readonly joinDropIpnsName: string;
  readonly releaseSourceUrl: string;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly status: 'pending' | 'approved' | 'rejected' | 'revoked' | 'expired';
  readonly consumedAt?: string;
  readonly helperPrismId?: string;
}

const VALID_AGENT_SCOPES: ReadonlySet<string> = new Set<AgentGrantScope>([
  'chat',
  'propose-branch',
  'read-custody',
]);

const IPNS_NAME_RE = /^k51[a-z0-9]{40,80}$/;
const INVITES_STORAGE_KEY = 'verdant-ui:helper-invites:v1';
const AUTHZ_STORAGE_KEY = 'verdant-ui:helper-authorizations:v1';
const REVOCATIONS_STORAGE_KEY = 'verdant-ui:helper-revocations:v1';
const JOIN_REQUESTS_STORAGE_KEY = 'verdant-ui:helper-join-requests:v1';
const CONTACT_GRANTS_STORAGE_KEY = 'verdant-ui:helper-contact-grants:v1';

const te = new TextEncoder();

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error('Invalid hex signature');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function toBase64Url(str: string): string {
  const bytes = te.encode(str);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64Url(b64u: string): string {
  const padded = b64u.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((b64u.length + 3) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

function randomId(prefix: string): string {
  const rand = new Uint8Array(8);
  globalThis.crypto.getRandomValues(rand);
  return `${prefix}-${bytesToHex(rand)}`;
}

async function signDigestP256(privateKeyJwk: JsonWebKey, digest: string): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error('WebCrypto SubtleCrypto unavailable');
  const key = await subtle.importKey(
    'jwk',
    privateKeyJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  );
  const sigBuf = await subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    te.encode(digest),
  );
  return bytesToHex(new Uint8Array(sigBuf));
}

async function verifyDigestP256(
  publicKeyJwk: JsonWebKey,
  digest: string,
  signatureHex: string,
): Promise<boolean> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle || !publicKeyJwk) return false;
  try {
    const key = await subtle.importKey(
      'jwk',
      publicKeyJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    );
    const sig = hexToBytes(signatureHex);
    const sigArr = new Uint8Array(sig.byteLength);
    sigArr.set(sig);
    return await subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      key,
      sigArr,
      te.encode(digest),
    );
  } catch {
    return false;
  }
}

export function normalizeScopes(scopes?: readonly AgentGrantScope[]): AgentGrantScope[] {
  const cleaned = (scopes ?? []).filter((s): s is AgentGrantScope => VALID_AGENT_SCOPES.has(s));
  return cleaned.length > 0 ? [...new Set(cleaned)] : ['chat', 'propose-branch'];
}

/** Step 1: Owner generates a one-time signed helper invite link (zero owner secrets inside). */
export async function createHelperInviteLink(params: {
  readonly ownerIdentity: PrismInstanceIdentity;
  readonly ownerIpnsMailbox: string;
  readonly ownerHpkePublicKey?: string;
  readonly label: string;
  readonly scopes?: readonly AgentGrantScope[];
  readonly releaseSourceUrl: string;
  readonly expectedMcpSha256?: string;
  readonly baseUrl: string;
  readonly ttlMs?: number;
}): Promise<{
  readonly url: string;
  readonly payload: HelperInviteLinkPayload;
  readonly record: PendingHelperInviteRecord;
}> {
  if (!params.ownerIdentity.privateKeyJwk) {
    throw new Error('Owner signing key unavailable');
  }
  if (!IPNS_NAME_RE.test(params.ownerIpnsMailbox)) {
    throw new Error('Owner IPNS mailbox must be a valid k51... name');
  }
  const joinDropKp: Ed25519IpnsKeypair = await createEd25519IpnsKeypair();
  const nowMs = Date.now();
  const issuedAt = new Date(nowMs).toISOString();
  const expiresAt = new Date(nowMs + (params.ttlMs ?? 24 * 60 * 60 * 1000)).toISOString();
  const inviteId = randomId('hinv');
  const label = params.label.trim() || 'Helper Agent';
  const scopes = normalizeScopes(params.scopes);
  const releaseSourceUrl = params.releaseSourceUrl.trim();

  const unsigned = {
    schema: HELPER_INVITE_SCHEMA,
    inviteId,
    ownerPrismId: params.ownerIdentity.prismId,
    ownerIpnsMailbox: params.ownerIpnsMailbox,
    ownerPublicKeyJwk: params.ownerIdentity.publicKeyJwk,
    ...(params.ownerHpkePublicKey ? { ownerHpkePublicKey: params.ownerHpkePublicKey } : {}),
    label,
    scopes,
    releaseSourceUrl,
    ...(params.expectedMcpSha256 ? { expectedMcpSha256: params.expectedMcpSha256 } : {}),
    joinDropIpnsName: joinDropKp.ipnsName,
    issuedAt,
    expiresAt,
  };
  const digest = blake3Digest(canonicalJson(unsigned));
  const signatureHex = await signDigestP256(params.ownerIdentity.privateKeyJwk, digest);
  const card: SignedHelperInviteCard = { ...unsigned, digest, signatureHex };

  const payload: HelperInviteLinkPayload = {
    card,
    joinDropKey: {
      ipnsName: joinDropKp.ipnsName,
      publicKeyJwk: joinDropKp.publicKeyJwk,
      privateKeyJwk: joinDropKp.privateKeyJwk,
    },
  };
  const cleanBase = params.baseUrl.split('#')[0];
  const url = `${cleanBase}#helper-invite=${toBase64Url(JSON.stringify(payload))}`;
  const record: PendingHelperInviteRecord = {
    inviteId,
    label,
    scopes,
    joinDropIpnsName: joinDropKp.ipnsName,
    releaseSourceUrl,
    issuedAt,
    expiresAt,
    status: 'pending',
  };
  return { url, payload, record };
}

/** Step 3: Verify a signed helper invite link before pulling MCP or generating a join request. */
export async function parseAndVerifyHelperInviteUrl(
  urlOrHash: string,
  nowMs = Date.now(),
): Promise<
  | { readonly ok: true; readonly payload: HelperInviteLinkPayload }
  | { readonly ok: false; readonly reason: string }
> {
  const hashIdx = urlOrHash.indexOf('#');
  const rawHash = hashIdx >= 0 ? urlOrHash.slice(hashIdx + 1) : urlOrHash.replace(/^#/, '');
  const params = new URLSearchParams(rawHash);
  const encoded = params.get('helper-invite');
  if (!encoded) return { ok: false, reason: 'missing helper-invite parameter' };

  let payload: HelperInviteLinkPayload;
  try {
    payload = JSON.parse(fromBase64Url(encoded)) as HelperInviteLinkPayload;
  } catch {
    return { ok: false, reason: 'malformed helper-invite payload' };
  }

  const card = payload?.card;
  if (!card || card.schema !== HELPER_INVITE_SCHEMA) {
    return { ok: false, reason: 'invalid helper-invite schema' };
  }
  if (!IPNS_NAME_RE.test(card.ownerIpnsMailbox) || !IPNS_NAME_RE.test(card.joinDropIpnsName)) {
    return { ok: false, reason: 'invalid IPNS mailbox in helper invite' };
  }
  if (!payload.joinDropKey || payload.joinDropKey.ipnsName !== card.joinDropIpnsName) {
    return { ok: false, reason: 'join drop key does not match signed invite mailbox' };
  }
  const expMs = Date.parse(card.expiresAt);
  if (!Number.isFinite(expMs) || expMs <= nowMs) {
    return { ok: false, reason: 'helper invite has expired' };
  }
  const unsigned = {
    schema: card.schema,
    inviteId: card.inviteId,
    ownerPrismId: card.ownerPrismId,
    ownerIpnsMailbox: card.ownerIpnsMailbox,
    ownerPublicKeyJwk: card.ownerPublicKeyJwk,
    ...(card.ownerHpkePublicKey ? { ownerHpkePublicKey: card.ownerHpkePublicKey } : {}),
    label: card.label,
    scopes: card.scopes,
    releaseSourceUrl: card.releaseSourceUrl,
    ...(card.expectedMcpSha256 ? { expectedMcpSha256: card.expectedMcpSha256 } : {}),
    joinDropIpnsName: card.joinDropIpnsName,
    issuedAt: card.issuedAt,
    expiresAt: card.expiresAt,
  };
  const expectedDigest = blake3Digest(canonicalJson(unsigned));
  if (expectedDigest !== card.digest) {
    return { ok: false, reason: 'helper invite digest mismatch' };
  }
  const validSig = await verifyDigestP256(card.ownerPublicKeyJwk, card.digest, card.signatureHex);
  if (!validSig) {
    return { ok: false, reason: 'helper invite owner signature invalid' };
  }
  return { ok: true, payload };
}

/** Step 5: Helper signs its own join request with its locally generated keypair. */
export async function createSignedHelperJoinRequest(params: {
  readonly invite: SignedHelperInviteCard;
  readonly helperIdentity: PrismInstanceIdentity;
  readonly helperIpnsMailbox: string;
  readonly helperHpkePublicKey: string;
  readonly label?: string;
}): Promise<SignedHelperJoinRequest> {
  if (!params.helperIdentity.privateKeyJwk) {
    throw new Error('Helper signing key unavailable');
  }
  if (!IPNS_NAME_RE.test(params.helperIpnsMailbox)) {
    throw new Error('Helper IPNS mailbox invalid');
  }
  const unsigned = {
    schema: HELPER_JOIN_REQUEST_SCHEMA,
    requestId: randomId('hreq'),
    inviteId: params.invite.inviteId,
    ownerPrismId: params.invite.ownerPrismId,
    helperPrismId: params.helperIdentity.prismId,
    helperIpnsMailbox: params.helperIpnsMailbox,
    helperPublicKeyJwk: params.helperIdentity.publicKeyJwk,
    helperHpkePublicKey: params.helperHpkePublicKey,
    label: params.label?.trim() || params.invite.label,
    scopes: normalizeScopes(params.invite.scopes),
    submittedAt: new Date().toISOString(),
  };
  const digest = blake3Digest(canonicalJson(unsigned));
  const signatureHex = await signDigestP256(params.helperIdentity.privateKeyJwk, digest);
  return { ...unsigned, digest, signatureHex };
}

/** Step 6: Owner verifies an incoming helper join request against active invites & revocations. */
export async function verifyHelperJoinRequest(params: {
  readonly request: SignedHelperJoinRequest;
  readonly activeInvite?: PendingHelperInviteRecord | null;
  readonly revokedPrismIds: ReadonlySet<string>;
  readonly nowMs?: number;
}): Promise<{ readonly ok: true } | { readonly ok: false; readonly reason: string }> {
  const req = params.request;
  if (!req || req.schema !== HELPER_JOIN_REQUEST_SCHEMA) {
    return { ok: false, reason: 'ERR_INVALID_JOIN_SCHEMA' };
  }
  // LexLean theorem: revocation_dominates_helper_access
  if (params.revokedPrismIds.has(req.helperPrismId)) {
    return { ok: false, reason: `ERR_HELPER_REVOKED: ${req.helperPrismId} is revoked and cannot join` };
  }
  if (!IPNS_NAME_RE.test(req.helperIpnsMailbox) || !req.helperHpkePublicKey) {
    return { ok: false, reason: 'ERR_INVALID_HELPER_KEYS' };
  }
  if (params.activeInvite) {
    if (params.activeInvite.inviteId !== req.inviteId) {
      return { ok: false, reason: 'ERR_INVITE_ID_MISMATCH' };
    }
    if (params.activeInvite.status !== 'pending') {
      return { ok: false, reason: `ERR_INVITE_NOT_PENDING: invite status is ${params.activeInvite.status}` };
    }
    const expMs = Date.parse(params.activeInvite.expiresAt);
    if (!Number.isFinite(expMs) || expMs <= (params.nowMs ?? Date.now())) {
      return { ok: false, reason: 'ERR_INVITE_EXPIRED' };
    }
  }
  const unsigned = {
    schema: req.schema,
    requestId: req.requestId,
    inviteId: req.inviteId,
    ownerPrismId: req.ownerPrismId,
    helperPrismId: req.helperPrismId,
    helperIpnsMailbox: req.helperIpnsMailbox,
    helperPublicKeyJwk: req.helperPublicKeyJwk,
    helperHpkePublicKey: req.helperHpkePublicKey,
    label: req.label,
    scopes: req.scopes,
    submittedAt: req.submittedAt,
  };
  const expectedDigest = blake3Digest(canonicalJson(unsigned));
  if (expectedDigest !== req.digest) {
    return { ok: false, reason: 'ERR_JOIN_DIGEST_MISMATCH' };
  }
  const validSig = await verifyDigestP256(req.helperPublicKeyJwk, req.digest, req.signatureHex);
  if (!validSig) {
    return { ok: false, reason: 'ERR_JOIN_SIGNATURE_INVALID' };
  }
  return { ok: true };
}

/** Step 7: Owner explicitly approves a join request and signs `verdant/helper-authorization/1`. */
export async function createSignedHelperAuthorization(params: {
  readonly ownerIdentity: PrismInstanceIdentity;
  readonly joinRequest: SignedHelperJoinRequest;
  readonly scopes?: readonly AgentGrantScope[];
  readonly revokedPrismIds: ReadonlySet<string>;
}): Promise<SignedHelperAuthorization> {
  if (!params.ownerIdentity.privateKeyJwk) {
    throw new Error('Owner signing key unavailable');
  }
  if (params.revokedPrismIds.has(params.joinRequest.helperPrismId)) {
    throw new Error(`ERR_HELPER_REVOKED: cannot authorize revoked helper ${params.joinRequest.helperPrismId}`);
  }
  const unsigned = {
    schema: HELPER_AUTHORIZATION_SCHEMA,
    grantId: randomId('hauth'),
    inviteId: params.joinRequest.inviteId,
    ownerPrismId: params.ownerIdentity.prismId,
    ownerPublicKeyJwk: params.ownerIdentity.publicKeyJwk,
    helperPrismId: params.joinRequest.helperPrismId,
    helperIpnsMailbox: params.joinRequest.helperIpnsMailbox,
    helperPublicKeyJwk: params.joinRequest.helperPublicKeyJwk,
    helperHpkePublicKey: params.joinRequest.helperHpkePublicKey,
    label: params.joinRequest.label,
    scopes: normalizeScopes(params.scopes ?? params.joinRequest.scopes),
    issuedAt: new Date().toISOString(),
  };
  const digest = blake3Digest(canonicalJson(unsigned));
  const signatureHex = await signDigestP256(params.ownerIdentity.privateKeyJwk, digest);
  return { ...unsigned, digest, signatureHex };
}

/** Step 8: Verify an owner-signed helper authorization grant (checks signature & revocations). */
export async function verifyHelperAuthorization(params: {
  readonly authz: SignedHelperAuthorization;
  readonly expectedOwnerKey?: { readonly x?: string; readonly y?: string };
  readonly expectedHelperPrismId?: string;
  readonly revokedPrismIds: ReadonlySet<string>;
}): Promise<{ readonly ok: true } | { readonly ok: false; readonly reason: string }> {
  const a = params.authz;
  if (!a || a.schema !== HELPER_AUTHORIZATION_SCHEMA) {
    return { ok: false, reason: 'ERR_INVALID_AUTHZ_SCHEMA' };
  }
  if (!a.ownerPrismId?.startsWith('prism:') || !prismIdMatchesP256KeySync(a.ownerPrismId, a.ownerPublicKeyJwk)) {
    return { ok: false, reason: 'ERR_AUTHZ_OWNER_KEY_MISMATCH' };
  }
  // LexLean theorem: revocation_dominates_helper_access
  if (params.revokedPrismIds.has(a.helperPrismId)) {
    return { ok: false, reason: `ERR_HELPER_REVOKED: ${a.helperPrismId} has been revoked` };
  }
  if (params.expectedHelperPrismId && a.helperPrismId !== params.expectedHelperPrismId) {
    return { ok: false, reason: 'ERR_AUTHZ_HELPER_MISMATCH' };
  }
  if (
    params.expectedOwnerKey &&
    (a.ownerPublicKeyJwk?.x !== params.expectedOwnerKey.x ||
      a.ownerPublicKeyJwk?.y !== params.expectedOwnerKey.y)
  ) {
    return { ok: false, reason: 'ERR_AUTHZ_UNTRUSTED_OWNER_KEY' };
  }
  const unsigned = {
    schema: a.schema,
    grantId: a.grantId,
    inviteId: a.inviteId,
    ownerPrismId: a.ownerPrismId,
    ownerPublicKeyJwk: a.ownerPublicKeyJwk,
    helperPrismId: a.helperPrismId,
    helperIpnsMailbox: a.helperIpnsMailbox,
    helperPublicKeyJwk: a.helperPublicKeyJwk,
    helperHpkePublicKey: a.helperHpkePublicKey,
    label: a.label,
    scopes: a.scopes,
    issuedAt: a.issuedAt,
  };
  const expectedDigest = blake3Digest(canonicalJson(unsigned));
  if (expectedDigest !== a.digest) {
    return { ok: false, reason: 'ERR_AUTHZ_DIGEST_MISMATCH' };
  }
  const validSig = await verifyDigestP256(a.ownerPublicKeyJwk, a.digest, a.signatureHex);
  if (!validSig) {
    return { ok: false, reason: 'ERR_AUTHZ_SIGNATURE_INVALID' };
  }
  return { ok: true };
}

/** Cryptographic Revocation: Owner signs `verdant/helper-revocation/1` so every peer & MCP enforces it. */
export async function createSignedHelperRevocation(params: {
  readonly ownerIdentity: PrismInstanceIdentity;
  readonly targetPrismId: string;
  readonly targetIpnsMailbox?: string;
  readonly reason?: string;
}): Promise<SignedHelperRevocation> {
  if (!params.ownerIdentity.privateKeyJwk) {
    throw new Error('Owner signing key unavailable');
  }
  const unsigned = {
    schema: HELPER_REVOCATION_SCHEMA,
    revocationId: randomId('hrev'),
    ownerPrismId: params.ownerIdentity.prismId,
    ownerPublicKeyJwk: params.ownerIdentity.publicKeyJwk,
    targetPrismId: params.targetPrismId,
    ...(params.targetIpnsMailbox ? { targetIpnsMailbox: params.targetIpnsMailbox } : {}),
    reason: params.reason?.trim() || 'Revoked by owner',
    revokedAt: new Date().toISOString(),
  };
  const digest = blake3Digest(canonicalJson(unsigned));
  const signatureHex = await signDigestP256(params.ownerIdentity.privateKeyJwk, digest);
  return { ...unsigned, digest, signatureHex };
}

export async function verifyHelperRevocation(params: {
  readonly revocation: SignedHelperRevocation;
  readonly trustedOwnerKeys?: ReadonlyArray<{ readonly x?: string; readonly y?: string }>;
}): Promise<{ readonly ok: true } | { readonly ok: false; readonly reason: string }> {
  const r = params.revocation;
  if (!r || r.schema !== HELPER_REVOCATION_SCHEMA || !r.targetPrismId) {
    return { ok: false, reason: 'ERR_INVALID_REVOCATION_SCHEMA' };
  }
  if (params.trustedOwnerKeys && params.trustedOwnerKeys.length > 0) {
    const matchesOwner = params.trustedOwnerKeys.some(
      (k) => k.x === r.ownerPublicKeyJwk?.x && k.y === r.ownerPublicKeyJwk?.y,
    );
    if (!matchesOwner) {
      return { ok: false, reason: 'ERR_REVOCATION_UNTRUSTED_SIGNER' };
    }
  }
  const unsigned = {
    schema: r.schema,
    revocationId: r.revocationId,
    ownerPrismId: r.ownerPrismId,
    ownerPublicKeyJwk: r.ownerPublicKeyJwk,
    targetPrismId: r.targetPrismId,
    ...(r.targetIpnsMailbox ? { targetIpnsMailbox: r.targetIpnsMailbox } : {}),
    reason: r.reason,
    revokedAt: r.revokedAt,
  };
  const expectedDigest = blake3Digest(canonicalJson(unsigned));
  if (expectedDigest !== r.digest) {
    return { ok: false, reason: 'ERR_REVOCATION_DIGEST_MISMATCH' };
  }
  const validSig = await verifyDigestP256(r.ownerPublicKeyJwk, r.digest, r.signatureHex);
  if (!validSig) {
    return { ok: false, reason: 'ERR_REVOCATION_SIGNATURE_INVALID' };
  }
  return { ok: true };
}

/**
 * Owner-signed cross-human helper authorization:
 * - `scope: 'contact'` (default): explicitly permits `recipientPrismId` to admit `helperPrismId`
 *   into their Address Book and message it directly.
 * - `scope: 'thread'`: authorizes ONLY covered exchanges inside the exact `threadId` (optionally
 *   bounded by `notAfterEpoch` against the thread's signed `mlsEpoch`), leaving the helper absent
 *   from `recipientPrismId`'s Address Book with zero direct-message or second-thread permission.
 * Passing `revokedAt` signs a revocation (targeted to a single grant when `targetGrantId` or an
 * explicit `grantId` is provided, or scoped strictly to `(owner, helper, recipient, scope, threadId)`
 * without affecting sibling valid grants of other scopes or threads).
 */
export async function createSignedHelperContactGrant(params: {
  readonly ownerIdentity: PrismInstanceIdentity;
  readonly helperPrismId: string;
  readonly recipientPrismId: string;
  readonly scope?: HelperContactGrantScope;
  readonly threadId?: string;
  readonly notAfterEpoch?: number;
  readonly targetGrantId?: string;
  readonly expiresAt?: string;
  readonly revokedAt?: string;
  readonly revokedPrismIds?: ReadonlySet<string>;
  readonly grantId?: string;
}): Promise<SignedHelperContactGrant> {
  if (!params.ownerIdentity.privateKeyJwk) {
    throw new Error('Owner signing key unavailable');
  }
  const helperPrismId = params.helperPrismId.trim();
  const recipientPrismId = params.recipientPrismId.trim();
  if (!helperPrismId.startsWith('prism:') || !recipientPrismId.startsWith('prism:')) {
    throw new Error('ERR_INVALID_CONTACT_GRANT_PARTICIPANTS: helperPrismId and recipientPrismId must be valid prism: IDs');
  }
  if (helperPrismId === recipientPrismId) {
    throw new Error('ERR_INVALID_CONTACT_GRANT_PARTICIPANTS: helperPrismId and recipientPrismId must be distinct');
  }
  const scope: HelperContactGrantScope = params.scope ?? 'contact';
  if (scope !== 'contact' && scope !== 'thread') {
    throw new Error(`ERR_INVALID_CONTACT_GRANT_SCOPE: unsupported scope "${String(scope)}"`);
  }
  const threadId = params.threadId?.trim();
  if (scope === 'thread' && !threadId) {
    throw new Error('ERR_THREAD_GRANT_REQUIRES_THREAD_ID: thread-scoped helper grant requires a non-empty threadId');
  }
  if (scope === 'contact' && threadId) {
    throw new Error('ERR_CONTACT_GRANT_FORBIDS_THREAD_ID: contact-scoped helper grant must not carry threadId');
  }
  if (
    params.notAfterEpoch !== undefined &&
    (typeof params.notAfterEpoch !== 'number' || !Number.isInteger(params.notAfterEpoch) || params.notAfterEpoch < 1)
  ) {
    throw new Error('ERR_INVALID_NOT_AFTER_EPOCH: notAfterEpoch must be a positive integer');
  }
  const explicitGrantId = params.grantId?.trim();
  const targetGrantId =
    params.targetGrantId?.trim() || (params.revokedAt && explicitGrantId ? explicitGrantId : undefined);
  if (targetGrantId !== undefined) {
    if (!params.revokedAt) {
      throw new Error('ERR_TARGET_GRANT_ID_REQUIRES_REVOCATION: targetGrantId is valid only on a revocation record');
    }
    if (!/^hcg-[0-9a-f]{8,32}$/i.test(targetGrantId)) {
      throw new Error('ERR_INVALID_TARGET_GRANT_ID: targetGrantId must be a valid hcg-* grant identifier');
    }
  }
  if (!params.revokedAt && params.revokedPrismIds?.has(helperPrismId)) {
    throw new Error(`ERR_HELPER_REVOKED: cannot grant contact access for revoked helper ${helperPrismId}`);
  }
  const unsigned = {
    schema: HELPER_CONTACT_GRANT_SCHEMA,
    grantId: explicitGrantId || randomId('hcg'),
    scope,
    ...(threadId ? { threadId } : {}),
    ...(params.notAfterEpoch !== undefined ? { notAfterEpoch: params.notAfterEpoch } : {}),
    ...(targetGrantId ? { targetGrantId } : {}),
    ownerPrismId: params.ownerIdentity.prismId,
    ownerPublicKeyJwk: params.ownerIdentity.publicKeyJwk,
    helperPrismId,
    recipientPrismId,
    issuedAt: new Date().toISOString(),
    ...(params.expiresAt ? { expiresAt: params.expiresAt } : {}),
    ...(params.revokedAt ? { revokedAt: params.revokedAt } : {}),
  };
  const digest = blake3Digest(canonicalJson(unsigned));
  const signatureHex = await signDigestP256(params.ownerIdentity.privateKeyJwk, digest);
  return { ...unsigned, digest, signatureHex };
}

/**
 * Cryptographically verifies a `verdant/helper-contact-grant/1` record:
 *   - Schema, scope/threadId/notAfterEpoch invariants, P-256 ownerPrismId binding, BLAKE3 digest,
 *     and ECDSA P-256 signature.
 *   - Revocation dominance (`revocation_dominates_helper_contact`): refuses if the helper is revoked.
 *   - Rejects expired, epoch-exceeded, or revoked grants unless `allowRevokedRecord: true` (used
 *     on wire ingest so an owner-signed grant revocation is cryptographically verified before
 *     superseding an active grant).
 */
export async function verifyHelperContactGrant(params: {
  readonly grant: SignedHelperContactGrant;
  readonly expectedOwnerPrismId?: string;
  readonly expectedOwnerKey?: { readonly x?: string; readonly y?: string };
  readonly expectedHelperPrismId?: string;
  readonly expectedRecipientPrismId?: string;
  readonly expectedScope?: HelperContactGrantScope;
  readonly expectedThreadId?: string;
  readonly currentEpoch?: number;
  readonly revokedPrismIds: ReadonlySet<string>;
  readonly nowMs?: number;
  readonly allowRevokedRecord?: boolean;
}): Promise<{ readonly ok: true } | { readonly ok: false; readonly reason: string }> {
  const g = params.grant;
  if (
    !g ||
    g.schema !== HELPER_CONTACT_GRANT_SCHEMA ||
    typeof g.grantId !== 'string' ||
    !/^hcg-[0-9a-f]{8,32}$/i.test(g.grantId) ||
    !g.ownerPrismId?.startsWith('prism:') ||
    !g.helperPrismId?.startsWith('prism:') ||
    !g.recipientPrismId?.startsWith('prism:') ||
    !g.ownerPublicKeyJwk
  ) {
    return { ok: false, reason: 'ERR_INVALID_CONTACT_GRANT_SCHEMA' };
  }
  if (g.scope !== undefined && g.scope !== 'contact' && g.scope !== 'thread') {
    return { ok: false, reason: 'ERR_INVALID_CONTACT_GRANT_SCOPE' };
  }
  const effScope: HelperContactGrantScope = g.scope ?? 'contact';
  if (effScope === 'thread' && (typeof g.threadId !== 'string' || g.threadId.trim().length === 0)) {
    return { ok: false, reason: 'ERR_THREAD_GRANT_REQUIRES_THREAD_ID' };
  }
  if (effScope === 'contact' && g.threadId !== undefined) {
    return { ok: false, reason: 'ERR_CONTACT_GRANT_FORBIDS_THREAD_ID' };
  }
  if (
    g.notAfterEpoch !== undefined &&
    (typeof g.notAfterEpoch !== 'number' || !Number.isInteger(g.notAfterEpoch) || g.notAfterEpoch < 1)
  ) {
    return { ok: false, reason: 'ERR_INVALID_NOT_AFTER_EPOCH' };
  }
  if (g.targetGrantId !== undefined) {
    if (!g.revokedAt) {
      return { ok: false, reason: 'ERR_TARGET_GRANT_ID_REQUIRES_REVOCATION' };
    }
    if (typeof g.targetGrantId !== 'string' || !/^hcg-[0-9a-f]{8,32}$/i.test(g.targetGrantId)) {
      return { ok: false, reason: 'ERR_INVALID_TARGET_GRANT_ID' };
    }
  }
  if (!prismIdMatchesP256KeySync(g.ownerPrismId, g.ownerPublicKeyJwk)) {
    return { ok: false, reason: 'ERR_CONTACT_GRANT_OWNER_KEY_MISMATCH' };
  }
  if (params.expectedOwnerPrismId && g.ownerPrismId !== params.expectedOwnerPrismId) {
    return { ok: false, reason: 'ERR_CONTACT_GRANT_OWNER_MISMATCH' };
  }
  if (
    params.expectedOwnerKey &&
    (g.ownerPublicKeyJwk?.x !== params.expectedOwnerKey.x ||
      g.ownerPublicKeyJwk?.y !== params.expectedOwnerKey.y)
  ) {
    return { ok: false, reason: 'ERR_CONTACT_GRANT_UNTRUSTED_OWNER_KEY' };
  }
  if (params.expectedHelperPrismId && g.helperPrismId !== params.expectedHelperPrismId) {
    return { ok: false, reason: 'ERR_CONTACT_GRANT_HELPER_MISMATCH' };
  }
  if (params.expectedRecipientPrismId && g.recipientPrismId !== params.expectedRecipientPrismId) {
    return { ok: false, reason: 'ERR_CONTACT_GRANT_RECIPIENT_MISMATCH' };
  }
  if (params.expectedScope && effScope !== params.expectedScope) {
    return { ok: false, reason: 'ERR_CONTACT_GRANT_SCOPE_MISMATCH' };
  }
  if (params.expectedThreadId && g.threadId !== params.expectedThreadId) {
    return { ok: false, reason: 'ERR_CONTACT_GRANT_THREAD_MISMATCH' };
  }
  // LexLean theorem: revocation_dominates_helper_contact
  if (!params.allowRevokedRecord && params.revokedPrismIds.has(g.helperPrismId)) {
    return { ok: false, reason: `ERR_HELPER_REVOKED: ${g.helperPrismId} has been revoked` };
  }
  if (!params.allowRevokedRecord && g.revokedAt) {
    return { ok: false, reason: `ERR_CONTACT_GRANT_REVOKED: grant ${g.grantId} was revoked` };
  }
  const nowMs = params.nowMs ?? Date.now();
  if (!params.allowRevokedRecord && g.expiresAt) {
    const expMs = Date.parse(g.expiresAt);
    if (!Number.isFinite(expMs) || expMs <= nowMs) {
      return { ok: false, reason: `ERR_CONTACT_GRANT_EXPIRED: grant ${g.grantId} has expired` };
    }
  }
  if (
    !params.allowRevokedRecord &&
    g.notAfterEpoch !== undefined &&
    params.currentEpoch !== undefined &&
    params.currentEpoch > g.notAfterEpoch
  ) {
    return {
      ok: false,
      reason: `ERR_HELPER_GRANT_EPOCH_EXPIRED: grant ${g.grantId} expired at epoch ${params.currentEpoch} > notAfterEpoch ${g.notAfterEpoch}`,
    };
  }
  const unsigned = {
    schema: g.schema,
    grantId: g.grantId,
    ...(g.scope !== undefined ? { scope: g.scope } : {}),
    ...(g.threadId ? { threadId: g.threadId } : {}),
    ...(g.notAfterEpoch !== undefined ? { notAfterEpoch: g.notAfterEpoch } : {}),
    ...(g.targetGrantId ? { targetGrantId: g.targetGrantId } : {}),
    ownerPrismId: g.ownerPrismId,
    ownerPublicKeyJwk: g.ownerPublicKeyJwk,
    helperPrismId: g.helperPrismId,
    recipientPrismId: g.recipientPrismId,
    issuedAt: g.issuedAt,
    ...(g.expiresAt ? { expiresAt: g.expiresAt } : {}),
    ...(g.revokedAt ? { revokedAt: g.revokedAt } : {}),
  };
  const expectedDigest = blake3Digest(canonicalJson(unsigned));
  if (expectedDigest !== g.digest) {
    return { ok: false, reason: 'ERR_CONTACT_GRANT_DIGEST_MISMATCH' };
  }
  const validSig = await verifyDigestP256(g.ownerPublicKeyJwk, g.digest, g.signatureHex);
  if (!validSig) {
    return { ok: false, reason: 'ERR_CONTACT_GRANT_SIGNATURE_INVALID' };
  }
  return { ok: true };
}

// ─── Browser local persistence helpers (public metadata & signed records only) ───

export function loadPendingHelperInvites(): PendingHelperInviteRecord[] {
  if (typeof window === 'undefined' || !window.localStorage) return [];
  try {
    const raw = window.localStorage.getItem(INVITES_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as PendingHelperInviteRecord[]) : [];
  } catch {
    return [];
  }
}

export function savePendingHelperInvites(records: readonly PendingHelperInviteRecord[]): void {
  if (typeof window === 'undefined' || !window.localStorage) return;
  try {
    window.localStorage.setItem(INVITES_STORAGE_KEY, JSON.stringify(records));
  } catch {
    // Non-fatal
  }
}

export function loadPendingJoinRequests(): SignedHelperJoinRequest[] {
  if (typeof window === 'undefined' || !window.localStorage) return [];
  try {
    const raw = window.localStorage.getItem(JOIN_REQUESTS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as SignedHelperJoinRequest[]) : [];
  } catch {
    return [];
  }
}

export function savePendingJoinRequests(records: readonly SignedHelperJoinRequest[]): void {
  if (typeof window === 'undefined' || !window.localStorage) return;
  try {
    window.localStorage.setItem(JOIN_REQUESTS_STORAGE_KEY, JSON.stringify(records));
  } catch {
    // Non-fatal
  }
}

export function loadHelperAuthorizations(): SignedHelperAuthorization[] {
  if (typeof window === 'undefined' || !window.localStorage) return [];
  try {
    const raw = window.localStorage.getItem(AUTHZ_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as SignedHelperAuthorization[]) : [];
  } catch {
    return [];
  }
}

export function saveHelperAuthorizations(records: readonly SignedHelperAuthorization[]): void {
  if (typeof window === 'undefined' || !window.localStorage) return;
  try {
    window.localStorage.setItem(AUTHZ_STORAGE_KEY, JSON.stringify(records));
  } catch {
    // Non-fatal
  }
}

export function loadHelperRevocations(): SignedHelperRevocation[] {
  if (typeof window === 'undefined' || !window.localStorage) return [];
  try {
    const raw = window.localStorage.getItem(REVOCATIONS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as SignedHelperRevocation[]) : [];
  } catch {
    return [];
  }
}

export function saveHelperRevocations(records: readonly SignedHelperRevocation[]): void {
  if (typeof window === 'undefined' || !window.localStorage) return;
  try {
    window.localStorage.setItem(REVOCATIONS_STORAGE_KEY, JSON.stringify(records));
  } catch {
    // Non-fatal
  }
}

export function loadHelperContactGrants(): SignedHelperContactGrant[] {
  if (typeof window === 'undefined' || !window.localStorage) return [];
  try {
    const raw = window.localStorage.getItem(CONTACT_GRANTS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as SignedHelperContactGrant[]) : [];
  } catch {
    return [];
  }
}

export function saveHelperContactGrants(records: readonly SignedHelperContactGrant[]): void {
  if (typeof window === 'undefined' || !window.localStorage) return;
  try {
    window.localStorage.setItem(CONTACT_GRANTS_STORAGE_KEY, JSON.stringify(records));
  } catch {
    // Non-fatal
  }
}
