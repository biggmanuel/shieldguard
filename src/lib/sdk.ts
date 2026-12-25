// Thin wrapper over the real published SDK: @anomaorg/anoma-app-sdk@2.0.1
// Everything here calls the actual package. Nothing is simulated.
import {
  initSdk,
  createUserKeyring,
  createUserKeyringFromPasskey,
  getPayAddressFromKeyring,
  isValidPayAddress,
  decodePayAddress,
  toUserKeyringJson,
  fromUserKeyringJson,
  type PrfCredential,
  type UserKeyring,
  type UserPublicKeys,
} from '@anomaorg/anoma-app-sdk'
import { decryptWithPassword, encryptWithPassword, type VaultBlob } from './vault'

let initPromise: Promise<void> | null = null

/** Initialise the SDK's WASM (arm-bindings). Safe to call repeatedly. */
export function ensureSdk(): Promise<void> {
  if (!initPromise) {
    initPromise = initSdk().catch((e) => {
      initPromise = null // allow retry after a failed load
      throw e
    })
  }
  return initPromise
}

export type IdentitySource = 'session' | 'passkey' | 'password'

export interface Identity {
  keyring: UserKeyring
  payAddress: string
  source: IdentitySource
}

const SESSION_KEY = 'shieldguard-keyring-json'
const VAULT_KEY = 'shieldguard-keyring-vault-v1'
const PASSKEY_ID_KEY = 'shieldguard-passkey-credential-id'
const PASSKEY_SALT = 'shieldguard-anomapay-v1'

function toIdentity(keyring: UserKeyring, source: IdentitySource): Identity {
  return { keyring, payAddress: getPayAddressFromKeyring(keyring), source }
}

export async function createIdentity(): Promise<Identity> {
  await ensureSdk()
  const keyring = createUserKeyring()
  // Session-only persistence: closing the tab forgets the keyring.
  sessionStorage.setItem(SESSION_KEY, JSON.stringify(toUserKeyringJson(keyring)))
  return toIdentity(keyring, 'session')
}

export function hasSessionIdentity(): boolean {
  return sessionStorage.getItem(SESSION_KEY) !== null
}

export async function restoreIdentity(): Promise<Identity | null> {
  const raw = sessionStorage.getItem(SESSION_KEY)
  if (!raw) return null
  await ensureSdk()
  try {
    return toIdentity(fromUserKeyringJson(JSON.parse(raw)), 'session')
  } catch {
    sessionStorage.removeItem(SESSION_KEY)
    return null
  }
}

export function forgetIdentity() {
  sessionStorage.removeItem(SESSION_KEY)
}

// --- Password-encrypted persistence -------------------------------------
// Ciphertext only in localStorage (PBKDF2 + AES-GCM, see vault.ts).
// Losing the password loses the backup; there is no recovery.

export function hasEncryptedIdentity(): boolean {
  return localStorage.getItem(VAULT_KEY) !== null
}

export async function saveEncryptedIdentity(identity: Identity, password: string): Promise<void> {
  const blob = await encryptWithPassword(password, JSON.stringify(toUserKeyringJson(identity.keyring)))
  localStorage.setItem(VAULT_KEY, JSON.stringify(blob))
}

export async function unlockEncryptedIdentity(password: string): Promise<Identity> {
  const raw = localStorage.getItem(VAULT_KEY)
  if (!raw) throw new Error('No password-protected identity saved on this device.')
  await ensureSdk()
  const json = await decryptWithPassword(password, JSON.parse(raw) as VaultBlob)
  const identity = toIdentity(fromUserKeyringJson(JSON.parse(json)), 'password')
  sessionStorage.setItem(SESSION_KEY, JSON.stringify(toUserKeyringJson(identity.keyring)))
  return identity
}

export function deleteEncryptedIdentity() {
  localStorage.removeItem(VAULT_KEY)
}

// --- Passkey (WebAuthn PRF) persistence ----------------------------------
// The SDK derives the keyring deterministically from the passkey's PRF
// output + salt, so nothing secret is stored: only the credential ID
// (public) is kept. Requires a secure context (https or localhost) and an
// authenticator/browser with PRF support; feature-detected, honest errors.

export function passkeySupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    window.isSecureContext &&
    'PublicKeyCredential' in window &&
    !!navigator.credentials
  )
}

export function hasPasskeyIdentity(): boolean {
  return localStorage.getItem(PASSKEY_ID_KEY) !== null
}

function b64url(bytes: Uint8Array): string {
  let s = ''
  for (const b of bytes) s += String.fromCharCode(b)
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function fromB64url(s: string): Uint8Array {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/')
  const raw = atob(b64)
  const out = new Uint8Array(raw.length)
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i)
  return out
}

function prfExtension(): Record<string, unknown> {
  return { prf: { eval: { first: new TextEncoder().encode(PASSKEY_SALT) } } }
}

function assertPrf(credential: PublicKeyCredential): PrfCredential {
  const results = (credential as PrfCredential).getClientExtensionResults()
  if (!results.prf?.results?.first) {
    throw new Error(
      'This passkey/browser did not return PRF output, so ShieldGuard cannot derive a keyring from it. ' +
      'Use the password-protected backup instead.',
    )
  }
  return credential as PrfCredential
}

function passkeyError(e: unknown, action: 'create' | 'continue'): Error {
  const name = e instanceof DOMException ? e.name : ''
  if (name === 'NotAllowedError' || name === 'AbortError') {
    return new Error(action === 'continue'
      ? 'No ShieldGuard passkey was selected, or the prompt was cancelled. Use the same device/browser (or synced passkey account) where you created it, then tap “Continue with my passkey” again. Do not create a new passkey if you expect your old wallet — that makes a different wallet.'
      : 'Passkey creation was cancelled. Nothing was created.')
  }
  if (name === 'NotSupportedError' || name === 'SecurityError') {
    return new Error('This browser/authenticator cannot use a discoverable ShieldGuard passkey here. Try the browser/device where the passkey was created, or use your password backup.')
  }
  return e instanceof Error ? e : new Error(String(e))
}

export async function createPasskeyIdentity(): Promise<Identity> {
  if (!passkeySupported()) {
    throw new Error('Passkeys need a secure context (https or localhost) and a browser with WebAuthn. Use the password backup here.')
  }
  await ensureSdk()
  let credential: PublicKeyCredential | null
  try {
    credential = (await navigator.credentials.create({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rp: { name: 'ShieldGuard' },
        user: {
          id: crypto.getRandomValues(new Uint8Array(16)),
          name: 'shieldguard-user',
          displayName: 'ShieldGuard',
        },
        pubKeyCredParams: [
          { type: 'public-key', alg: -7 }, // ES256
          { type: 'public-key', alg: -257 }, // RS256
        ],
        // Discoverable/resident credential: the authenticator itself can
        // find it later with an empty allowCredentials list, even if this
        // browser profile loses the locally stored credential ID.
        authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'preferred' },
        extensions: prfExtension() as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null
  } catch (e) {
    // Only fall back when the authenticator cannot do resident keys at all;
    // a user cancellation must not trigger a second surprise prompt.
    if (!(e instanceof DOMException) || e.name !== 'NotSupportedError') throw passkeyError(e, 'create')
    credential = (await navigator.credentials.create({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rp: { name: 'ShieldGuard' },
        user: { id: crypto.getRandomValues(new Uint8Array(16)), name: 'shieldguard-user', displayName: 'ShieldGuard' },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
        authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
        extensions: prfExtension() as AuthenticationExtensionsClientInputs,
      },
    }).catch((e2) => { throw passkeyError(e2, 'create') })) as PublicKeyCredential | null
  }
  if (!credential) throw new Error('Passkey creation was cancelled.')
  // Some authenticators only return PRF output on get(), not create().
  let prfCredential: PrfCredential
  try {
    prfCredential = assertPrf(credential)
  } catch {
    prfCredential = assertPrf(await getPasskeyCredential(credential.rawId))
  }
  localStorage.setItem(PASSKEY_ID_KEY, b64url(new Uint8Array(credential.rawId)))
  const identity = toIdentity(createUserKeyringFromPasskey(prfCredential, PASSKEY_SALT), 'passkey')
  sessionStorage.setItem(SESSION_KEY, JSON.stringify(toUserKeyringJson(identity.keyring)))
  return identity
}

async function getPasskeyCredential(rawId?: ArrayBuffer | Uint8Array): Promise<PublicKeyCredential> {
  let credential: PublicKeyCredential | null
  try {
    credential = (await navigator.credentials.get({
      // Explicit user gesture: optional mediation lets the browser show its
      // account/passkey picker for discoverable credentials.
      mediation: 'optional',
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        // With a stored ID, ask for exactly that credential. Without one
        // (cleared storage / different browser profile), omit the list
        // entirely: the authenticator discovers resident ShieldGuard
        // passkeys for this site and lets the user pick theirs.
        ...(rawId ? { allowCredentials: [{ type: 'public-key' as const, id: rawId as BufferSource }] } : {}),
        userVerification: 'preferred',
        extensions: prfExtension() as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null
  } catch (e) {
    throw passkeyError(e, 'continue')
  }
  if (!credential) throw passkeyError(new DOMException('cancelled', 'NotAllowedError'), 'continue')
  return credential
}

export async function unlockPasskeyIdentity(): Promise<Identity> {
  if (!passkeySupported()) {
    throw new Error('Passkeys need a secure context (https or localhost) and a browser with WebAuthn.')
  }
  await ensureSdk()
  const stored = localStorage.getItem(PASSKEY_ID_KEY)
  let raw: PublicKeyCredential
  try {
    raw = await getPasskeyCredential(stored ? fromB64url(stored) : undefined)
  } catch (e) {
    if (!stored) throw e
    // Stored ID may be stale/unknown to this authenticator. Clear it so the
    // next tap does a discoverable-credential lookup (empty
    // allowCredentials) instead of dead-ending — without firing a second
    // surprise prompt if the user simply cancelled this one.
    localStorage.removeItem(PASSKEY_ID_KEY)
    throw new Error('That saved passkey was not found or the prompt was cancelled. Tap “Continue with my passkey” again and your browser will search for your existing ShieldGuard passkey. Do not create a new one if you expect your old wallet.')
  }
  const credential = assertPrf(raw)
  // Remember whichever credential actually unlocked (public ID only), so
  // the next visit can ask for it directly.
  localStorage.setItem(PASSKEY_ID_KEY, b64url(new Uint8Array(raw.rawId)))
  const identity = toIdentity(createUserKeyringFromPasskey(credential, PASSKEY_SALT), 'passkey')
  sessionStorage.setItem(SESSION_KEY, JSON.stringify(toUserKeyringJson(identity.keyring)))
  return identity
}

export function deletePasskeyIdentity() {
  localStorage.removeItem(PASSKEY_ID_KEY)
}

export async function checkPayAddress(address: string): Promise<{
  valid: boolean
  keys?: UserPublicKeys
  error?: string
}> {
  await ensureSdk()
  const trimmed = address.trim()
  if (!isValidPayAddress(trimmed)) {
    return { valid: false, error: 'Integrity check failed — this is not a valid AnomaPay address (135-byte format with CRC32 checksum).' }
  }
  try {
    return { valid: true, keys: decodePayAddress(trimmed) }
  } catch (e) {
    return { valid: false, error: e instanceof Error ? e.message : String(e) }
  }
}

export function fingerprint(bytes: Uint8Array): string {
  const hex = [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('')
  return `${hex.slice(0, 10)}…${hex.slice(-6)}`
}

export interface PayRequest {
  to: string
  amount?: string
  token: 'USDC' | 'USDT'
  memo?: string
}

export function buildPayLink(req: PayRequest): string {
  const params = new URLSearchParams({ to: req.to, token: req.token })
  if (req.amount) params.set('amount', req.amount)
  if (req.memo) params.set('memo', req.memo)
  return `${location.origin}${location.pathname}#/pay?${params.toString()}`
}

export function parsePayLink(input: string): PayRequest | null {
  try {
    const hash = input.includes('#') ? input.slice(input.indexOf('#') + 1) : input
    const q = hash.includes('?') ? hash.slice(hash.indexOf('?') + 1) : hash
    const params = new URLSearchParams(q)
    const to = params.get('to')
    if (!to) return null
    const token = params.get('token') === 'USDT' ? 'USDT' : 'USDC'
    return {
      to,
      token,
      amount: params.get('amount') ?? undefined,
      memo: params.get('memo') ?? undefined,
    }
  } catch {
    return null
  }
}
