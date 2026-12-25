// Password-encrypted keyring storage (WebCrypto: PBKDF2-SHA256 -> AES-GCM-256).
// Only ciphertext + salt + IV ever touch localStorage. The password never
// leaves the device and cannot be recovered — losing it loses this backup.

const ITERATIONS = 310_000

export interface VaultBlob {
  v: 1
  kdf: 'PBKDF2-SHA256'
  iterations: number
  salt: string // base64
  iv: string // base64
  ciphertext: string // base64
}

function toB64(bytes: Uint8Array): string {
  let s = ''
  for (const b of bytes) s += String.fromCharCode(b)
  return btoa(s)
}

function fromB64(b64: string): Uint8Array {
  const s = atob(b64)
  const out = new Uint8Array(s.length)
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i)
  return out
}

async function deriveKey(password: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey'],
  )
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt: salt as BufferSource, iterations },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  )
}

/** Encrypt a UTF-8 string (the keyring JSON) under a user password. */
export async function encryptWithPassword(password: string, plaintext: string): Promise<VaultBlob> {
  if (password.length < 8) throw new Error('Use a password of at least 8 characters.')
  const salt = crypto.getRandomValues(new Uint8Array(16))
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const key = await deriveKey(password, salt, ITERATIONS)
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource }, key, new TextEncoder().encode(plaintext),
  )
  return {
    v: 1, kdf: 'PBKDF2-SHA256', iterations: ITERATIONS,
    salt: toB64(salt), iv: toB64(iv), ciphertext: toB64(new Uint8Array(ct)),
  }
}

/** Decrypt a vault blob. Throws on wrong password (AES-GCM auth failure). */
export async function decryptWithPassword(password: string, blob: VaultBlob): Promise<string> {
  const key = await deriveKey(password, fromB64(blob.salt), blob.iterations)
  try {
    const pt = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: fromB64(blob.iv) as BufferSource }, key,
      fromB64(blob.ciphertext) as BufferSource,
    )
    return new TextDecoder().decode(pt)
  } catch {
    throw new Error('Wrong password, or the saved backup is corrupted.')
  }
}
