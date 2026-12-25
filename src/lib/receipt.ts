// Selective-disclosure receipts.
//
// Honest trust model: a receipt is SELF-ISSUED. The SHA-256 commitment makes
// it tamper-evident (edit any disclosed field and verification fails), and a
// threshold receipt hides the exact amount behind a commit–reveal hash the
// issuer can open later. It is NOT chain proof: anyone can mint a receipt
// claiming anything, so a verifier should only trust it alongside the
// optional BscScan tx hash and their own knowledge of the issuer.

export type ReceiptDirection = 'sent' | 'received' | 'withdrawn'

export interface ReceiptRecord {
  id: string
  direction: ReceiptDirection
  amount: string // decimal string, e.g. "500" or "0.50"
  token: string // USDC | USDT
  date: string // ISO timestamp
  memo?: string
  counterparty?: string // free-text label, never a full Pay Address by default
  txHash?: string // BscScan-visible settlement tx, when known
  source: 'shielded-send' | 'shielded-withdraw' | 'manual'
}

export interface ReceiptPayload {
  v: 1
  kind: 'shieldguard-receipt'
  mode: 'exact' | 'threshold'
  id: string
  direction: ReceiptDirection
  token: string
  date: string
  memo?: string
  counterparty?: string
  txHash?: string
  source: ReceiptRecord['source']
  amount?: string // exact mode only
  threshold?: string // threshold mode only: "at least this much"
  salt?: string // exact mode only; threshold keeps it secret for reveal
  commitment: string // hex SHA-256 over canonical full record + salt
}

const STORE_KEY = 'shieldguard-receipts-v1'
const MAX_RECORDS = 100

function canonical(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : 1))
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`).join(',')}}`
}

export async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('')
}

export function randomSalt(): string {
  return [...crypto.getRandomValues(new Uint8Array(32))]
    .map((b) => b.toString(16).padStart(2, '0')).join('')
}

export function newReceiptId(): string {
  return [...crypto.getRandomValues(new Uint8Array(8))]
    .map((b) => b.toString(16).padStart(2, '0')).join('')
}

/** Commitment binds every field of the full record, amount included. */
export async function commitmentFor(record: ReceiptRecord, salt: string): Promise<string> {
  return sha256Hex(canonical({ ...record, salt }))
}

function assertAmount(amount: string, label: string): number {
  const n = Number(amount)
  if (!/^\d+(\.\d+)?$/.test(amount.trim()) || !(n > 0)) {
    throw new Error(`${label} must be a positive amount.`)
  }
  return n
}

export async function buildReceipt(
  record: ReceiptRecord,
  mode: 'exact' | 'threshold',
  threshold?: string,
  salt: string = randomSalt(),
): Promise<{ payload: ReceiptPayload; revealSecret: string }> {
  assertAmount(record.amount, 'Amount')
  const commitment = await commitmentFor(record, salt)
  const base: ReceiptPayload = {
    v: 1, kind: 'shieldguard-receipt', mode,
    id: record.id, direction: record.direction, token: record.token,
    date: record.date, memo: record.memo, counterparty: record.counterparty,
    txHash: record.txHash, source: record.source, commitment,
  }
  if (mode === 'exact') {
    return { payload: { ...base, amount: record.amount, salt }, revealSecret: '' }
  }
  const t = assertAmount(threshold ?? '', 'Threshold')
  if (t > Number(record.amount)) {
    throw new Error('Threshold cannot be higher than the actual amount.')
  }
  // Amount + salt stay with the issuer; revealing them later opens the hash.
  return {
    payload: { ...base, threshold },
    revealSecret: `${record.amount}:${salt}`,
  }
}

export type VerifyResult =
  | { status: 'exact-ok' }
  | { status: 'tampered' }
  | { status: 'threshold-committed' }
  | { status: 'invalid'; reason: string }

function recordFromPayload(p: ReceiptPayload, amount: string): ReceiptRecord {
  return {
    id: p.id, direction: p.direction, amount, token: p.token, date: p.date,
    memo: p.memo, counterparty: p.counterparty, txHash: p.txHash, source: p.source,
  }
}

export async function verifyReceipt(p: ReceiptPayload): Promise<VerifyResult> {
  if (!p || p.v !== 1 || p.kind !== 'shieldguard-receipt') {
    return { status: 'invalid', reason: 'Not a ShieldGuard receipt.' }
  }
  if (!/^[0-9a-f]{64}$/.test(p.commitment ?? '')) {
    return { status: 'invalid', reason: 'Missing or malformed commitment hash.' }
  }
  if (p.mode === 'threshold') {
    if (p.amount !== undefined || p.salt !== undefined) {
      return { status: 'invalid', reason: 'Threshold receipt must not carry the exact amount.' }
    }
    try { assertAmount(p.threshold ?? '', 'Threshold') } catch (e) {
      return { status: 'invalid', reason: e instanceof Error ? e.message : String(e) }
    }
    return { status: 'threshold-committed' }
  }
  if (!p.amount || !p.salt) return { status: 'invalid', reason: 'Exact receipt is missing amount or salt.' }
  const recomputed = await commitmentFor(recordFromPayload(p, p.amount), p.salt)
  return recomputed === p.commitment ? { status: 'exact-ok' } : { status: 'tampered' }
}

/** Open a threshold commitment with the issuer's reveal secret "amount:salt". */
export async function verifyReveal(
  p: ReceiptPayload,
  revealSecret: string,
): Promise<{ ok: boolean; amount?: string; reason?: string }> {
  const [amount, salt] = revealSecret.trim().split(':')
  if (!amount || !salt) return { ok: false, reason: 'Reveal secret must look like amount:salt.' }
  try { assertAmount(amount, 'Amount') } catch (e) {
    return { ok: false, reason: e instanceof Error ? e.message : String(e) }
  }
  const recomputed = await commitmentFor(recordFromPayload(p, amount), salt)
  if (recomputed !== p.commitment) return { ok: false, reason: 'Reveal does not match the commitment hash.' }
  if (Number(amount) < Number(p.threshold ?? '0')) {
    return { ok: false, reason: 'Revealed amount is below the stated threshold.' }
  }
  return { ok: true, amount }
}

// --- Link encoding (base64url JSON in the hash, no server) ------------------

export function encodeReceiptLink(payload: ReceiptPayload, origin: string): string {
  const bytes = new TextEncoder().encode(JSON.stringify(payload))
  const b64 = btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
  return `${origin}/#/receipt?d=${b64}`
}

export function decodeReceiptLink(input: string): ReceiptPayload | null {
  const match = input.match(/[#?&]d=([A-Za-z0-9_-]+)/) ?? input.match(/^([A-Za-z0-9_-]{40,})$/)
  if (!match) return null
  try {
    const b64 = match[1].replace(/-/g, '+').replace(/_/g, '/')
    const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))
    const parsed = JSON.parse(new TextDecoder().decode(bytes)) as ReceiptPayload
    return parsed.kind === 'shieldguard-receipt' ? parsed : null
  } catch {
    return null
  }
}

// --- Local record store -----------------------------------------------------

export function loadReceiptRecords(): ReceiptRecord[] {
  try {
    const raw = localStorage.getItem(STORE_KEY)
    const parsed = raw ? (JSON.parse(raw) as ReceiptRecord[]) : []
    return Array.isArray(parsed) ? parsed : []
  } catch {
    return []
  }
}

export function saveReceiptRecord(record: ReceiptRecord): ReceiptRecord[] {
  const next = [record, ...loadReceiptRecords().filter((r) => r.id !== record.id)]
    .slice(0, MAX_RECORDS)
  try { localStorage.setItem(STORE_KEY, JSON.stringify(next)) } catch { /* storage full/blocked: record still returned */ }
  if (typeof window !== 'undefined') window.dispatchEvent(new Event('shieldguard-receipts'))
  return next
}

export function deleteReceiptRecord(id: string): ReceiptRecord[] {
  const next = loadReceiptRecords().filter((r) => r.id !== id)
  try { localStorage.setItem(STORE_KEY, JSON.stringify(next)) } catch { /* ignore */ }
  if (typeof window !== 'undefined') window.dispatchEvent(new Event('shieldguard-receipts'))
  return next
}
