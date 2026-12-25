// Leak checker: read-only public BNB Chain RPC lookups for a pasted 0x
// address — exactly what any stranger can see. No API key, no invented data;
// every result carries its source endpoint and timestamp, and failures are
// reported, not hidden.

export interface LeakResult {
  address: string
  source: string
  fetchedAt: string // ISO timestamp
  bnbBalance: string | null // formatted, null = lookup failed
  txCount: number | null
  usdcBalance: string | null
  usdtBalance: string | null
  errors: string[]
}

// Public BSC endpoints (no key). Tried in order until one answers.
export const BSC_RPC_ENDPOINTS = [
  'https://bsc-dataseed.binance.org',
  'https://bsc-dataseed1.defibit.io',
  'https://bsc-dataseed1.ninicoin.io',
]

// BSC mainnet token contracts, both 18 decimals on BSC.
const BSC_USDC = '0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d'
const BSC_USDT = '0x55d398326f99059ff775485246999027b3197955'

export function isEvmAddress(s: string): boolean {
  return /^0x[0-9a-fA-F]{40}$/.test(s.trim())
}

/** Format a wei-denominated bigint with `decimals`, trimming to 6 dp. */
export function formatUnits(value: bigint, decimals: number): string {
  const base = 10n ** BigInt(decimals)
  const whole = value / base
  const frac = (value % base).toString().padStart(decimals, '0').slice(0, 6).replace(/0+$/, '')
  return frac ? `${whole}.${frac}` : whole.toString()
}

type FetchImpl = typeof fetch

async function rpc(fetchImpl: FetchImpl, endpoint: string, method: string, params: unknown[]): Promise<string> {
  const res = await fetchImpl(endpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    signal: AbortSignal.timeout(8000),
  })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  const json = (await res.json()) as { result?: string; error?: { message?: string } }
  if (json.error) throw new Error(json.error.message ?? 'RPC error')
  if (typeof json.result !== 'string') throw new Error('Empty RPC result')
  return json.result
}

function balanceOfData(address: string): string {
  return '0x70a08231' + address.slice(2).toLowerCase().padStart(64, '0')
}

/**
 * Look up what the public can see about `address` on BNB Chain.
 * Tries each endpoint for the whole batch; if all fail, returns a result
 * with nulls and the errors — never fabricated numbers.
 */
export async function checkPublicExposure(
  address: string,
  fetchImpl: FetchImpl = fetch,
  endpoints: string[] = BSC_RPC_ENDPOINTS,
): Promise<LeakResult> {
  const addr = address.trim()
  const base: LeakResult = {
    address: addr, source: '', fetchedAt: new Date().toISOString(),
    bnbBalance: null, txCount: null, usdcBalance: null, usdtBalance: null, errors: [],
  }
  if (!isEvmAddress(addr)) {
    return { ...base, errors: ['Not a valid 0x address (40 hex characters).'] }
  }

  for (const endpoint of endpoints) {
    try {
      const [bnbHex, txHex] = await Promise.all([
        rpc(fetchImpl, endpoint, 'eth_getBalance', [addr, 'latest']),
        rpc(fetchImpl, endpoint, 'eth_getTransactionCount', [addr, 'latest']),
      ])
      const result: LeakResult = {
        ...base,
        source: endpoint,
        fetchedAt: new Date().toISOString(),
        bnbBalance: formatUnits(BigInt(bnbHex), 18),
        txCount: Number(BigInt(txHex)),
      }
      // Token balances are best-effort: failure is noted, not fatal.
      for (const [contract, field] of [[BSC_USDC, 'usdcBalance'], [BSC_USDT, 'usdtBalance']] as const) {
        try {
          const hex = await rpc(fetchImpl, endpoint, 'eth_call', [{ to: contract, data: balanceOfData(addr) }, 'latest'])
          result[field] = formatUnits(BigInt(hex), 18)
        } catch (e) {
          result.errors.push(`${field === 'usdcBalance' ? 'USDC' : 'USDT'} balance lookup failed: ${e instanceof Error ? e.message : String(e)}`)
        }
      }
      return result
    } catch (e) {
      base.errors.push(`${endpoint}: ${e instanceof Error ? e.message : String(e)}`)
    }
  }
  return base
}
