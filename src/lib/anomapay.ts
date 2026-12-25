// Real shielded balance + settlement via Heliax's open backend/indexer.
// Adapted from the official example in anoma/anoma-app-sdk PR #90
// (examples/balance: api.ts + transfer.ts + main.ts), restricted to
// BSC mainnet (chainId 56) USDC/USDT, with fee shown before sending.
//
// Privacy facts (from the PR #90 README, disclosed in the UI):
// - The indexer receives the private discovery key: it can tell which
//   resources are yours, but cannot read or spend them.
// - The backend receives transfer contents to generate the proof and pays
//   gas; it cannot change a transfer your authority key signed.
// - Authority/encryption private keys never leave this device.
// - No testnet exists: every transfer moves real tokens. Start small.
// - Services need no API key, have no uptime guarantee, may rate-limit,
//   and may answer 451 in some regions.
import {
  aggregateTokenBalances,
  attachNullifiers,
  decodePayAddress,
  deserializeResourcesPayload,
  getUserPublicKeysFromKeyring,
  initSdk,
  isAllowedToken,
  NullifierKey,
  ParametersDraftResolver,
  PayloadBuilder,
  pickNonEphemeralResources,
  TransferBuilder,
  type AppResource,
  type EncryptedResource,
  type FeeResponse,
  type Parameters,
  type SupportedChainConfig,
  type TokenRegistry,
  type UserKeyring,
} from '@anomaorg/anoma-app-sdk'
import { bigIntReplacer, fromHex, normalizeHex, toHex } from '@anomaorg/anoma-app-sdk/primitives'
import { formatUnits, isAddress, parseUnits, type Address, type Hex } from 'viem'

let sdkPromise: Promise<void> | null = null
function ensureSdk(): Promise<void> {
  if (!sdkPromise) sdkPromise = initSdk().catch((e) => { sdkPromise = null; throw e })
  return sdkPromise
}

export const BACKEND_URL = 'https://pay.v2.prod.heliax.app'
export const INDEXER_URL = 'https://galileo.v2.prod.heliax.app'
export const BSC_CHAIN_ID = 56
// Production protocol adapter for BSC, per anoma/pa-evm deployments.json.
export const BSC_PROTOCOL_ADAPTER = '0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b'

export type TxStatus = 'pending' | 'validating' | 'proofGeneration' | 'broadcast' | 'completed' | 'failed'
export interface TransactionResult {
  requestId: string
  status: TxStatus
  transactionHash?: Hex | null
  error?: string | null
}

type NetworkConfiguration = Omit<SupportedChainConfig, 'network' | 'tokens' | 'feePublicKeys'> & {
  chain: string
  tokens: Omit<TokenRegistry, 'network'>[]
  feeAuthorityPk: string
  feeDiscoveryPk: string
  feeEncryptionPk: string
  feeNullifierKeyCommitment: string
}

export class AnomaPayError extends Error {
  status: number
  constructor(status: number, url: string, body: string) {
    super(
      status === 451
        ? 'AnomaPay service is not available in your region (451). Balances and sending cannot load here; no funds were moved.'
        : `${url} failed: ${status} ${body}`,
    )
    this.status = status
  }
}

async function request<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, init)
  if (!response.ok) throw new AnomaPayError(response.status, url, await response.text())
  return (await response.json()) as T
}
const post = <T>(url: string, body: unknown) =>
  request<T>(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body, bigIntReplacer),
  })

let chainPromise: Promise<SupportedChainConfig> | null = null
/** BSC mainnet config from the open backend; USDC/USDT only. */
export function getBscChain(): Promise<SupportedChainConfig> {
  if (!chainPromise) {
    chainPromise = (async () => {
      const { configurations } = await request<{ configurations: NetworkConfiguration[] }>(
        `${BACKEND_URL}/configuration/all`,
      )
      const config = configurations.find((c) => c.enabled && c.chainId === BSC_CHAIN_ID && !c.testnet)
      if (!config) throw new Error('BNB Chain mainnet is not enabled in the AnomaPay backend configuration.')
      const tokens = config.tokens
        .filter((t) => t.symbol === 'USDC' || t.symbol === 'USDT')
        .map((t) => ({ ...t, network: config.chain }))
      if (tokens.length === 0) throw new Error('No USDC/USDT token is configured for BNB Chain in the AnomaPay backend.')
      return {
        ...config,
        network: config.chain,
        tokens,
        feePublicKeys: {
          authorityPublicKey: fromHex(`0x${config.feeAuthorityPk}`),
          discoveryPublicKey: fromHex(`0x${config.feeDiscoveryPk}`),
          encryptionPublicKey: fromHex(`0x${config.feeEncryptionPk}`),
          nullifierKeyCommitment: fromHex(`0x${config.feeNullifierKeyCommitment}`),
        },
      } as SupportedChainConfig
    })().catch((e) => { chainPromise = null; throw e })
  }
  return chainPromise
}

interface IndexerResources {
  resources: {
    chain: number
    resources: { resource_payload: { blob: string }; transaction_hash: string; transaction_timestamp: number }[]
  }[]
}

/** PR #90 flow: unknown discovery keys get 401, are registered, then retried. */
async function getEncryptedResources(keyPair: { privateKey: Hex; publicKey: Hex }): Promise<EncryptedResource[]> {
  const getTags = () =>
    request<IndexerResources>(`${INDEXER_URL}/tags`, { headers: { 'x-discovery-key': keyPair.privateKey } })
  const { resources } = await getTags().catch(async (error: unknown) => {
    if (!(error instanceof AnomaPayError) || error.status !== 401) throw error
    await post(`${INDEXER_URL}/add_key`, { public_key: keyPair.publicKey, secret_key: keyPair.privateKey })
    return getTags()
  })
  return resources.flatMap((group) =>
    group.resources
      .filter(() => group.chain === BSC_CHAIN_ID)
      .map((resource) => ({
        payload: `0x${normalizeHex(resource.resource_payload.blob)}` as const,
        transactionHash: resource.transaction_hash,
        transactionTimestamp: resource.transaction_timestamp,
        chainId: group.chain,
      })),
  )
}

async function getSpentNullifiers(nullifiers: string[]): Promise<Set<string>> {
  if (nullifiers.length === 0) return new Set()
  const spent = await post<{ nullifiers: { tag: string }[] }[]>(
    `${INDEXER_URL}/nullifying-transactions`,
    { nullifiers },
  )
  return new Set(spent.flatMap((c) => c.nullifiers.map((n) => normalizeHex(n.tag))))
}

export interface ShieldedBalance {
  token: TokenRegistry
  raw: bigint
  formatted: string
}
export interface BalanceResult {
  chain: SupportedChainConfig
  balances: ShieldedBalance[]
  resources: AppResource[]
  fetchedAt: string
}

/** Decrypts indexer resources locally and aggregates unspent BSC USDC/USDT. */
export async function getShieldedBalances(keyring: UserKeyring): Promise<BalanceResult> {
  await ensureSdk()
  const chain = await getBscChain()
  const encrypted = await getEncryptedResources({
    privateKey: toHex(keyring.discoveryKeyPair.privateKey),
    publicKey: toHex(keyring.discoveryKeyPair.publicKey),
  })
  const decrypted = await deserializeResourcesPayload(keyring.encryptionKeyPair.privateKey, encrypted)
  const owned = attachNullifiers(pickNonEphemeralResources(decrypted), new NullifierKey(keyring.nullifierKeyPair.nk))
  const spent = await getSpentNullifiers(owned.map((r) => r.nullifierHex))
  const available: AppResource[] = owned.flatMap((r) => {
    if (r.chainId !== BSC_CHAIN_ID || spent.has(r.nullifierHex)) return []
    if (!isAllowedToken(chain.tokens, chain.network, r.erc20TokenAddress)) return []
    return [{ ...r.encoded, chainId: r.chainId, network: chain.network, erc20TokenAddress: r.erc20TokenAddress, forwarder: r.forwarder }]
  })
  const { balancesPerToken, resources } = aggregateTokenBalances(available, chain.tokens, {})
  const balances = Object.values(balancesPerToken)
    .map((b) => ({ token: b.token, raw: b.raw, formatted: b.formatted }))
    .sort((a, b) => a.token.symbol.localeCompare(b.token.symbol))
  return { chain, balances, resources, fetchedAt: new Date().toISOString() }
}

/** SDK encodes camelCase; backend reads snake_case (PR #90). */
function toBackendParameters({ resources }: Parameters) {
  const format = <T extends { resource: object }>(item: T) => ({
    ...item,
    resource: Object.fromEntries(
      Object.entries(item.resource).map(([key, value]) => [key.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`), value]),
    ),
  })
  return {
    resources: resources.map((r) => ('consumed' in r ? { consumed: format(r.consumed) } : { created: format(r.created) })),
  }
}

async function estimateFee(chain: SupportedChainConfig, feeToken: Address, parameters: Parameters): Promise<bigint> {
  const { baseFee, percentageFee } = await post<FeeResponse>(
    `${BACKEND_URL}/transactions/${chain.network}/estimate-fee`,
    { feeToken, transaction: toBackendParameters(parameters) },
  )
  const [base, percentage] = [BigInt(baseFee), BigInt(percentageFee)]
  return base > percentage ? base : percentage
}

export type Destination =
  | { type: 'AnomaAddress'; payAddress: string }
  | { type: 'EvmAddress'; address: string }

export interface PreparedTransfer {
  chain: SupportedChainConfig
  token: TokenRegistry
  quantity: bigint
  fee: bigint
  parameters: Parameters
}

/**
 * Builds + signs locally and settles the fee estimate (re-estimating until
 * stable, as PR #90's README advises). Does NOT submit: the user confirms
 * amount + fee in the UI first. Signing uses the keyring authority key
 * on-device; no EVM wallet signature is involved in a shielded send.
 */
export async function prepareTransfer(
  keyring: UserKeyring,
  balance: BalanceResult,
  tokenSymbol: string,
  destination: Destination,
  amount: string,
): Promise<PreparedTransfer> {
  await ensureSdk()
  const { chain, resources } = balance
  const token = chain.tokens.find((t) => t.symbol === tokenSymbol)
  if (!token) throw new Error(`${tokenSymbol} is not configured for BNB Chain.`)
  const quantity = parseAmount(amount, token.decimals)
  const receiver =
    destination.type === 'AnomaAddress'
      ? { type: 'AnomaAddress' as const, userPublicKeys: decodePayAddress(destination.payAddress.trim()), quantity, token }
      : (() => {
          if (!isAddress(destination.address.trim())) throw new Error('That is not a valid BSC wallet address (0x…).')
          return { type: 'EvmAddress' as const, address: destination.address.trim() as Address, quantity, token }
        })()
  const builder = await TransferBuilder.init(chain.transferLogicVerifyingKey)
  const build = (fee: bigint): Parameters =>
    new PayloadBuilder(
      new ParametersDraftResolver(builder, getUserPublicKeysFromKeyring(keyring), keyring.nullifierKeyPair.nk, chain)
        .addReceiver(receiver)
        .addReceiver({ type: 'AnomaAddress', userPublicKeys: chain.feePublicKeys, quantity: fee, token })
        .build(resources.filter((r) => r.chainId === BSC_CHAIN_ID)),
    )
      .withAuthorization(keyring.authorityKeyPair.privateKey)
      .build()

  let fee = await estimateFee(chain, token.address, build(0n))
  for (let i = 0; i < 4; i++) {
    const next = await estimateFee(chain, token.address, build(fee))
    if (next <= fee) break
    fee = next
  }
  const held = balance.balances.find((b) => b.token.symbol === tokenSymbol)?.raw ?? 0n
  if (quantity + fee > held) {
    throw new Error(
      `Not enough shielded ${tokenSymbol}: amount + fee is ${formatAmount(quantity + fee, token.decimals)}, balance is ${formatAmount(held, token.decimals)}.`,
    )
  }
  return { chain, token, quantity, fee, parameters: build(fee) }
}

/** Submits a prepared transfer. This moves real mainnet funds. */
export async function submitPrepared(prepared: PreparedTransfer): Promise<string> {
  const { requestId } = await post<{ requestId: string }>(
    `${BACKEND_URL}/transactions/${prepared.chain.network}`,
    toBackendParameters(prepared.parameters),
  )
  return requestId
}

export const getTransactionResult = (requestId: string) =>
  request<TransactionResult>(`${BACKEND_URL}/transactions/${requestId}`)

/** Polls until completed/failed. Backend generates proof + pays gas. */
export async function waitForTransfer(
  requestId: string,
  onStatus: (r: TransactionResult) => void,
  timeoutMs = 10 * 60_000,
): Promise<TransactionResult> {
  const start = Date.now()
  for (;;) {
    const result = await getTransactionResult(requestId)
    onStatus(result)
    if (result.status === 'completed') return result
    if (result.status === 'failed') throw new Error(result.error ?? 'Transfer failed in the AnomaPay backend.')
    if (Date.now() - start > timeoutMs) throw new Error(`Still ${result.status} after 10 minutes — check request ${requestId} before retrying; do not resend blindly.`)
    await new Promise((r) => setTimeout(r, 2000))
  }
}

export function parseAmount(amount: string, decimals: number): bigint {
  const clean = amount.trim()
  if (!/^\d+(\.\d+)?$/.test(clean)) throw new Error('Enter an amount like 1 or 0.50.')
  const value = parseUnits(clean, decimals)
  if (value <= 0n) throw new Error('Amount must be above zero.')
  return value
}
export const formatAmount = (raw: bigint, decimals: number) => formatUnits(raw, decimals)
