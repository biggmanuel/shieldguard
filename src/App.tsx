import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import QRCode from 'qrcode'
import {
  AlertOctagon, AlertTriangle, BookOpen, Check, CheckCircle2, Copy, Eye,
  KeyRound, Languages, LoaderCircle, Lock, Moon, QrCode, ScanSearch, Shield,
  ReceiptText, ShieldAlert, Sun, Trash2, Wallet, type LucideIcon,
} from 'lucide-react'
import {
  buildPayLink, checkPayAddress, createIdentity, createPasskeyIdentity,
  deleteEncryptedIdentity, deletePasskeyIdentity, ensureSdk, fingerprint,
  forgetIdentity, hasEncryptedIdentity, hasPasskeyIdentity, hasSessionIdentity, parsePayLink,
  passkeySupported, restoreIdentity, saveEncryptedIdentity,
  unlockEncryptedIdentity, unlockPasskeyIdentity,
  type Identity, type PayRequest,
} from './lib/sdk'
import { checkRequest, scanText, type Finding } from './lib/guard'
import { checkPublicExposure, isEvmAddress, type LeakResult } from './lib/leak'
import {
  formatAmount, getShieldedBalances, prepareTransfer, submitPrepared, waitForTransfer,
  type BalanceResult, type PreparedTransfer, type TransactionResult,
} from './lib/anomapay'
import {
  buildReceipt, decodeReceiptLink, deleteReceiptRecord, encodeReceiptLink,
  loadReceiptRecords, newReceiptId, saveReceiptRecord, verifyReceipt, verifyReveal,
  type ReceiptPayload, type ReceiptRecord,
} from './lib/receipt'

type Tab = 'getpaid' | 'views' | 'checker' | 'learn'
type Lang = 'en' | 'pcm'

const TABS: { id: Tab; route: string; label: Record<Lang,string>; icon: LucideIcon }[] = [
  { id: 'getpaid', route: 'get-paid', label: {en:'Get Paid',pcm:'Collect Money'}, icon: Wallet },
  { id: 'views', route: 'who-sees-what', label: {en:'Who Sees What',pcm:'Wetin Dem See'}, icon: Eye },
  { id: 'checker', route: 'before-you-sign', label: {en:'Before You Sign',pcm:'Check Before Sign'}, icon: ScanSearch },
  { id: 'learn', route: 'learn', label: {en:'Learn',pcm:'Learn Am'}, icon: BookOpen },
]
const tabFromHash = (): Tab => {
  if (location.hash.startsWith('#/receipt')) return 'getpaid'
  if (location.hash.startsWith('#/pay') || location.hash.startsWith('#/before-you-sign')) return 'checker'
  if (location.hash.startsWith('#/who-sees-what')) return 'views'
  if (location.hash.startsWith('#/learn')) return 'learn'
  return 'getpaid'
}

function CopyButton({ text, label, lang='en' }: { text: string; label?: string; lang?: Lang }) {
  const [done, setDone] = useState(false)
  return (
    <button
      className="btn-lime btn-sm shrink-0"
      onClick={async () => {
        await navigator.clipboard.writeText(text)
        setDone(true)
        setTimeout(() => setDone(false), 1600)
      }}
    >
      {done ? <><Check size={15} aria-hidden="true" /> {lang==='pcm'?'Don copy':'Copied'}</> : <><Copy size={15} aria-hidden="true" /> {label ?? (lang==='pcm'?'Copy am':'Copy')}</>}
    </button>
  )
}

function Card({ children, className = '' }: { children: React.ReactNode; className?: string }) {
  return <section className={`sg-card ${className}`}>{children}</section>
}

function PersistencePanel({ identity, lang, onIdentity }: {
  identity: Identity | null
  lang: Lang
  onIdentity: (i: Identity | null) => void
}) {
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState('')
  const [msg, setMsg] = useState('')
  const [error, setError] = useState('')
  const [, force] = useState(0)
  const pcm = lang === 'pcm'

  const run = async (label: string, fn: () => Promise<void>) => {
    setBusy(label); setError(''); setMsg('')
    try { await fn(); force((n) => n + 1) }
    catch (e) { setError(e instanceof Error ? e.message : String(e)) }
    finally { setBusy('') }
  }

  return (
    <Card>
      <h3 className="sg-h3 flex items-center gap-2"><Lock size={18} aria-hidden="true" /> {pcm?'Keep this identity safe well-well':'Keep this identity safe'}</h3>
      <p className="mt-1 text-xs sg-muted">
        {pcm
          ? 'Session identity go vanish when tab close. Save am with password (encrypted for this device) or passkey, so you fit restore the same Pay Address later. If you lose password, backup don go — nobody fit recover am.'
          : 'A session identity vanishes when the tab closes. Save it under a password (encrypted on this device only) or with a passkey, so you can restore the same Pay Address later. Lose the password and the backup is gone — nobody can recover it.'}
      </p>

      {passkeySupported() ? (
        <div className="mt-3 flex flex-wrap gap-2">
          <button
            disabled={!!busy}
            onClick={() => run('passkey-unlock', async () => { onIdentity(await unlockPasskeyIdentity()); setMsg(pcm?'Your passkey wallet don restore — na the same Pay Address.':'Your passkey wallet is restored — same Pay Address.') })}
            className="btn-lime btn-sm"
          >
            {busy === 'passkey-unlock' ? (pcm?'Dey wait for passkey…':'Waiting for passkey…') : <><KeyRound size={15} aria-hidden="true" /> {pcm?'Continue with my passkey':'Continue with my passkey'}</>}
          </button>
          {!hasPasskeyIdentity() && <button
            disabled={!!busy}
            onClick={() => run('passkey-create', async () => { onIdentity(await createPasskeyIdentity()); setMsg(pcm?'New passkey wallet don ready — na different Pay Address be this.':'New passkey wallet ready — this is a different Pay Address.') })}
            className="btn-ghost btn-sm"
          >
            {busy === 'passkey-create' ? (pcm?'Dey wait for passkey…':'Waiting for passkey…') : (pcm?'Create a new passkey wallet':'Create a new passkey wallet')}
          </button>}
          {hasPasskeyIdentity() && (
            <>
              <button
                disabled={!!busy}
                onClick={() => run('passkey-delete', async () => { deletePasskeyIdentity(); setMsg(pcm?'Passkey link don comot for this device (the passkey itself still dey your authenticator).':'Passkey link removed from this device (the passkey itself still exists in your authenticator).') })}
                className="btn-danger-ghost btn-sm"
              >
                {pcm?'Comot passkey link':'Remove passkey link'}
              </button>
            </>
          )}
        </div>
      ) : (
        <p className="mt-3 text-xs sg-muted">
          {pcm?'Passkey no dey available here (e need secure browser). Password backup below go work anywhere.':'Passkey identity is not available here (needs a secure browser). The password backup below works anywhere.'}
        </p>
      )}

      <div className="mt-4 pt-4">
        <label htmlFor="vault-password" className="text-sm font-medium">{pcm?'Password backup (locked, only for this device)':'Password backup (encrypted, this device only)'}</label>
        <input
          id="vault-password"
          type="password"
          autoComplete="off"
          autoCorrect="off"
          autoCapitalize="none"
          spellCheck={false}
          name="shieldguard-backup-passphrase"
          data-1p-ignore="true"
          data-lpignore="true"
          data-bwignore="true"
          aria-describedby="vault-password-help"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          placeholder={pcm?'Choose backup password (8+ characters)':'Choose a backup password (8+ characters)'}
          className="sg-input mt-1"
        />
        <p id="vault-password-help" className="mt-1 text-xs sg-muted">{pcm?'This no be your normal login password. Na only ShieldGuard backup password for this device.':'This is not a normal login password. It only unlocks your ShieldGuard backup on this device.'}</p>
        <div className="mt-2 flex flex-wrap gap-2">
          {identity && (
            <button
              disabled={!!busy || password.length < 8}
              onClick={() => run('vault-save', async () => { await saveEncryptedIdentity(identity, password); setPassword(''); setMsg(pcm?'Locked backup don save for this device.':'Encrypted backup saved on this device.') })}
              className="btn-lime btn-sm"
            >
              {busy === 'vault-save' ? (pcm?'Dey lock am…':'Encrypting…') : (pcm?'Save locked backup':'Save encrypted backup')}
            </button>
          )}
          {hasEncryptedIdentity() && (
            <>
              <button
                disabled={!!busy || !password}
                onClick={() => run('vault-unlock', async () => { onIdentity(await unlockEncryptedIdentity(password)); setPassword(''); setMsg(pcm?'Identity don restore from locked backup.':'Identity restored from encrypted backup.') })}
                className="btn-ghost btn-sm"
              >
                {busy === 'vault-unlock' ? (pcm?'Dey unlock am…':'Decrypting…') : (pcm?'Restore from backup':'Restore from backup')}
              </button>
              <button
                disabled={!!busy}
                onClick={() => run('vault-delete', async () => { deleteEncryptedIdentity(); setMsg(pcm?'Locked backup don delete for this device.':'Encrypted backup deleted from this device.') })}
                className="btn-danger-ghost btn-sm"
              >
                {pcm?'Delete backup':'Delete backup'}
              </button>
            </>
          )}
        </div>
      </div>

      <div aria-live="polite">
        {msg && <p className="mt-2 text-sm text-ok">{msg}</p>}
        {error && <p className="mt-2 text-sm text-bad">{error}</p>}
      </div>
    </Card>
  )
}

function ShieldedWallet({ identity, lang, prefill }: {
  identity: Identity
  lang: Lang
  prefill?: { payAddress: string; amount?: string; token?: string }
}) {
  const pcm = lang === 'pcm'
  const [balance, setBalance] = useState<BalanceResult | null>(null)
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [destType, setDestType] = useState<'pay' | 'wallet'>('pay')
  const [dest, setDest] = useState(prefill?.payAddress ?? '')
  const [token, setToken] = useState(prefill?.token ?? 'USDC')
  const [amount, setAmount] = useState(prefill?.amount ?? '')
  const [prepared, setPrepared] = useState<PreparedTransfer | null>(null)
  const [tx, setTx] = useState<TransactionResult | null>(null)
  const [wallet, setWallet] = useState('')
  const [memo, setMemo] = useState('')
  const [recorded, setRecorded] = useState(false)

  const refresh = async () => {
    setBusy('balance'); setError('')
    try { setBalance(await getShieldedBalances(identity.keyring)) }
    catch (e) { setError(e instanceof Error ? e.message : String(e)) }
    finally { setBusy('') }
  }
  const connectWallet = async () => {
    setError('')
    const eth = (window as unknown as { ethereum?: { request: (a: { method: string; params?: unknown }) => Promise<unknown> } }).ethereum
    if (!eth) { setError(pcm ? 'No wallet found for this browser. Paste your BSC address instead.' : 'No wallet found in this browser. Paste your BSC address instead.'); return }
    try {
      const accounts = (await eth.request({ method: 'eth_requestAccounts' })) as string[]
      await eth.request({ method: 'wallet_switchEthereumChain', params: [{ chainId: '0x38' }] }).catch(() => {})
      if (accounts[0]) { setWallet(accounts[0]); setDestType('wallet'); setDest(accounts[0]) }
    } catch (e) { setError(e instanceof Error ? e.message : String(e)) }
  }
  const prepare = async () => {
    if (!balance) return
    setBusy('prepare'); setError(''); setPrepared(null); setTx(null)
    try {
      // Re-read resources: a spent resource from an earlier transfer is rejected.
      const fresh = await getShieldedBalances(identity.keyring)
      setBalance(fresh)
      setPrepared(await prepareTransfer(identity.keyring, fresh, token,
        destType === 'pay' ? { type: 'AnomaAddress', payAddress: dest } : { type: 'EvmAddress', address: dest }, amount))
    } catch (e) { setError(e instanceof Error ? e.message : String(e)) }
    finally { setBusy('') }
  }
  const send = async () => {
    if (!prepared) return
    setBusy('send'); setError('')
    try {
      const requestId = await submitPrepared(prepared)
      const result = await waitForTransfer(requestId, setTx)
      setTx(result)
      if (result.status === 'completed' && prepared) {
        saveReceiptRecord({
          id: newReceiptId(),
          direction: destType === 'wallet' ? 'withdrawn' : 'sent',
          amount: formatAmount(prepared.quantity, prepared.token.decimals),
          token: prepared.token.symbol,
          date: new Date().toISOString(),
          memo: memo.trim() || undefined,
          txHash: result.transactionHash || undefined,
          source: destType === 'wallet' ? 'shielded-withdraw' : 'shielded-send',
        })
        setRecorded(true)
      }
      setPrepared(null)
      await refresh()
    } catch (e) { setError(e instanceof Error ? e.message : String(e)) }
    finally { setBusy('') }
  }

  return (
    <Card>
      <h3 className="sg-h3 flex items-center gap-2"><Shield size={18} aria-hidden="true" /> {pcm ? 'Your shielded balance · send / withdraw' : 'Your shielded balance · send / withdraw'}</h3>
      <p className="mt-1 text-xs sg-muted">
        {pcm
          ? 'Real BSC mainnet money — no testnet. To fund am, send small USDC/USDT from anomapay.app to your Pay Address above, then refresh. Checking balance go share your private discovery key with AnomaPay indexer (e fit know which notes be yours, e no fit read or spend them). Your authority/encryption keys no dey leave this device.'
          : 'Real BSC mainnet money — there is no testnet. To fund it, send a small amount of USDC/USDT from anomapay.app to your Pay Address above, then refresh. Checking your balance shares your private discovery key with the AnomaPay indexer (it can tell which notes are yours; it cannot read or spend them). Your authority/encryption keys never leave this device.'}
      </p>
      <button onClick={refresh} disabled={!!busy} className="btn-black mt-3 w-full">
        {busy === 'balance' ? (pcm ? 'Dey decrypt your balance…' : 'Decrypting your balance…') : balance ? (pcm ? 'Refresh shielded balance' : 'Refresh shielded balance') : (pcm ? 'Show my shielded balance' : 'Show my shielded balance')}
      </button>
      {balance && (
        <div aria-live="polite" className="mt-3">
          {balance.balances.length === 0 || balance.balances.every((b) => b.raw === 0n) ? (
            <p className="text-sm">{pcm ? 'No shielded balance yet. If you just fund am, indexer fit need small time — refresh again.' : 'No shielded balance yet. If you just funded it, the indexer may need a little time — refresh again.'}</p>
          ) : (
            <ul className="space-y-1 text-sm">
              {balance.balances.map((b) => (
                <li key={b.token.symbol} className="flex justify-between"><span className="sg-muted">{b.token.symbol} · BNB Chain</span><span className="font-semibold">{b.formatted}</span></li>
              ))}
            </ul>
          )}
          <p className="mt-1 text-xs sg-muted">{new Date(balance.fetchedAt).toLocaleString()} · {pcm ? 'decrypted for your browser' : 'decrypted in your browser'}</p>

          <div className="sg-segment mt-4" role="group" aria-label="Destination type">
            <button aria-pressed={destType === 'pay'} onClick={() => { setDestType('pay'); setPrepared(null) }}>{pcm ? 'Pay Address' : 'Pay Address'}</button>
            <button aria-pressed={destType === 'wallet'} onClick={() => { setDestType('wallet'); setPrepared(null) }}>{pcm ? 'Withdraw to wallet' : 'Withdraw to wallet'}</button>
          </div>
          {destType === 'wallet' && (
            <button onClick={connectWallet} className="btn-ghost btn-sm mt-2">
              <Wallet size={15} aria-hidden="true" /> {wallet ? `${wallet.slice(0, 6)}…${wallet.slice(-4)} · BSC` : (pcm ? 'Connect wallet (BSC)' : 'Connect wallet (BSC)')}
            </button>
          )}
          <label className="mt-3 block text-xs font-medium sg-muted" htmlFor="send-dest">
            {destType === 'pay' ? (pcm ? 'Receiver Pay Address' : 'Receiver Pay Address') : (pcm ? 'Your BSC wallet address' : 'Your BSC wallet address')}
          </label>
          <textarea id="send-dest" rows={destType === 'pay' ? 3 : 1} value={dest} onChange={(e) => { setDest(e.target.value); setPrepared(null) }} className="mono mt-1 w-full sg-input text-xs" placeholder={destType === 'pay' ? 'Paste Pay Address…' : '0x…'} />
          <div className="mt-2 grid grid-cols-3 gap-2">
            <input aria-label="Send amount" value={amount} onChange={(e) => { setAmount(e.target.value.replace(/[^0-9.]/g, '')); setPrepared(null) }} inputMode="decimal" placeholder={pcm ? 'Amount' : 'Amount'} className="sg-input col-span-2" />
            <select aria-label="Send token" value={token} onChange={(e) => { setToken(e.target.value); setPrepared(null) }} className="sg-input">
              <option>USDC</option><option>USDT</option>
            </select>
          </div>
          <input aria-label={pcm ? 'Wetin the money be for (for receipt)' : 'Memo (for your receipt)'} value={memo} onChange={(e) => setMemo(e.target.value)} placeholder={pcm ? 'Wetin e be for? (receipt memo, optional)' : 'Memo for receipt (optional)'} className="sg-input mt-2" />
          <p className="mt-2 text-xs sg-muted">
            {pcm
              ? 'Fee dey inside the same token, on top of amount. Backend go generate proof and pay gas; your keyring sign for this device. Start with small amount.'
              : 'The fee is paid in the same token, on top of the amount. The backend generates the proof and pays gas; your keyring signs on this device. Start with a small amount.'}
          </p>
          {!prepared ? (
            <button onClick={prepare} disabled={!!busy || !dest.trim() || !amount} className="btn-lime mt-3 w-full">
              {busy === 'prepare' ? (pcm ? 'Dey calculate fee…' : 'Estimating fee…') : (pcm ? 'Check fee first' : 'Estimate fee first')}
            </button>
          ) : (
            <div className="sg-warning mt-3" role="alert">
              <p className="text-sm font-semibold">{pcm ? 'Confirm — real mainnet money' : 'Confirm — real mainnet money'}</p>
              <p className="mt-1 text-sm">
                {pcm ? 'Send' : 'Send'} {formatAmount(prepared.quantity, prepared.token.decimals)} {prepared.token.symbol}
                {' + '}{pcm ? 'fee' : 'fee'} {formatAmount(prepared.fee, prepared.token.decimals)}
                {' = '}{formatAmount(prepared.quantity + prepared.fee, prepared.token.decimals)} {prepared.token.symbol} {pcm ? 'total from your shielded balance.' : 'total from your shielded balance.'}
              </p>
              <div className="mt-3 flex gap-2">
                <button onClick={send} disabled={!!busy} className="btn-lime flex-1">
                  {busy === 'send' ? (pcm ? 'Dey send…' : 'Sending…') : (pcm ? 'Yes, send am' : 'Yes, send it')}
                </button>
                <button onClick={() => setPrepared(null)} disabled={!!busy} className="btn-ghost">{pcm ? 'Cancel' : 'Cancel'}</button>
              </div>
            </div>
          )}
          {tx && (
            <p className="mt-3 text-sm" aria-live="polite">
              {pcm ? 'Status' : 'Status'}: <strong>{tx.status}</strong>
              {tx.transactionHash && <> · <a className="underline" target="_blank" rel="noreferrer" href={`https://bscscan.com/tx/${tx.transactionHash}`}>BscScan</a></>}
              {tx.error && <span className="text-bad"> · {tx.error}</span>}
              {recorded && tx.status === 'completed' && <span className="block text-xs sg-muted">{pcm ? 'Receipt record don save for this device — share am from Receipts below.' : 'Receipt record saved on this device — share it from Receipts below.'}</span>}
            </p>
          )}
        </div>
      )}
      {error && <p className="mt-2 text-sm text-bad" aria-live="polite">{error}</p>}
    </Card>
  )
}


function GetPaid({ lang, identity, setIdentity }: { lang: Lang; identity: Identity | null; setIdentity: (i: Identity | null) => void }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [amount, setAmount] = useState('')
  const [token, setToken] = useState<'USDC' | 'USDT'>('USDC')
  const [memo, setMemo] = useState('')
  const [qr, setQr] = useState('')

  const payLink = useMemo(
    () => (identity ? buildPayLink({ to: identity.payAddress, amount: amount || undefined, token, memo: memo || undefined }) : ''),
    [identity, amount, token, memo],
  )

  useEffect(() => {
    if (!payLink) return
    QRCode.toDataURL(payLink, { width: 260, margin: 1 }).then(setQr).catch(() => setQr(''))
  }, [payLink])

  const create = async () => {
    setBusy(true); setError('')
    try { setIdentity(await createIdentity()) }
    catch (e) { setError(e instanceof Error ? e.message : String(e)) }
    finally { setBusy(false) }
  }

  return (
    <div className="space-y-5">
      <div className="pt-2">
        <span className="sg-eyebrow"><Shield size={14} aria-hidden="true" /> BNB Chain · AnomaPay</span>
        <h2 className="sg-hero mt-4">
          {lang === 'pcm'
            ? <>Collect money. <span className="sg-highlight">Nobody go see</span> your balance.</>
            : <>Get paid <span className="sg-highlight">privately.</span></>}
        </h2>
        <p className="sg-muted mt-4 max-w-md text-base leading-relaxed">
          {lang === 'pcm'
            ? 'Your normal wallet address be like open book — anybody fit see your salary and every transfer. AnomaPay Pay Address no show your balance or history.'
            : 'A normal wallet address is an open book: anyone can see your salary, balance and every transfer. An AnomaPay Pay Address reveals none of that.'}
        </p>
        <p className="sg-scope mt-4">
          {lang==='pcm'
            ? 'Wetin real today: private Pay Address, payment link/QR, shielded balance, send and withdraw for BSC mainnet — plus checker before you pay. No testnet: start with small amount.'
            : 'What is real today: private Pay Address, payment link/QR, shielded balance, send and withdraw on BSC mainnet — plus a checker before you pay. No testnet: start with a small amount.'}
        </p>
      </div>

      {!identity ? (
        <Card>
          <p className="text-sm">{lang==='pcm'?'Create your private receiving identity for your browser. No sign-up, no wallet connection, nothing go comot for this device.':'Create your private receiving identity in your browser. No sign-up, no wallet connection, nothing leaves this device.'}</p>
          <button onClick={create} disabled={busy} className="btn-lime mt-4 w-full">
            {busy ? (lang==='pcm'?'Dey create am…':'Creating…') : (lang==='pcm'?'Create my Pay Address':'Create my Pay Address')}
          </button>
          {error && <p className="mt-2 text-sm text-bad">{error}</p>}
        </Card>
      ) : (
        <>
          <Card>
            <div className="flex items-center justify-between">
              <h3 className="sg-h3">{lang==='pcm'?'Your AnomaPay Pay Address':'Your AnomaPay Pay Address'}</h3>
              <span className="chip-lime">{lang==='pcm'?'Ready to share':'Ready to share'}</span>
            </div>
            <div className="mt-2 flex items-start gap-2">
              <p className="mono mono-box min-w-0 flex-1 text-xs">{identity.payAddress}</p>
              <CopyButton text={identity.payAddress} lang={lang} />
            </div>
            {identity.source === 'session' && (
              <p className="sg-warning mt-3" role="alert">
                {lang==='pcm'
                  ? '⚠ Save backup first before you collect real money. If you close this tab without password backup or passkey, this identity go vanish and money wey enter am fit no recover.'
                  : '⚠ Save a backup before receiving real money. If you close this tab without a password backup or passkey, this identity disappears and money sent to it may be unrecoverable.'}
              </p>
            )}
            <p className="mt-2 text-sm sg-muted">
              {identity.source === 'passkey'
                ? (lang==='pcm'?'You fit restore this same address with your passkey.':'You can restore this same address with your passkey.')
                : identity.source === 'password'
                ? (lang==='pcm'?'Na from your locked backup we restore this address.':'This address was restored from your encrypted backup.')
                : (lang==='pcm'?'This identity only dey for this tab for now.':'This identity currently lives only in this tab.')}
            </p>
            <details className="sg-details mt-3">
              <summary>{lang==='pcm'?'Technical details':'Technical details'}</summary>
              <p className="mt-2 text-xs sg-muted">135-byte AnomaPay Pay Address (authority + discovery + encryption keys + nullifier commitment + CRC32), generated locally with the real AnomaPay SDK keyring. Source: {identity.source}.</p>
            </details>
            <button
              className="btn-danger-ghost btn-sm mt-3"
              onClick={() => { forgetIdentity(); setIdentity(null) }}
            >
              {lang==='pcm'?'Forget this identity':'Forget this identity'}
            </button>
          </Card>

          <Card className="sg-send">
            <h3 className="sg-h3 flex items-center gap-2"><QrCode size={19} aria-hidden="true" /> {lang==='pcm'?'Payment request':'Payment request'}</h3>
            <p className="sg-muted mt-1 text-sm">{lang==='pcm'?'Put amount, share the link or QR — your wallet address no go show.':'Set an amount, share the link or QR — no wallet address exposed.'}</p>
            <div className="mt-3 grid grid-cols-3 gap-2">
              <input aria-label={lang==='pcm'?'Amount':'Amount'} value={amount} onChange={(e) => setAmount(e.target.value.replace(/[^0-9.]/g, ''))} inputMode="decimal" placeholder={lang==='pcm'?'Amount':'Amount'} className="sg-input sg-amount col-span-2" />
              <select aria-label={lang==='pcm'?'Coin':'Token'} value={token} onChange={(e) => setToken(e.target.value as 'USDC' | 'USDT')} className="sg-input">
                <option>USDC</option><option>USDT</option>
              </select>
            </div>
            <input aria-label={lang==='pcm'?'Wetin the money be for':'Memo'} value={memo} onChange={(e) => setMemo(e.target.value)} placeholder={lang==='pcm'?'Wetin e be for (e.g. March design work)':'Memo (e.g. March design work)'} className="sg-input mt-2" />
            <div className="mt-3 flex items-start gap-2">
              <p className="mono mono-box min-w-0 flex-1 text-xs">{payLink}</p>
              <CopyButton text={payLink} lang={lang} label={lang==='pcm'?'Copy link':'Copy link'} />
            </div>
            {qr && <img src={qr} alt={lang==='pcm'?'QR code for payment request link':'QR code for payment request link'} className="mx-auto mt-4 rounded-[20px] bg-white p-3" width={220} height={220} />}
            <p className="mt-2 text-xs sg-muted">
              {lang==='pcm'
                ? 'Anybody wey open this link go first land for ShieldGuard checker, verify address, then pay from their shielded balance inside ShieldGuard.'
                : "Anyone opening this link lands in ShieldGuard's checker first, verifies the address, then pays from their shielded balance inside ShieldGuard."}
            </p>
          </Card>
        </>
      )}
      {identity && <ShieldedWallet identity={identity} lang={lang} />}
      <Receipts lang={lang} />
      <PersistencePanel identity={identity} lang={lang} onIdentity={setIdentity} />
    </div>
  )
}

function Receipts({ lang }: { lang: Lang }) {
  const pcm = lang === 'pcm'
  const [records, setRecords] = useState<ReceiptRecord[]>(() => loadReceiptRecords())
  const [mode, setMode] = useState<Record<string, 'exact' | 'threshold'>>({})
  const [threshold, setThreshold] = useState<Record<string, string>>({})
  const [shared, setShared] = useState<Record<string, { link: string; qr: string; reveal: string }>>({})
  const [error, setError] = useState('')
  const [manual, setManual] = useState({ amount: '', token: 'USDC', memo: '', from: '' })

  useEffect(() => {
    const onFocus = () => setRecords(loadReceiptRecords())
    addEventListener('focus', onFocus)
    addEventListener('shieldguard-receipts', onFocus)
    return () => { removeEventListener('focus', onFocus); removeEventListener('shieldguard-receipts', onFocus) }
  }, [])

  const share = async (record: ReceiptRecord) => {
    setError('')
    try {
      const m = mode[record.id] ?? 'exact'
      const { payload, revealSecret } = await buildReceipt(record, m, threshold[record.id])
      const link = encodeReceiptLink(payload, location.origin)
      const qr = await QRCode.toDataURL(link, { width: 240, margin: 1 }).catch(() => '')
      setShared((s) => ({ ...s, [record.id]: { link, qr, reveal: revealSecret } }))
    } catch (e) { setError(e instanceof Error ? e.message : String(e)) }
  }

  const addManual = () => {
    setError('')
    if (!/^\d+(\.\d+)?$/.test(manual.amount) || Number(manual.amount) <= 0) {
      setError(pcm ? 'Put correct amount wey you collect.' : 'Enter the amount you received.')
      return
    }
    setRecords(saveReceiptRecord({
      id: newReceiptId(), direction: 'received', amount: manual.amount,
      token: manual.token, date: new Date().toISOString(),
      memo: manual.memo.trim() || undefined,
      counterparty: manual.from.trim() || undefined, source: 'manual',
    }))
    setManual({ amount: '', token: 'USDC', memo: '', from: '' })
  }

  const dirLabel = (d: ReceiptRecord['direction']) =>
    pcm ? { sent: 'You send', received: 'You collect', withdrawn: 'You withdraw' }[d]
        : { sent: 'Sent', received: 'Received', withdrawn: 'Withdrawn' }[d]

  return (
    <Card>
      <h3 className="sg-h3 flex items-center gap-2"><ReceiptText size={18} aria-hidden="true" /> {pcm ? 'Receipts — show proof, hide your business' : 'Receipts — prove it, hide the rest'}</h3>
      <p className="mt-1 text-xs sg-muted">
        {pcm
          ? 'Completed send/withdraw dey record here automatic. Share receipt link/QR give landlord, bank or client: exact amount, or only "at least X" without showing the real amount. Receipt na self-issued — hash go catch any edit, but e no be chain proof by itself. If tx hash dey inside, verifier fit check BscScan join.'
          : 'Completed sends/withdrawals record here automatically. Share a receipt link/QR with a landlord, bank or client: the exact amount, or only “at least X” without revealing the real amount. Receipts are self-issued — the hash catches any edit, but it is not chain proof by itself. When a tx hash is included, a verifier can check BscScan too.'}
      </p>

      {records.length === 0 && (
        <p className="mt-3 text-sm sg-muted">{pcm ? 'No receipt record yet. Send/withdraw, or record money wey you collect below.' : 'No receipt records yet. Send/withdraw, or record money you received below.'}</p>
      )}
      <ul className="mt-3 space-y-3">
        {records.map((r) => {
          const m = mode[r.id] ?? 'exact'
          const out = shared[r.id]
          return (
            <li key={r.id} className="sg-note p-3">
              <div className="flex items-start justify-between gap-2">
                <div className="text-sm">
                  <strong>{dirLabel(r.direction)} {r.amount} {r.token}</strong>
                  <span className="block text-xs sg-muted">
                    {new Date(r.date).toLocaleString()}{r.memo ? ` · ${r.memo}` : ''}{r.counterparty ? ` · ${r.counterparty}` : ''}
                    {r.source === 'manual' ? (pcm ? ' · na you record am' : ' · self-recorded') : ''}
                  </span>
                  {r.txHash && <a className="text-xs underline" target="_blank" rel="noreferrer" href={`https://bscscan.com/tx/${r.txHash}`}>BscScan</a>}
                </div>
                <button aria-label={pcm ? 'Delete receipt record' : 'Delete receipt record'} className="btn-danger-ghost btn-sm"
                  onClick={() => setRecords(deleteReceiptRecord(r.id))}>
                  <Trash2 size={14} aria-hidden="true" />
                </button>
              </div>
              <div className="sg-segment mt-2" role="group" aria-label={pcm ? 'Wetin receipt go show' : 'What the receipt reveals'}>
                <button aria-pressed={m === 'exact'} onClick={() => setMode((s) => ({ ...s, [r.id]: 'exact' }))}>{pcm ? 'Exact amount' : 'Exact amount'}</button>
                <button aria-pressed={m === 'threshold'} onClick={() => setMode((s) => ({ ...s, [r.id]: 'threshold' }))}>{pcm ? 'At least…' : 'At least…'}</button>
              </div>
              {m === 'threshold' && (
                <input aria-label={pcm ? 'At least how much' : 'At least how much'} inputMode="decimal"
                  value={threshold[r.id] ?? ''} placeholder={pcm ? `At least… (max ${r.amount})` : `At least… (max ${r.amount})`}
                  onChange={(e) => setThreshold((s) => ({ ...s, [r.id]: e.target.value.replace(/[^0-9.]/g, '') }))}
                  className="sg-input mt-2" />
              )}
              <button onClick={() => share(r)} className="btn-lime btn-sm mt-2 w-full">
                {pcm ? 'Create receipt link + QR' : 'Create receipt link + QR'}
              </button>
              {out && (
                <div className="mt-2">
                  <div className="flex items-start gap-2">
                    <p className="mono mono-box min-w-0 flex-1 text-xs">{out.link}</p>
                    <CopyButton text={out.link} lang={lang} label={pcm ? 'Copy link' : 'Copy link'} />
                  </div>
                  {out.qr && <img src={out.qr} alt={pcm ? 'QR code for receipt link' : 'QR code for receipt link'} className="mx-auto mt-3 rounded-[20px] bg-white p-3" width={200} height={200} />}
                  {out.reveal && (
                    <p className="sg-warning mt-2 text-xs">
                      {pcm
                        ? 'Keep this reveal secret private. If verifier challenge you, na im go open the hash prove say amount reach threshold: '
                        : 'Keep this reveal secret private. If a verifier challenges you, it opens the hash and proves the amount meets the threshold: '}
                      <span className="mono break-all">{out.reveal}</span>
                    </p>
                  )}
                </div>
              )}
            </li>
          )
        })}
      </ul>

      <div className="mt-4 pt-3">
        <p className="text-sm font-semibold">{pcm ? 'Record money wey you collect' : 'Record money you received'}</p>
        <p className="text-xs sg-muted">{pcm ? 'Incoming shielded payment no dey auto-detect yet, so record am yourself. Receipt go label am self-recorded — no lie.' : 'Incoming shielded payments are not auto-detected yet, so record them yourself. The receipt labels them self-recorded — no pretending.'}</p>
        <div className="mt-2 grid grid-cols-3 gap-2">
          <input aria-label={pcm ? 'Amount wey you collect' : 'Amount received'} inputMode="decimal" value={manual.amount}
            onChange={(e) => setManual({ ...manual, amount: e.target.value.replace(/[^0-9.]/g, '') })}
            placeholder={pcm ? 'Amount' : 'Amount'} className="sg-input col-span-2" />
          <select aria-label={pcm ? 'Coin' : 'Token'} value={manual.token}
            onChange={(e) => setManual({ ...manual, token: e.target.value })} className="sg-input">
            <option>USDC</option><option>USDT</option>
          </select>
        </div>
        <input aria-label={pcm ? 'Wetin e be for' : 'Memo'} value={manual.memo}
          onChange={(e) => setManual({ ...manual, memo: e.target.value })}
          placeholder={pcm ? 'Wetin e be for (e.g. March salary)' : 'Memo (e.g. March salary)'} className="sg-input mt-2" />
        <input aria-label={pcm ? 'Who send am (name only)' : 'From (name only)'} value={manual.from}
          onChange={(e) => setManual({ ...manual, from: e.target.value })}
          placeholder={pcm ? 'From who? Name only, no address' : 'From whom? Name only, no address'} className="sg-input mt-2" />
        <button onClick={addManual} className="btn-black btn-sm mt-2 w-full">{pcm ? 'Save received record' : 'Save received record'}</button>
      </div>
      {error && <p className="mt-2 text-sm text-bad" aria-live="polite">{error}</p>}
    </Card>
  )
}

function ReceiptVerifier({ lang, payload }: { lang: Lang; payload: ReceiptPayload | null }) {
  const pcm = lang === 'pcm'
  const [result, setResult] = useState(payload ? '' : 'invalid')
  const [reveal, setReveal] = useState('')
  const [revealResult, setRevealResult] = useState('')

  useEffect(() => {
    if (!payload) return
    verifyReceipt(payload).then((r) => setResult(r.status)).catch(() => setResult('invalid'))
  }, [payload])

  if (!payload) {
    return (
      <Card>
        <h2 className="sg-h3">{pcm ? 'Receipt no correct' : 'Invalid receipt link'}</h2>
        <p className="mt-2 text-sm">{pcm ? 'This link no carry correct ShieldGuard receipt. Ask sender make e send am again.' : 'This link does not carry a valid ShieldGuard receipt. Ask the sender to share it again.'}</p>
      </Card>
    )
  }
  const dirLabel = pcm
    ? { sent: 'Sender send', received: 'Receiver collect', withdrawn: 'Withdraw' }[payload.direction]
    : { sent: 'Sent', received: 'Received', withdrawn: 'Withdrawn' }[payload.direction]
  return (
    <div className="space-y-5">
      <div className="pt-2">
        <span className="sg-eyebrow"><ReceiptText size={14} aria-hidden="true" /> ShieldGuard {pcm ? 'receipt' : 'receipt'}</span>
        <h2 className="sg-hero mt-4">
          {payload.mode === 'exact'
            ? <>{dirLabel} <span className="sg-highlight">{payload.amount} {payload.token}</span></>
            : <>{dirLabel} <span className="sg-highlight">{pcm ? 'at least' : 'at least'} {payload.threshold} {payload.token}</span></>}
        </h2>
        <p className="sg-muted mt-3 text-sm">
          {new Date(payload.date).toLocaleString()}{payload.memo ? ` · ${payload.memo}` : ''}{payload.counterparty ? ` · ${payload.counterparty}` : ''}
        </p>
      </div>
      <Card>
        <p aria-live="polite" className="text-sm font-semibold">
          {result === 'exact-ok' && (pcm ? 'Hash check pass — nobody don edit this receipt after dem create am.' : 'Hash check passed — this receipt has not been edited since it was created.')}
          {result === 'tampered' && (pcm ? 'Hash check FAIL — somebody don edit this receipt. No trust am.' : 'Hash check FAILED — this receipt was edited after creation. Do not trust it.')}
          {result === 'threshold-committed' && (pcm ? 'Exact amount hide inside hash commitment. Issuer fit reveal am later make you verify say e reach threshold.' : 'The exact amount is hidden inside a hash commitment. The issuer can reveal it later so you can verify it meets the threshold.')}
          {result === 'invalid' && (pcm ? 'Receipt format no correct.' : 'Receipt format is invalid.')}
          {!result && (pcm ? 'Dey check hash…' : 'Checking hash…')}
        </p>
        <p className="mono mt-2 break-all text-xs sg-muted">SHA-256: {payload.commitment}</p>
        {payload.txHash && (
          <p className="mt-2 text-sm">
            <a className="underline" target="_blank" rel="noreferrer" href={`https://bscscan.com/tx/${payload.txHash}`}>
              {pcm ? 'Check settlement tx for BscScan' : 'Check the settlement tx on BscScan'}
            </a>
          </p>
        )}
        {payload.mode === 'threshold' && (
          <div className="mt-4">
            <label className="text-sm font-medium" htmlFor="reveal-secret">
              {pcm ? 'Issuer reveal secret (amount:salt)' : 'Issuer reveal secret (amount:salt)'}
            </label>
            <input id="reveal-secret" value={reveal} onChange={(e) => setReveal(e.target.value)}
              className="sg-input mono mt-1 text-xs" placeholder="500:ab12…" autoComplete="off" />
            <button className="btn-lime btn-sm mt-2 w-full" disabled={!reveal.trim()}
              onClick={async () => {
                const r = await verifyReveal(payload, reveal)
                setRevealResult(r.ok
                  ? (pcm ? `Reveal correct — real amount na ${r.amount} ${payload.token}, e reach threshold.` : `Reveal verified — actual amount is ${r.amount} ${payload.token}, meeting the threshold.`)
                  : (pcm ? `Reveal no match: ${r.reason}` : `Reveal failed: ${r.reason}`))
              }}>
              {pcm ? 'Verify reveal' : 'Verify reveal'}
            </button>
            {revealResult && <p className="mt-2 text-sm" aria-live="polite">{revealResult}</p>}
          </div>
        )}
        <p className="sg-warning mt-4 text-xs">
          {pcm
            ? 'Honest limit: receipt na self-issued. Hash prove say nobody edit am and (for threshold) say issuer commit amount before — e no prove by itself say money move. Trust am only with tx hash, your own record, or person wey you know.'
            : 'Honest limit: this receipt is self-issued. The hash proves it was not edited and (for threshold) that the issuer committed to an amount up front — it does not by itself prove money moved. Trust it only alongside the tx hash, your own records, or someone you know.'}
        </p>
        <p className="mt-3 text-xs sg-muted">{pcm ? 'No wallet needed to verify. Nothing about balance or history dey inside this receipt.' : 'No wallet needed to verify. This receipt contains nothing about balances or history.'}</p>
      </Card>
    </div>
  )
}

const ROWS: Record<Lang,[string,string,string][]> = {
 en:[['Who sent it','Public forever','Only sender + recipient'],['Who received it','Public forever','Only sender + recipient'],['Amount','Public forever','Hidden inside the shielded pool'],['Your balance','Anyone can check','Private'],['Your full history','One search away','Private'],['Pool total','—','Public (proves solvency, reveals nobody)']],
 pcm:[['Who send am','Public forever','Only sender + receiver'],['Who collect am','Public forever','Only sender + receiver'],['Amount','Public forever','E hide inside shielded pool'],['Your balance','Anybody fit check','Private'],['Your full history','One search go show am','Private'],['Pool total','—','Public (e prove money real, e no expose anybody)']],
}

function LeakChecker({ lang }: { lang: Lang }) {
  const [address, setAddress] = useState('')
  const [result, setResult] = useState<LeakResult | null>(null)
  const [busy, setBusy] = useState(false)
  const pcm = lang === 'pcm'

  const run = async () => {
    setBusy(true); setResult(null)
    try { setResult(await checkPublicExposure(address)) }
    finally { setBusy(false) }
  }

  const row = (label: string, value: string | number | null, suffix = '') => (
    <li className="flex items-start justify-between gap-3 sg-divider pb-2 last:border-0">
      <span className="sg-muted">{label}</span>
      <span className="text-right font-medium">{value === null ? (pcm?'lookup fail':'lookup failed') : `${value}${suffix}`}</span>
    </li>
  )

  return (
    <Card>
      <h3 className="sg-h3">{pcm ? 'Leak checker: wetin stranger fit see for your address?' : 'Leak checker: what can a stranger see about an address?'}</h3>
      <p className="mt-1 text-xs sg-muted">
        {pcm
          ? 'Paste any public BNB Chain address. We ask public RPC — the same data BscScan show everybody. Read-only, nothing dey sent from the address.'
          : 'Paste any public BNB Chain address. We query a public RPC — the same data BscScan shows everyone. Read-only; nothing is sent from the address.'}
      </p>
      <label htmlFor="leak-address" className="sr-only">{pcm?'BNB Chain address':'BNB Chain address'}</label>
      <input
        id="leak-address"
        value={address}
        onChange={(e) => setAddress(e.target.value)}
        placeholder="0x…"
        className="mono mt-3 w-full sg-input text-xs"
      />
      {address && !isEvmAddress(address) && (
        <p className="mt-1 text-xs text-bad">{pcm?'This one no be correct 0x address (40 hex characters).':'That does not look like a 0x address (40 hex characters).'}</p>
      )}
      <button onClick={run} disabled={busy || !isEvmAddress(address)} className="btn-black mt-3 w-full">
        {busy ? (pcm?'Dey ask public RPC…':'Asking public RPC…') : (pcm?'Check wetin public fit see':'Check public exposure')}
      </button>
      <div aria-live="polite">
        {result && (
          <div className="mt-3">
            {result.source ? (
              <>
                <ul className="space-y-2 text-sm">
                  {row(pcm?'BNB balance (public)':'BNB balance (public)', result.bnbBalance, ' BNB')}
                  {row(pcm?'USDC balance (public)':'USDC balance (public)', result.usdcBalance, ' USDC')}
                  {row(pcm?'USDT balance (public)':'USDT balance (public)', result.usdtBalance, ' USDT')}
                  {row(pcm?'Transactions wey e don send (public)':'Transactions sent (public)', result.txCount)}
                </ul>
                <p className="mt-2 text-xs sg-muted">
                  {pcm?'Source':'Source'}: {result.source} · {new Date(result.fetchedAt).toLocaleString()}. {pcm?'Every payment wey enter, who send am and time — all public for BscScan. Inside AnomaPay shielded pool, stranger no fit read these figures.':'Every incoming payment, counterparty and timestamp is equally public on BscScan. Inside AnomaPay’s shielded pool, none of these figures exist for a stranger to read.'}
                </p>
              </>
            ) : (
              <p className="text-sm text-bad">
                {pcm?'We no fit reach public RPC — we no go invent data show you.':'Could not reach any public RPC endpoint — no data shown rather than invented data.'}
              </p>
            )}
            {result.errors.length > 0 && (
              <ul className="mt-2 space-y-1 text-xs sg-muted">
                {result.errors.map((e, i) => <li key={i} className="flex items-start gap-1.5"><AlertTriangle size={14} className="mt-0.5 shrink-0" aria-hidden="true" /> {e}</li>)}
              </ul>
            )}
          </div>
        )}
      </div>
    </Card>
  )
}

function Views({ lang }: { lang: Lang }) {
  const [shielded, setShielded] = useState(() => localStorage.getItem('shieldguard-view') !== 'public')
  useEffect(()=>{localStorage.setItem('shieldguard-view', shielded?'shielded':'public')},[shielded])
  return (
    <div className="space-y-5">
      <div>
        <h2 className="sg-h2">{lang === 'pcm' ? 'Wetin the world dey see?' : 'What does the world see?'}</h2>
        <p className="sg-muted mt-3 max-w-md leading-relaxed">
          {lang==='pcm'?'Example: client pay you 500 USDC for freelance work. Flip the switch see difference.':'Scenario: a client pays you 500 USDC for freelance work. Flip the switch.'}
        </p>
      </div>
      <div className="sg-segment" role="group" aria-label={lang==='pcm'?'Public wallet or shielded':'Public wallet or shielded'}>
        <button aria-pressed={!shielded} className="seg-danger" onClick={() => setShielded(false)}>{lang==='pcm'?'Public wallet':'Public wallet'}</button>
        <button aria-pressed={shielded} onClick={() => setShielded(true)}>{lang==='pcm'?'Shielded · AnomaPay':'Shielded · AnomaPay'}</button>
      </div>
      <Card>
        <p className="text-sm font-semibold">{lang==='pcm' ? (shielded?'Stranger wey search chain go see:':'Stranger wey search BscScan go see:') : (shielded ? 'A stranger searching the chain sees:' : 'A stranger searching BscScan sees:')}</p>
        <ul className="mt-2 space-y-2 text-sm">
          {ROWS[lang].map(([label, pub, priv]) => (
            <li key={label} className="flex items-start justify-between gap-3 sg-divider pb-2 last:border-0">
              <span className="sg-muted">{label}</span>
              <span className={`text-right font-medium ${shielded ? 'text-ok' : 'text-bad'}`}>
                {shielded ? priv : pub}
              </span>
            </li>
          ))}
        </ul>
        <p className="mt-3 text-xs sg-muted">
          {lang==='pcm'
            ? (shielded
              ? 'When money enter shielded pool, e break link to your public wallet; transfer inside pool na only people wey involve fit see. Proof go convince chain say money real without showing whose money be.'
              : 'Na so e be today: your client, landlord, scammer — anybody wey get your address fit see every payment wey you don collect.')
            : (shielded
              ? 'Depositing breaks the link to your public wallet; transfers inside the pool are visible only to the people involved. Zero-knowledge proofs convince the chain the money is real without revealing whose it is.'
              : 'This is the default today: your client, your landlord, a scammer — anyone with your address sees every payment you have ever received.')}
        </p>
      </Card>
      <LeakChecker lang={lang} />
    </div>
  )
}

interface Verdict {
  level: 'ok' | 'warn' | 'danger'
  title: string
  lines: string[]
  findings: Finding[]
  keys?: { label: string; fp: string }[]
  request?: PayRequest
}

async function analyse(
  input: string, lang: Lang, expectedAmount: string, expectedMemo: string, context: string,
): Promise<Verdict> {
  const trimmed = input.trim()
  const lines: string[] = []
  const request = parsePayLink(trimmed) ?? undefined
  const address = request?.to ?? trimmed
  // Guard engine scans the memo plus any pasted message context.
  const findings: Finding[] = [
    ...scanText([request?.memo ?? '', context].join('\n')),
    ...checkRequest({
      amount: request?.amount, memo: request?.memo,
      expectedAmount: expectedAmount || undefined,
      expectedMemo: expectedMemo || undefined,
    }),
  ]
  const level: Verdict['level'] = findings.some((f) => f.severity === 'danger') ? 'danger'
    : findings.length ? 'warn' : 'ok'

  if (isEvmAddress(address)) {
    return {
      level: level === 'danger' ? 'danger' : 'warn',
      title: lang === 'pcm' ? 'Na public wallet address be this' : 'This is a public wallet address',
      lines: lang==='pcm' ? [
        'Na normal public wallet address (0x…) be this. If you pay am, amount, sender, receiver and balance go public forever.',
        'If privacy matter, ask receiver for AnomaPay Pay Address or ShieldGuard payment link. You fit also paste am for Leak Checker make you see wetin dey exposed.',
      ] : [
        'This is a normal EVM address (0x…). Paying it is public: amount, sender, recipient and both balances become visible to anyone, forever.',
        'If privacy matters, ask the receiver for an AnomaPay Pay Address or a ShieldGuard payment link instead. You can also paste it into the Leak Checker (Who Sees What tab) to see exactly what is exposed.',
      ],
      findings,
      request,
    }
  }

  if (request) {
    lines.push(lang==='pcm' ? `Payment request: ${request.amount ? `${request.amount} ` : ''}${request.token} for BNB Chain${request.memo ? ` — “${request.memo}”` : ''}.` : `Payment request: ${request.amount ? `${request.amount} ` : ''}${request.token} on BNB Chain${request.memo ? ` — “${request.memo}”` : ''}.`)
  }

  const result = await checkPayAddress(address)
  if (!result.valid) {
    return {
      level: 'danger',
      title: lang === 'pcm' ? 'No pay this address' : 'Do not pay this address',
      lines: [
        result.error ?? (lang==='pcm'?'Address no correct.':'Invalid address.'),
        lang==='pcm'?'One wrong character fit break the safety check — e fit be copy mistake, or scammer don swap address. Ask receiver send am again, compare well.':'A single changed character breaks the checksum — this can happen when an address is copied wrong, or when a scammer swaps it. Ask the receiver to send it again and compare.',
        ...lines,
      ],
      findings,
      request,
    }
  }

  const keys = result.keys!
  lines.push(
    lang === 'pcm'
      ? 'The address correct: checksum match, and the keys inside complete. If you pay am through AnomaPay, na only you and the receiver go see the amount.'
      : 'The address is genuine: checksum matches and all four keys are present. Paid through AnomaPay, only you and the receiver see the amount.',
  )
  return {
    level,
    title: level === 'ok' ? (lang === 'pcm' ? 'Address correct' : 'Address checks out') : (lang==='pcm'?'Address correct, but read warning dem':'Valid address, but read the warnings'),
    lines,
    findings,
    request,
    keys: [
      { label: lang==='pcm'?'Authority key':'Authority key', fp: fingerprint(keys.authorityPublicKey) },
      { label: lang==='pcm'?'Discovery key':'Discovery key', fp: fingerprint(keys.discoveryPublicKey) },
      { label: lang==='pcm'?'Encryption key':'Encryption key', fp: fingerprint(keys.encryptionPublicKey) },
      { label: lang==='pcm'?'Nullifier commitment':'Nullifier commitment', fp: fingerprint(keys.nullifierKeyCommitment) },
    ],
  }
}

function Checker({ lang, initial, identity }: { lang: Lang; initial: string; identity: Identity | null }) {
  const [input, setInput] = useState(initial)
  const [expectedAmount, setExpectedAmount] = useState('')
  const [expectedMemo, setExpectedMemo] = useState('')
  const [context, setContext] = useState('')
  const [verdict, setVerdict] = useState<Verdict | null>(null)
  const [busy, setBusy] = useState(false)
  const ranInitial = useRef(false)

  const run = useCallback(async (value: string) => {
    if (!value.trim()) return
    setBusy(true)
    try { setVerdict(await analyse(value, lang, expectedAmount, expectedMemo, context)) }
    finally { setBusy(false) }
  }, [lang, expectedAmount, expectedMemo, context])

  useEffect(() => {
    if (initial && !ranInitial.current) { ranInitial.current = true; run(initial) }
  }, [initial, run])

  const colour = verdict?.level === 'danger' ? 'sg-verdict-danger'
    : verdict?.level === 'warn' ? 'sg-verdict-warn'
    : 'sg-verdict-ok'

  return (
    <div className="space-y-5">
      <div>
        <h2 className="sg-h2">{lang === 'pcm' ? 'Check am before you sign' : 'Check before you sign'}</h2>
        <p className="sg-muted mt-3 max-w-md leading-relaxed">
          {lang==='pcm'?'Paste Pay Address or ShieldGuard payment link. We go verify am and explain for plain words wetin paying am mean. Nothing dey sent go anywhere.':'Paste a Pay Address or a ShieldGuard payment link. We verify it and explain, in plain words, what paying it means. Nothing is sent anywhere.'}
        </p>
      </div>
      <Card>
        <label htmlFor="check-input" className="text-sm font-medium">{lang==='pcm'?'Pay Address or payment link':'Pay Address or payment link'}</label>
        <textarea
          id="check-input"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          rows={4}
          placeholder={lang==='pcm'?'Paste Pay Address or payment link…':'Paste Pay Address or payment link…'}
          className="mono mt-1 w-full sg-input text-xs"
        />
        <div className="mt-3 grid grid-cols-2 gap-2">
          <div>
            <label htmlFor="expected-amount" className="text-xs font-medium sg-muted">{lang==='pcm'?'Amount wey una agree (optional)':'Amount you agreed (optional)'}</label>
            <input id="expected-amount" value={expectedAmount} onChange={(e) => setExpectedAmount(e.target.value.replace(/[^0-9.]/g, ''))} inputMode="decimal" placeholder={lang==='pcm'?'e.g. 500':'e.g. 500'} className="sg-input mt-1" />
          </div>
          <div>
            <label htmlFor="expected-memo" className="text-xs font-medium sg-muted">{lang==='pcm'?'Memo wey una agree (optional)':'Memo you agreed (optional)'}</label>
            <input id="expected-memo" value={expectedMemo} onChange={(e) => setExpectedMemo(e.target.value)} placeholder={lang==='pcm'?'e.g. March design work':'e.g. March design work'} className="sg-input mt-1" />
          </div>
        </div>
        <label htmlFor="check-context" className="mt-3 block text-xs font-medium sg-muted">
          {lang==='pcm'?'Message wey follow am come (optional — we go scan am for scam style)':'Message that came with it (optional — we scan it for scam scripts)'}
        </label>
        <textarea
          id="check-context"
          value={context}
          onChange={(e) => setContext(e.target.value)}
          rows={2}
          placeholder={lang==='pcm'?'Paste DM/email text here…':'Paste the DM/email text here…'}
          className="mt-1 w-full sg-input text-sm"
        />
        <button onClick={() => run(input)} disabled={busy || !input.trim()} className="btn-lime mt-4 w-full">
          {busy ? (lang==='pcm'?'Dey check am…':'Checking…') : (lang==='pcm'?'Check this address':'Check this address')}
        </button>
        {!input.trim() && <p className="mt-2 text-xs sg-muted">{lang==='pcm'?'E empty for now — paste address or link above make we check am.':'Empty for now — paste an address or link above to run the check.'}</p>}
      </Card>
      {verdict && (
        <section aria-live="polite" className={`sg-verdict ${colour}`}>
          <h3 className="sg-h3 flex items-center gap-2">
            {verdict.level === 'ok' && <CheckCircle2 size={21} className="text-ok shrink-0" aria-hidden="true" />}
            {verdict.level === 'warn' && <AlertTriangle size={21} className="shrink-0 text-amber-600" aria-hidden="true" />}
            {verdict.level === 'danger' && <AlertOctagon size={21} className="text-bad shrink-0" aria-hidden="true" />}
            {verdict.title}
          </h3>
          <ul className="mt-2 space-y-2 text-sm">
            {verdict.lines.map((l, i) => <li key={i}>{l}</li>)}
          </ul>
          {verdict.findings.length > 0 && (
            <div className="mt-3 space-y-2">
              {verdict.findings.map((f) => (
                <div key={f.id} className="sg-finding text-sm">
                  <p className="sg-h3 flex items-center gap-2">{f.severity === 'danger'
                    ? <ShieldAlert size={18} className="text-bad shrink-0" aria-hidden="true" />
                    : <AlertTriangle size={18} className="shrink-0 text-amber-600" aria-hidden="true" />}
                  {lang === 'pcm' ? f.titlePcm : f.titleEn}</p>
                  <p className="mt-1">{lang === 'pcm' ? f.explainPcm : f.explainEn}</p>
                  <p className="mono mt-1 text-xs sg-muted">{lang==='pcm'?'wetin match':'matched'}: “{f.matched}”</p>
                </div>
              ))}
            </div>
          )}
          {verdict.keys && (
            <details className="sg-details mt-3">
              <summary>{lang==='pcm'?'Technical details':'Technical details'}</summary>
              <div className="mt-2 space-y-1 text-xs">
                <p className="font-semibold">{lang==='pcm'?'Keys inside this address (fingerprints):':'Keys inside this address (fingerprints):'}</p>
                {verdict.keys.map((k) => (
                  <p key={k.label} className="flex justify-between gap-2"><span className="sg-muted">{k.label}</span><span className="mono">{k.fp}</span></p>
                ))}
              </div>
            </details>
          )}
          {verdict.level !== 'danger' && verdict.request && (
            identity ? (
              <div className="mt-4">
                <ShieldedWallet identity={identity} lang={lang} prefill={{ payAddress: verdict.request.to, amount: verdict.request.amount, token: verdict.request.token }} />
              </div>
            ) : (
              <p className="mt-4 text-sm">{lang==='pcm'?'Create or restore your identity for Get Paid tab first, fund small amount, then come back pay from shielded balance.':'Create or restore your identity in the Get Paid tab first, fund a small amount, then pay from your shielded balance here.'}</p>
            )
          )}
        </section>
      )}
    </div>
  )
}

const LEARN: { en: [string, string]; pcm: [string, string] }[] = [
  {
    en: ['Why is my wallet public?', 'Blockchains are public ledgers. Your address is like a bank account number that also publishes every statement. Anyone who knows it can watch your income.'],
    pcm: ['Why everybody fit see my wallet?', 'Blockchain na public book. Your address be like account number wey dey publish your full statement join. Anybody wey get am fit dey watch your income.'],
  },
  {
    en: ['What does "shielded" mean?', 'You deposit tokens into AnomaPay\'s shielded pool. Inside, transfers move between people without revealing who, how much, or whose balance changed. The pool total stays public so the money is provably real.'],
    pcm: ['Wetin "shielded" mean?', 'You put your token inside AnomaPay shielded pool. Inside there, money fit move between people and nobody go see who send, how much, or whose balance change. The pool total still public, so everybody know say the money real.'],
  },
  {
    en: ['Who is this for?', 'Freelancers paid by foreign clients, creators, church and community payouts, salary earners — anyone whose income should not be a public broadcast, and who should not become a target because a scammer can see their balance.'],
    pcm: ['Na who e concern?', 'Freelancer wey foreign client dey pay, creator, church and community payout, salary earner — anybody wey no want make income turn public announcement, and wey no want scammer target am because balance dey show.'],
  },
  {
    en: ['What ShieldGuard does today', 'Real AnomaPay keyring and Pay Address creation in your browser, payment-request links with QR, and a before-you-sign checker that validates addresses with the SDK checksum. Shielded balance, send and withdraw run in-app on BSC mainnet via Heliax open backend/indexer (official PR #90 flow) — we never fake a balance or a send.'],
    pcm: ['Wetin ShieldGuard dey do today', 'Real AnomaPay keyring and Pay Address for your browser, payment link with QR, and checker wey validate address with SDK checksum before you sign. Shielded balance, send and withdraw dey work inside app for BSC mainnet through Heliax open backend/indexer — we no dey fake balance or send.'],
  },
]

function Learn({ lang }: { lang: Lang }) {
  return (
    <div className="space-y-5">
      <h2 className="sg-h2">{lang === 'pcm' ? 'Learn privacy, no jargon' : 'Privacy, explained plainly'}</h2>
      {LEARN.map((item, i) => (
        <Card key={i}>
          <h3 className="sg-h3">{item[lang][0]}</h3>
          <p className="sg-muted mt-3 max-w-md leading-relaxed">{item[lang][1]}</p>
        </Card>
      ))}
    </div>
  )
}

type GatePhase = 'locked' | 'unlocking' | 'revealing' | 'open'

function LockMark({ open }: { open: boolean }) {
  return (
    <svg className={`sg-lockmark ${open ? 'is-open' : ''}`} viewBox="0 0 160 170" role="img" aria-label={open ? 'Lock opening' : 'Locked'}>
      <path className="sg-shackle" d="M48 78 V52 a32 32 0 0 1 64 0 V78" fill="none" strokeWidth="15" strokeLinecap="round" />
      <rect className="sg-lockbody" x="28" y="74" width="104" height="82" rx="24" />
      <circle className="sg-keyhole" cx="80" cy="108" r="11" />
      <rect className="sg-keyhole" x="74.5" y="112" width="11" height="24" rx="5.5" />
    </svg>
  )
}

function LockOverlay({ lang, phase, onUnlocked, onExplore }: {
  lang: Lang
  phase: GatePhase
  onUnlocked: (i: Identity) => void
  onExplore: () => void
}) {
  const pcm = lang === 'pcm'
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const hasPasskey = hasPasskeyIdentity()
  const hasVault = hasEncryptedIdentity()
  const returning = hasPasskey || hasVault
  const revealing = phase === 'revealing'
  const firstRef = useRef<HTMLButtonElement>(null)
  useEffect(() => { firstRef.current?.focus() }, [])

  const run = async (label: string, fn: () => Promise<Identity>) => {
    setBusy(label); setError('')
    try { onUnlocked(await fn()) }
    catch (e) { setError(e instanceof Error ? e.message : String(e)); setBusy('') }
  }

  return (
    <div className={`sg-gate ${revealing ? 'is-revealing' : ''}`} role="dialog" aria-modal="true" aria-label={pcm ? 'ShieldGuard lock' : 'ShieldGuard lock'}>
      <div className="sg-gate-inner">
        <LockMark open={revealing} />
        <p className="sg-eyebrow mt-2"><Shield size={14} aria-hidden="true" /> ShieldGuard</p>
        <h2 className="sg-gate-title">
          {revealing
            ? (pcm ? 'E don open.' : 'Unlocked.')
            : returning
              ? (pcm ? 'Welcome back. Unlock am.' : 'Welcome back. Unlock to continue.')
              : (pcm ? 'Get paid privately. Check before you sign.' : 'Get paid privately. Check before you sign.')}
        </h2>
        <p className="sg-muted mt-3 leading-relaxed">
          {returning
            ? (pcm ? 'Your identity dey locked for this device. Unlock with passkey or your backup password — nothing go comot for here.' : 'Your identity is locked on this device. Unlock with your passkey or backup password — nothing leaves this device.')
            : (pcm ? 'You don get ShieldGuard passkey wallet before? Continue with am — your browser go find am, even if this browser profile no remember am. New here? Create your private Pay Address. No sign-up, na you hold your keys.' : 'Already have a ShieldGuard passkey wallet? Continue with it — your browser will find it, even if this browser profile does not remember it. New here? Create your private Pay Address. No sign-up, you hold your keys.')}
        </p>

        {!revealing && (
          <div className="mt-6 space-y-3 text-left">
            {passkeySupported() && (
              <button ref={firstRef} disabled={!!busy} className="btn-lime w-full"
                onClick={() => run('passkey', () => unlockPasskeyIdentity())}>
                <KeyRound size={17} aria-hidden="true" />
                {busy === 'passkey' ? (pcm ? 'Dey wait for passkey…' : 'Waiting for passkey…') : (pcm ? 'Continue with my passkey' : 'Continue with my passkey')}
              </button>
            )}
            {hasVault && (
              <form onSubmit={(e) => { e.preventDefault(); if (password) run('password', () => unlockEncryptedIdentity(password)) }}>
                <label htmlFor="gate-password" className="text-sm font-bold">{pcm ? 'Backup password' : 'Backup password'}</label>
                <input id="gate-password" type="password" autoComplete="current-password" value={password}
                  onChange={(e) => setPassword(e.target.value)} className="sg-input mt-1"
                  placeholder={pcm ? 'Your ShieldGuard backup password' : 'Your ShieldGuard backup password'} />
                <button type="submit" disabled={!!busy || !password} className={`${hasPasskey ? 'btn-black' : 'btn-lime'} mt-2 w-full`}>
                  <Lock size={16} aria-hidden="true" />
                  {busy === 'password' ? (pcm ? 'Dey unlock am…' : 'Unlocking…') : (pcm ? 'Unlock with password' : 'Unlock with password')}
                </button>
              </form>
            )}
            {!returning && (
              <>
                <p className="pt-1 text-center text-xs sg-muted">{pcm ? 'New wallet — different Pay Address:' : 'New wallet — a different Pay Address:'}</p>
                <button disabled={!!busy} className="btn-black w-full"
                  onClick={() => run('create', () => createIdentity())}>
                  {busy === 'create' ? (pcm ? 'Dey create am…' : 'Creating…') : (pcm ? 'Create my Pay Address' : 'Create my Pay Address')}
                </button>
                {passkeySupported() && (
                  <button disabled={!!busy} className="btn-ghost w-full"
                    onClick={() => run('passkey-create', () => createPasskeyIdentity())}>
                    <KeyRound size={17} aria-hidden="true" />
                    {busy === 'passkey-create' ? (pcm ? 'Dey wait for passkey…' : 'Waiting for passkey…') : (pcm ? 'Create a new passkey wallet' : 'Create a new passkey wallet')}
                  </button>
                )}
              </>
            )}
            <button disabled={!!busy} onClick={onExplore} className="sg-gate-explore">
              {pcm ? 'I just wan check link / look around first' : 'Just checking a link? Explore without an identity'}
            </button>
            <div aria-live="polite">{error && <p className="text-sm text-bad">{error}</p>}</div>
          </div>
        )}
      </div>
    </div>
  )
}

export default function App() {
  const [tab, setTab] = useState<Tab>(tabFromHash)
  const [lang, setLang] = useState<Lang>('en')
  const [dark, setDark] = useState(() => matchMedia('(prefers-color-scheme: dark)').matches)
  const [initialCheck] = useState(() => (location.hash.startsWith('#/pay') ? location.href : ''))
  const [sdkState, setSdkState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [sdkError, setSdkError] = useState('')
  const [identity, setIdentity] = useState<Identity | null>(null)
  const [gate, setGate] = useState<GatePhase>(() =>
    location.hash.startsWith('#/pay') || location.hash.startsWith('#/receipt') || hasSessionIdentity() ? 'open' : 'locked')
  const reducedMotion = () => matchMedia('(prefers-reduced-motion: reduce)').matches
  const reveal = useCallback(() => {
    setGate('revealing')
    setTimeout(() => setGate('open'), reducedMotion() ? 60 : 1050)
  }, [])
  const lockApp = () => { forgetIdentity(); setIdentity(null); setGate('locked'); window.scrollTo({top:0}) }
  useEffect(() => { restoreIdentity().then((i) => { if (i) setIdentity(i) }).catch(() => {}) }, [])

  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark)
  }, [dark])
  useEffect(() => {
    const onHash = () => { setTab(tabFromHash()); window.scrollTo({top:0,behavior:'instant' as ScrollBehavior}) }
    addEventListener('hashchange', onHash)
    return () => removeEventListener('hashchange', onHash)
  }, [])
  useEffect(() => {
    const labels: Record<Tab,string> = lang==='pcm'
      ? {getpaid:'Collect Money',views:'Wetin Dem See',checker:'Check Before Sign',learn:'Learn Am'}
      : {getpaid:'Get Paid',views:'Who Sees What',checker:'Before You Sign',learn:'Learn'}
    document.title = `${labels[tab]} · ShieldGuard`
    document.documentElement.lang = lang==='pcm' ? 'pcm' : 'en'
  }, [tab,lang])
  const navigate = (next: Tab) => {
    setTab(next)
    const route = TABS.find(t=>t.id===next)!.route
    history.replaceState(null,'',`#/${route}`)
    requestAnimationFrame(()=>window.scrollTo({top:0,behavior:'instant' as ScrollBehavior}))
  }

  const initSdkUi = useCallback(() => {
    setSdkState('loading'); setSdkError('')
    ensureSdk()
      .then(() => setSdkState('ready'))
      .catch((e) => { setSdkState('error'); setSdkError(e instanceof Error ? e.message : String(e)) })
  }, [])

  useEffect(() => {
    let live = true
    ensureSdk()
      .then(() => { if (live) setSdkState('ready') })
      .catch((e) => { if (live) { setSdkState('error'); setSdkError(e instanceof Error ? e.message : String(e)) } })
    return () => { live = false }
  }, [])

  return (
    <div className="min-h-svh">
      <div className={gate === 'open' ? 'sg-app' : 'sg-app is-behind-gate'} aria-hidden={gate !== 'open'} {...(gate !== 'open' ? { inert: true } as Record<string, unknown> : {})}>
      <header className="sg-header">
        <div className="mx-auto flex max-w-xl items-center justify-between px-4 py-3">
          <div className="flex items-center gap-2.5">
            <span className="sg-logo" aria-hidden="true"><Shield size={21} strokeWidth={2.4} /></span>
            <div>
              <h1 className="text-xl font-black tracking-tight">ShieldGuard</h1>
              <p className="sg-muted text-xs font-medium">{lang==='pcm'?'Private pay link · check before you sign':'Private pay links · check before you sign'}</p>
            </div>
          </div>
          <div className="flex gap-2">
            <button aria-label={lang==='pcm'?'Change to English':'Change to Pidgin'} onClick={() => setLang(lang === 'en' ? 'pcm' : 'en')} className="sg-pill-toggle">
              <Languages size={14} aria-hidden="true" /> {lang === 'en' ? 'Pidgin' : 'English'}
            </button>
            {gate === 'open' && identity && (hasEncryptedIdentity() || hasPasskeyIdentity()) && (
              <button onClick={lockApp} aria-label={lang==='pcm'?'Lock app':'Lock app'} className="sg-pill-toggle">
                <Lock size={14} aria-hidden="true" /> {lang==='pcm'?'Lock am':'Lock'}
              </button>
            )}
            <button onClick={() => setDark(!dark)} aria-label={lang==='pcm'?'Change light/dark':'Toggle theme'} className="sg-pill-toggle">
              {dark ? <Sun size={15} aria-hidden="true" /> : <Moon size={15} aria-hidden="true" />}
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-xl px-5 pb-44 pt-5">
        <div aria-live="polite">
          {sdkState === 'loading' && (
            <p className="sg-banner mb-5">
              <span className="flex items-center gap-2"><LoaderCircle size={17} className="animate-spin shrink-0" aria-hidden="true" /> {lang==='pcm'?'Dey load AnomaPay… address creation and checking go unlock when e ready.':'Loading AnomaPay… address creation and checking unlock when it is ready.'}</span>
            </p>
          )}
          {sdkState === 'error' && (
            <div className="sg-banner sg-banner-error mb-5">
              <p className="sg-h3">{lang==='pcm'?'AnomaPay no fit load.':'AnomaPay failed to load.'}</p>
              <p className="mt-1">{sdkError}</p>
              <button onClick={initSdkUi} className="btn-black btn-sm mt-3">{lang==='pcm'?'Try again':'Retry'}</button>
            </div>
          )}
        </div>
        {location.hash.startsWith('#/receipt')
          ? <ReceiptVerifier lang={lang} payload={decodeReceiptLink(location.href)} />
          : tab === 'getpaid' && <GetPaid lang={lang} identity={identity} setIdentity={setIdentity} />}
        {tab === 'views' && <Views lang={lang} />}
        {tab === 'checker' && <Checker lang={lang} initial={initialCheck} identity={identity} />}
        {tab === 'learn' && <Learn lang={lang} />}

        <div className="sg-note mt-8 text-xs leading-relaxed">
          <p>{lang==='pcm'
            ? 'Honest scope: real BSC mainnet shielded balance/send/withdraw through Heliax open backend/indexer; no testnet, start small. Indexer see discovery key, backend see transfer contents for proof; authority/encryption keys no leave device. Built for BNB Chain Privacy Hackathon — AnomaPay track.'
            : 'Honest scope: real BSC mainnet shielded balance/send/withdraw via Heliax open backend/indexer; no testnet, start small. The indexer sees your discovery key and the backend sees transfer contents to prove them; authority/encryption keys never leave this device. Built for the BNB Chain Privacy Hackathon — AnomaPay track.'}</p>
          <details className="sg-details mt-2"><summary>{lang==='pcm'?'Technical details':'Technical details'}</summary><p className="mt-1">Real <span className="mono">@anomaorg/anoma-app-sdk</span> keyring, Pay Address derivation, validation and decoding run locally in-browser.</p></details>
        </div>
      </main>

      <nav className="sg-bottomnav" aria-label={lang==='pcm'?'Main menu':'Main'}>
        <div className="sg-bottomnav-inner">
          {TABS.map((t) => (
            <button
              key={t.id}
              aria-current={tab === t.id ? 'page' : undefined}
              onClick={() => navigate(t.id)}

            >
              <t.icon size={19} strokeWidth={2.3} aria-hidden="true" />
              {t.label[lang]}
            </button>
          ))}
        </div>
      </nav>
      </div>
      {gate !== 'open' && (
        <LockOverlay lang={lang} phase={gate}
          onUnlocked={(i) => { setIdentity(i); reveal() }}
          onExplore={reveal} />
      )}
    </div>
  )
}
