<p align="center"><img src="public/logo.png" alt="ShieldGuard logo" width="140" /></p>

# ShieldGuard

**Get paid privately. Check before you sign.**
Private pay links + a before-you-sign guard for Nigerian freelancers, creators and
communities, built on AnomaPay's shielded payments for BNB Chain.

**Live app:** https://shieldguard-dun.vercel.app
**HackQuest:** https://www.hackquest.io/projects/ShieldGuard-815CqE

Built for the **BNB Chain Privacy Hackathon — AnomaPay track ("Onchain Privacy
Made Easy")**. LLM-assisted build, as the track explicitly welcomes.

**Proof it is real:** `npm run proof` runs the official AnomaPay SDK round-trip
(keyring → Pay Address → validate → decode → serialise). `npm test` runs 57
assertions across SDK, passkey derivation, guard engine, encrypted vault,
leak checker and settlement helpers. No mock balances, sends or confirmations anywhere.

## The problem

A public wallet address is an open book: clients, landlords and scammers can all
see your income, balance and full history. AnomaPay's shielded pool hides sender,
recipient and amount inside the pool — but a 184-character Pay Address means
nothing to a first-time user, and nobody checks an address before paying it.

## What ShieldGuard does

1. **Get Paid** — creates a real AnomaPay keyring in your browser with the
   official SDK (`@anomaorg/anoma-app-sdk`), shows your Pay Address, and builds a
   payment-request link + QR (amount, USDC/USDT on BNB Chain, memo). Share the
   link instead of your wallet address. **Shielded balance, send and withdraw
   run in-app on BSC mainnet** via Heliax's open backend/indexer, following the
   official example in [anoma-app-sdk PR #90](https://github.com/anoma/anoma-app-sdk/pull/90):
   indexer resources are decrypted locally, spent nullifiers filtered, fee
   estimated and shown before an explicit confirm, transfer signed on-device
   with the authority key, backend generates the proof and pays gas, status
   polled to completion with a BscScan link. Withdraw uses an `EvmAddress`
   receiver; wallet connect (BSC) fills the destination. Fund by sending a
   small amount from anomapay.app to your Pay Address — **there is no testnet,
   every transfer moves real tokens, start small**.
2. **Who Sees What** — side-by-side public-wallet vs shielded view of the same
   500 USDC freelance payment, plus a **leak checker**: paste any public BNB
   Chain address and see its BNB/USDC/USDT balances and transaction count from
   a public RPC (source + timestamp shown; failures reported, never invented).
3. **Before You Sign** — paste a Pay Address or payment link; ShieldGuard
   validates it with the SDK's CRC32 integrity check, decodes the four keys inside,
   and explains in plain English or Nigerian Pidgin what paying it means. A
   pattern engine scans the memo and any pasted message for drainer scripts
   (seed-phrase asks, "verify wallet", urgency, impersonation, guaranteed
   returns, airdrop bait, off-platform pushes, suspicious links) and checks
   amount/memo against what you agreed. Payment links land here first.
4. **Receipts** — selective disclosure for landlords, banks and clients.
   Completed shielded sends/withdrawals record locally (received payments can
   be recorded manually, labelled self-recorded); share a receipt link/QR
   showing the exact amount, or only "at least X" with the real amount hidden
   behind a SHA-256 commit–reveal hash. Verifier view needs no wallet and
   catches any edit to disclosed fields. Honest limit: receipts are
   self-issued and tamper-evident, not chain proof by themselves — trust them
   alongside the included BscScan tx hash when present.
5. **Learn** — privacy explained with zero jargon, English/Pidgin toggle.

Mobile-first, light/dark, simple view by default.

## Honest scope — what is real, what is pending

**Real, running the published SDK in your browser:** WASM init, keyring
creation, Pay Address derivation/validation/decoding, passkey derivation,
**shielded balance** (indexer `/tags` + local decryption + nullifier filter),
**shielded send** to a Pay Address and **withdraw** to a BSC wallet
(`ParametersDraftResolver` + `PayloadBuilder` authorization, fee estimation
with re-estimation until stable, backend submission + status polling), BSC
mainnet USDC/USDT only, decimals read from backend configuration (18 on BSC).
Production BSC protocol adapter `0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b`
per [pa-evm deployments.json](https://github.com/anoma/pa-evm/blob/main/crates/bindings/deployments.json).
Verified by `npm run proof` and `npm test` (68 assertions).

**No credentials needed** (confirmed by Heliax in the BNB Hack Telegram,
25 Dec 2026): backend `pay.v2.prod.heliax.app` and indexer
`galileo.v2.prod.heliax.app` are open, no API key. Honest limits: no testnet;
services have no uptime/compatibility guarantee, may rate-limit, and may
answer `451` in some regions (the build VM's region gets 451, so live
mainnet settlement still needs a small-amount test by the user in Nigeria);
transfers to your own Pay Address are unsupported; fee is paid in the sent
token on top of the amount. Privacy: the indexer receives the private
discovery key (can tell which notes are yours, cannot read/spend them) only
when you tap "Show my shielded balance"; the backend sees transfer contents
to generate proofs but cannot change a signed transfer; authority/encryption
keys never leave the device. ShieldGuard never fakes a balance, a send, or a
confirmation.

**Identity storage, three tiers:**
- *Session* — keyring in `sessionStorage`, forgotten when the tab closes.
- *Password backup* — keyring JSON encrypted with PBKDF2-SHA256 (310k
  iterations) + AES-GCM-256; only ciphertext in `localStorage`. Lose the
  password, lose the backup; no recovery exists.
- *Passkey* — WebAuthn PRF output deterministically derives the keyring via
  the SDK; only the public credential ID is stored. Needs a secure context
  (https/localhost) and a PRF-capable authenticator/browser; feature-detected
  with honest errors. Derivation is unit-tested with a fake PRF credential;
  the live authenticator ceremony still needs a real device + deployed origin
  to verify end-to-end.

**Leak checker honesty:** balances come from public BSC RPC endpoints with
source + timestamp labelled; if every endpoint fails the UI says so and shows
nothing. (From the build VM all three endpoints timed out on 25 Dec 2026;
mocked-RPC tests pass, live reachability from a user browser is to be
confirmed at preview deploy.)

## Run it

```bash
npm install
npm run dev      # Vite dev server
npm run proof    # SDK round-trip proof (Node, with fetch shim — see script)
npm test         # 68 assertions (SDK, passkey, guard, vault, leak, settlement, receipts)
npm run build    # typecheck + production build
npm run preview  # serve the production build
```

Node ≥ 22. Vite config excludes `@anomaorg/arm-bindings` from dev pre-bundling,
as the SDK README requires (it locates its `.wasm` via `import.meta.url`).

## Judging criteria mapping (AnomaPay track)

- **AnomaPay integration/use** — real SDK keyring/address layer plus in-app
  shielded balance/send/withdraw on BSC mainnet via the open backend/indexer
  (PR #90 flow), not a mock.
- **Real user value** — income privacy for freelancers/creators/communities who
  are targets precisely because their balances are public.
- **Ease of use** — pay links + QR instead of raw addresses, checker-first link
  landing, Pidgin explanations, no sign-up or wallet connection to start.
- **Quality of result** — tested SDK layer, honest scope labelling, mobile-first
  UI with light/dark.

## Roadmap

- Small-amount mainnet settlement test by Emmanuel (fund → balance → send → withdraw)
- Preview deploy + phone check (visual verification, live passkey ceremony,
  live RPC reachability from a real browser)
- Arbitrum port with Solidity pay-link registry + USDG (Feb 2027 buildathon)
