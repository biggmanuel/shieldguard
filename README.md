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
(keyring → Pay Address → validate → decode → serialise). `npm test` runs 48
assertions across SDK, passkey derivation, guard engine, encrypted vault and
leak checker. No mock balances, sends or confirmations anywhere.

## The problem

A public wallet address is an open book: clients, landlords and scammers can all
see your income, balance and full history. AnomaPay's shielded pool hides sender,
recipient and amount inside the pool — but a 184-character Pay Address means
nothing to a first-time user, and nobody checks an address before paying it.

## What ShieldGuard does

1. **Get Paid** — creates a real AnomaPay keyring in your browser with the
   official SDK (`@anomaorg/anoma-app-sdk`), shows your Pay Address, and builds a
   payment-request link + QR (amount, USDC/USDT on BNB Chain, memo). Share the
   link instead of your wallet address.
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
4. **Learn** — privacy explained with zero jargon, English/Pidgin toggle.

Mobile-first, light/dark, simple view by default.

## Honest scope — what is real, what is pending

**Real, running the published SDK in your browser:** WASM init (`initSdk`),
keyring creation (`createUserKeyring`), Pay Address derivation
(`getPayAddressFromKeyring`), validation (`isValidPayAddress`), decoding
(`decodePayAddress`), keyring serialisation round-trip, and passkey keyring
derivation (`createUserKeyringFromPasskey`). Verified by `npm run proof` and
`npm test` (48 assertions: SDK, passkey derivation, guard engine, vault,
leak checker).

**Pending credentials:** shielded settlement (deposit/send/withdraw) needs
AnomaPay backend/indexer access issued by Heliax. Until builder access is
granted, paying completes in the AnomaPay app via handoff. ShieldGuard never
fakes a balance, a send, or a confirmation.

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
npm test         # 48 assertions (SDK, passkey, guard, vault, leak)
npm run build    # typecheck + production build
npm run preview  # serve the production build
```

Node ≥ 22. Vite config excludes `@anomaorg/arm-bindings` from dev pre-bundling,
as the SDK README requires (it locates its `.wasm` via `import.meta.url`).

## Judging criteria mapping (AnomaPay track)

- **AnomaPay integration/use** — real SDK keyring/address layer in production
  code paths, not a mock; settlement handoff is explicit pending Heliax access.
- **Real user value** — income privacy for freelancers/creators/communities who
  are targets precisely because their balances are public.
- **Ease of use** — pay links + QR instead of raw addresses, checker-first link
  landing, Pidgin explanations, no sign-up or wallet connection to start.
- **Quality of result** — tested SDK layer, honest scope labelling, mobile-first
  UI with light/dark.

## Roadmap

- Heliax backend credentials → in-app shielded send/receive
- Preview deploy + phone check (visual verification, live passkey ceremony,
  live RPC reachability from a real browser)
- Arbitrum port with Solidity pay-link registry + USDG (Feb 2027 buildathon)
