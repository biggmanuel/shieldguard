// Before-You-Sign pattern engine: social-engineering / drainer signals in a
// payment request's memo and surrounding text. Pure functions, unit-tested.
// Patterns informed by common crypto scam scripts (urgency, impersonation,
// "verify wallet", seed-phrase asks, guaranteed returns, off-platform moves).

export type Severity = 'warn' | 'danger'

export interface Finding {
  id: string
  severity: Severity
  matched: string
  titleEn: string
  titlePcm: string
  explainEn: string
  explainPcm: string
}

interface Pattern {
  id: string
  severity: Severity
  re: RegExp
  titleEn: string
  titlePcm: string
  explainEn: string
  explainPcm: string
}

const PATTERNS: Pattern[] = [
  {
    id: 'seed-phrase-ask',
    severity: 'danger',
    re: /\b(seed phrase|recovery phrase|mnemonic|private key|secret key|12 words|24 words)\b/i,
    titleEn: 'Asks for seed phrase / private key',
    titlePcm: 'E dey ask for seed phrase / private key',
    explainEn: 'No legitimate payment ever needs your seed phrase or private key. Anyone asking is trying to empty your wallet. Stop and do not reply with it.',
    explainPcm: 'No real payment need your seed phrase or private key. Anybody wey ask wan empty your wallet. Stop, no reply am with am.',
  },
  {
    id: 'verify-wallet',
    severity: 'danger',
    re: /\b(verify (your )?wallet|validate (your )?wallet|connect (your )?wallet to (verify|claim|unlock|activate)|wallet verification|sync (your )?wallet)\b/i,
    titleEn: '"Verify your wallet" drainer script',
    titlePcm: '"Verify your wallet" na drainer script',
    explainEn: 'Fake "verify/validate/sync wallet" pages ask you to sign a transaction that gives the scammer permission to drain your tokens. Real support never asks for this.',
    explainPcm: 'Fake "verify/validate/sync wallet" page go make you sign transaction wey give scammer permission to drain your token. Real support no dey ask this kind thing.',
  },
  {
    id: 'urgency',
    severity: 'warn',
    re: /\b(urgent(ly)?|immediately|right now|act now|hurry|expires? (in|soon)|last chance|within \d+ (minutes|hours)|before it'?s too late)\b/i,
    titleEn: 'Urgency pressure',
    titlePcm: 'Dem dey rush you',
    explainEn: 'Scammers rush you so you do not check. A real payment can wait five minutes while you confirm through a channel you already trust.',
    explainPcm: 'Scammer dey rush you make you no check. Real payment fit wait five minutes make you confirm through channel wey you already trust.',
  },
  {
    id: 'account-threat',
    severity: 'danger',
    re: /\b(account (will be|is being) (closed|suspended|frozen|locked)|suspend(ed)? your account|final warning|legal action)\b/i,
    titleEn: 'Account-closure threat',
    titlePcm: 'Threat say dem go close your account',
    explainEn: 'Threats that your account will be closed/frozen unless you pay or sign now are a classic impersonation script.',
    explainPcm: 'Threat say dem go close or freeze your account if you no pay or sign now na classic impersonation script.',
  },
  {
    id: 'impersonation',
    severity: 'warn',
    re: /\b(official support|customer support|support team|admin team|help ?desk|we are (from|the) (binance|metamask|trust ?wallet|anoma|bnb)|security team)\b/i,
    titleEn: 'Claims to be official support/admin',
    titlePcm: 'E claim say na official support/admin',
    explainEn: 'Anyone can write "official support". Real teams do not DM you payment requests or ask you to sign things. Go to the official app/site yourself instead of following their link.',
    explainPcm: 'Anybody fit write "official support". Real team no dey DM you payment request or tell you make you sign. Enter the official app/site by yourself, no follow their link.',
  },
  {
    id: 'guaranteed-returns',
    severity: 'danger',
    re: /\b(double your|guaranteed (profit|return)|100% profit|risk[- ]free|send \d+ (get|receive) \d+|investment opportunity)\b/i,
    titleEn: 'Guaranteed / doubled returns',
    titlePcm: 'Guaranteed profit / double your money',
    explainEn: '"Send X, get 2X" and guaranteed-profit offers are always scams. There is no exception.',
    explainPcm: '"Send X, collect 2X" and guaranteed-profit offer na scam always. No exception dey.',
  },
  {
    id: 'airdrop-claim',
    severity: 'warn',
    re: /\b(claim (your )?(airdrop|reward|bonus|prize)|free (usdt|usdc|bnb|tokens?)|you (have )?won|giveaway)\b/i,
    titleEn: 'Free money / airdrop claim',
    titlePcm: 'Free money / airdrop claim',
    explainEn: 'Unexpected "free" tokens or prizes usually lead to a drainer signature. If you did not enter or earn it, treat it as bait.',
    explainPcm: 'Unexpected "free" token or prize usually dey lead to drainer signature. If you no enter or earn am, treat am as bait.',
  },
  {
    id: 'off-platform',
    severity: 'warn',
    re: /\b(message me on (whatsapp|telegram)|dm me|move to (whatsapp|telegram)|chat (me )?privately)\b/i,
    titleEn: 'Pushes you off-platform',
    titlePcm: 'E wan carry you comot for platform',
    explainEn: 'Moving the conversation to WhatsApp/Telegram DMs removes witnesses and platform protection. Keep payment talk where it started.',
    explainPcm: 'To carry talk go WhatsApp/Telegram DM remove witness and platform protection. Keep payment talk where e start.',
  },
  {
    id: 'suspicious-link',
    severity: 'danger',
    re: /https?:\/\/[^\s]*(verify|claim|airdrop|bonus|support|secure|wallet)[^\s]*/i,
    titleEn: 'Suspicious link in the text',
    titlePcm: 'Suspicious link inside the text',
    explainEn: 'A link with words like verify/claim/support in it is a common drainer-page pattern. Do not open it; go to the official site yourself.',
    explainPcm: 'Link wey get verify/claim/support inside na common drainer-page pattern. No open am; enter official site by yourself.',
  },
]

/** Scan free text (memo, message) for social-engineering patterns. */
export function scanText(text: string): Finding[] {
  if (!text) return []
  const findings: Finding[] = []
  for (const p of PATTERNS) {
    const m = text.match(p.re)
    if (m) {
      findings.push({
        id: p.id, severity: p.severity, matched: m[0],
        titleEn: p.titleEn, titlePcm: p.titlePcm,
        explainEn: p.explainEn, explainPcm: p.explainPcm,
      })
    }
  }
  return findings
}

export interface RequestCheck {
  amount?: string
  memo?: string
  expectedAmount?: string
  expectedMemo?: string
}

/** Amount sanity + mismatch checks between what was agreed and what the link asks. */
export function checkRequest(req: RequestCheck): Finding[] {
  const findings: Finding[] = []
  const amount = req.amount !== undefined ? Number(req.amount) : NaN

  if (req.amount !== undefined && (!Number.isFinite(amount) || amount <= 0)) {
    findings.push({
      id: 'bad-amount', severity: 'danger', matched: req.amount,
      titleEn: 'Amount is zero or invalid', titlePcm: 'Amount na zero or e no correct',
      explainEn: 'A payment request with a zero or unreadable amount is broken or tampered with. Ask for a fresh link.',
      explainPcm: 'Payment request wey amount na zero or wey no readable don spoil or dem don tamper am. Ask for fresh link.',
    })
  } else if (Number.isFinite(amount) && amount > 10000) {
    findings.push({
      id: 'large-amount', severity: 'warn', matched: req.amount!,
      titleEn: 'Unusually large amount', titlePcm: 'Amount big well-well',
      explainEn: 'This is over 10,000. Confirm the figure with the receiver out-of-band before paying — one extra zero is a common and expensive mistake.',
      explainPcm: 'This one pass 10,000. Confirm the figure with receiver through another channel before you pay — one extra zero na common and costly mistake.',
    })
  }

  if (req.expectedAmount && req.amount && Number(req.expectedAmount) !== amount) {
    findings.push({
      id: 'amount-mismatch', severity: 'danger',
      matched: `agreed ${req.expectedAmount}, link asks ${req.amount}`,
      titleEn: 'Amount does not match what was agreed', titlePcm: 'Amount no match wetin una agree',
      explainEn: `You agreed ${req.expectedAmount} but this link asks ${req.amount}. Links can be edited after they are sent — do not pay until the receiver explains the difference.`,
      explainPcm: `Una agree ${req.expectedAmount} but this link dey ask ${req.amount}. Link fit change after dem send am — no pay until receiver explain the difference.`,
    })
  }

  if (req.expectedMemo && req.memo &&
      req.expectedMemo.trim().toLowerCase() !== req.memo.trim().toLowerCase()) {
    findings.push({
      id: 'memo-mismatch', severity: 'warn',
      matched: `agreed “${req.expectedMemo}”, link says “${req.memo}”`,
      titleEn: 'Memo does not match what was agreed', titlePcm: 'Memo no match wetin una agree',
      explainEn: 'The memo is different from what you expected. It may be innocent, but combined with any other warning it means: confirm before paying.',
      explainPcm: 'The memo different from wetin you expect. E fit be innocent, but if other warning join am, confirm before you pay.',
    })
  }

  return findings
}
