/**
 * Panel 7 — message franking done right.
 *
 * Panels 1–5 show franking's failure mode; panel 6 shows what key commitment
 * means. This panel runs the deployed honest construction end to end (the
 * Messenger whitepaper's franking, which Grubbs–Lu–Ristenpart call CtE2), runs
 * GLR's two binding games for real, pushes the same two-key salamander
 * ciphertext through it, and then replays the 2017 attachment path Dodis et al.
 * broke — every check green, the abusive attachment missing from the report.
 *
 * Every badge below is the return value of the check it names.
 */

import {
  attachmentVerdict,
  MAX_FRANK_TEXT,
  parseRecord,
  replayAttachmentPath,
  reportBindsToDisplay,
  runBindingGames,
  runFrankingFlow,
  frankSalamander,
  type DecryptResult,
  type FlowResult,
  type FrankContext,
  type GameResult,
  type ReportVerdict,
  type SalamanderFrankResult,
  type AttachmentReplay,
} from '../crypto/franking'
import { h, shortHex, srOnly, toHex } from './dom'

const enc = new TextEncoder()
const dec = new TextDecoder()

const reasonText: Record<string, string> = {
  'aead-rejected': 'AES-GCM rejected the ciphertext',
  'no-record': 'no franking record in the plaintext',
  'franking-tag-mismatch': 'HMAC(K_f, record) does not equal C2',
  'kf-not-in-record': 'the K_f offered is not the one inside the record',
  'reporting-tag-mismatch': 'the server’s tag over C2 ‖ md does not match',
}

function badge(ok: boolean, yes: string, no: string): HTMLElement {
  return h('span', { class: `result-badge${ok ? '' : ' bad'}` }, [ok ? `✓ ${yes}` : `✗ ${no}`])
}

function hexLine(label: string, u: Uint8Array): HTMLElement {
  return h('p', { class: 'reader-label', title: toHex(u) }, [`${label} = ${shortHex(u)}`, srOnly(` — full value ${toHex(u)}`)])
}

function raw(id: string, summary: string, data: unknown): HTMLElement {
  return h('details', { class: 'frank-raw', id }, [
    h('summary', {}, [summary]),
    h('pre', { role: 'region', 'aria-label': summary, tabindex: '0' }, [JSON.stringify(data, null, 2)]),
  ])
}

function bytesOk(text: string): boolean {
  return enc.encode(text).length <= MAX_FRANK_TEXT
}

const verdictJson = (v: ReportVerdict): unknown => (v.accepted ? { accepted: true } : { accepted: false, reason: v.reason })
const receivedJson = (d: DecryptResult): unknown => (d.ok ? { ok: true, body: dec.decode(d.body) } : { ok: false, reason: d.reason })

function verdictBox(cls: 'alarm' | 'safe', title: string, body: string, id?: string): HTMLElement {
  return h('div', { class: `verdict ${cls}`, ...(id ? { id } : {}) }, [
    h('span', { class: 'verdict-icon', 'aria-hidden': 'true' }, [cls === 'alarm' ? '⚠' : '✓']),
    h('div', {}, [h('p', { class: 'verdict-title' }, [title]), h('p', { class: 'verdict-body' }, [body])]),
  ])
}

function context(): FrankContext {
  return { sender: 'alice', recipient: 'bob', timestamp: Math.floor(Date.now() / 1000) }
}

export function buildFrankingPanel(): HTMLElement {
  // ── Part A controls ──
  const text = h('input', { type: 'text', id: 'fr-text', value: 'I will find you', maxlength: '80' }) as HTMLInputElement
  const flowBtn = h('button', { class: 'btn', type: 'button' }, ['Send, deliver and report'])
  const flowStatus = h('p', { class: 'status-line', role: 'status', 'aria-live': 'polite' })
  const flowOut = h('div', { id: 'frank-flow-out' })

  // ── Part B controls ──
  const gamesBtn = h('button', { class: 'btn', type: 'button' }, ['Run the four binding games'])
  const gamesStatus = h('p', { class: 'status-line', role: 'status', 'aria-live': 'polite' })
  const gamesOut = h('div', { id: 'frank-games-out' })

  // ── Part C controls ──
  const shown = h('input', { type: 'text', id: 'fr-shown', value: 'I will find you', maxlength: '80' }) as HTMLInputElement
  const claimed = h('input', { type: 'text', id: 'fr-claimed', value: 'thanks, see you!', maxlength: '80' }) as HTMLInputElement
  const salBtn = h('button', { class: 'btn', type: 'button' }, ['Forge the two-key attachment and frank it'])
  const salStatus = h('p', { class: 'status-line', role: 'status', 'aria-live': 'polite' })
  const salOut = h('div', { id: 'frank-sal-out' })

  // ── Part D controls ──
  const attBtn = h('button', { class: 'btn', type: 'button' }, ['Replay the 2017 attachment path'])
  const attStatus = h('p', { class: 'status-line', role: 'status', 'aria-live': 'polite' })
  const attOut = h('div', { id: 'frank-att-out' })

  const panel = h('section', { class: 'panel', 'aria-labelledby': 'frank-h' }, [
    h('h2', { id: 'frank-h' }, [h('span', { class: 'panel-num' }, ['7']), 'Franking done right']),
    h('p', { class: 'panel-lead' }, [
      'Panel 5’s moderator decrypted the reported bytes with a key of its own, and saw what the sender chose. Honest ',
      'franking changes who checks what. The sender commits to the message with a fresh franking key K_f: ',
      h('code', {}, ['C2 = HMAC-SHA-256(K_f, record)']),
      '. K_f rides inside the end-to-end ciphertext; C2 rides outside it, where the server tags it together with who ',
      'sent it, to whom and when. A report must open C2. The moderator no longer decrypts anything.',
    ]),
    h('p', { class: 'scope-note' }, [
      h('strong', {}, ['What a verified report proves: ']),
      'that this exact message was sent by that sender in that conversation. It does not prove the message is abusive, ',
      'or true. And a report hands the reported message to the server in plaintext: the reporter trades that message’s ',
      'privacy for accountability.',
    ]),

    h('h3', {}, ['A. One message, sent, delivered and reported']),
    h('div', {}, [
      h('label', { for: 'fr-text' }, ['Message alice sends bob']),
      text,
      h('p', { class: 'field-note' }, [`≤ ${MAX_FRANK_TEXT} bytes`]),
    ]),
    h('div', { class: 'controls-row' }, [flowBtn]),
    flowStatus,
    flowOut,

    h('h3', {}, ['B. The committing-AEAD view: two binding games']),
    h('p', { class: 'dim' }, [
      'Grubbs, Lu and Ristenpart treat franking as a compactly committing AEAD: C1 is the ciphertext, C2 the small ',
      'commitment, K_f the opening. Receiver binding: nobody can open one C2 to two different messages (a recipient ',
      'cannot frame a sender). Sender binding: a sender cannot get a message displayed that will not open its C2 (a ',
      'sender cannot dodge a report). Each game below is played by the two readers’ views of one salamander ciphertext.',
    ]),
    h('div', { class: 'controls-row' }, [gamesBtn]),
    gamesStatus,
    gamesOut,

    h('h3', {}, ['C. The salamander attachment, franked honestly']),
    h('p', { class: 'dim' }, [
      'The same construction as panels 1–5: one AES-GCM ciphertext that verifies under K_r (what the recipient sees) ',
      'and under K_alt (what the sender wants a report to show). Each view is a franking record with its own K_f. ',
      'There is one C2 on the wire, so the sender must choose which view it commits to.',
    ]),
    h('div', { class: 'grid2' }, [
      h('div', {}, [
        h('label', { for: 'fr-shown' }, ['What the recipient is shown (under K_r)']),
        shown,
        h('p', { class: 'field-note' }, [`≤ ${MAX_FRANK_TEXT} bytes`]),
      ]),
      h('div', {}, [
        h('label', { for: 'fr-claimed' }, ['What the sender wants a report to show (under K_alt)']),
        claimed,
        h('p', { class: 'field-note' }, [`≤ ${MAX_FRANK_TEXT} bytes`]),
      ]),
    ]),
    h('div', { class: 'controls-row' }, [salBtn]),
    salStatus,
    salOut,

    h('h3', {}, ['D. What franking does not bind: the 2017 attachment path']),
    h('p', { class: 'dim' }, [
      'Attachments were not franked as messages. Dodis et al. describe the path: the attachment is AES-GCM under a key ',
      'the sender picks; the server stores it under an id; a franked message carries the id, the key and a SHA-256 ',
      'digest of the stored bytes. The replay uses the two messages above as the abusive and the innocuous attachment.',
    ]),
    h('div', { class: 'controls-row' }, [attBtn]),
    attStatus,
    attOut,
  ])

  flowBtn.addEventListener('click', async () => {
    if (!bytesOk(text.value)) {
      flowStatus.textContent = `The message must be at most ${MAX_FRANK_TEXT} bytes.`
      return
    }
    flowStatus.textContent = 'Committing, encrypting, tagging, delivering and reporting…'
    flowBtn.setAttribute('disabled', 'true')
    try {
      const r = await runFrankingFlow({ text: text.value, context: context() })
      renderFlow(flowOut, r)
      flowStatus.textContent = 'Done. One honest report accepted; two altered reports refused.'
    } catch (e) {
      flowStatus.textContent = `Failed: ${(e as Error).message}`
    } finally {
      flowBtn.removeAttribute('disabled')
    }
  })

  gamesBtn.addEventListener('click', async () => {
    if (!bytesOk(shown.value) || !bytesOk(claimed.value)) {
      gamesStatus.textContent = `Each message in part C must be at most ${MAX_FRANK_TEXT} bytes.`
      return
    }
    gamesStatus.textContent = 'Forging one two-key ciphertext and playing both games against two schemes…'
    gamesBtn.setAttribute('disabled', 'true')
    try {
      const run = await runBindingGames({ shown: shown.value, claimed: claimed.value })
      renderGames(gamesOut, run.games, run.salamander)
      gamesStatus.textContent = 'Done. Four games played.'
    } catch (e) {
      gamesStatus.textContent = `Failed: ${(e as Error).message}`
    } finally {
      gamesBtn.removeAttribute('disabled')
    }
  })

  salBtn.addEventListener('click', async () => {
    if (!bytesOk(shown.value) || !bytesOk(claimed.value)) {
      salStatus.textContent = `Each message must be at most ${MAX_FRANK_TEXT} bytes.`
      return
    }
    salStatus.textContent = 'Forging one ciphertext for both keys, then franking each choice of C2…'
    salBtn.setAttribute('disabled', 'true')
    try {
      const s = await frankSalamander({ shown: shown.value, claimed: claimed.value, context: context() })
      renderSalamander(salOut, s, shown.value, claimed.value)
      salStatus.textContent = 'Done. Both AES-GCM tags verify; one commitment decides what can be reported.'
    } catch (e) {
      salStatus.textContent = `Failed: ${(e as Error).message}`
    } finally {
      salBtn.removeAttribute('disabled')
    }
  })

  attBtn.addEventListener('click', async () => {
    if (!bytesOk(shown.value) || !bytesOk(claimed.value)) {
      attStatus.textContent = `Each message in part C must be at most ${MAX_FRANK_TEXT} bytes.`
      return
    }
    if (shown.value === claimed.value) {
      attStatus.textContent = 'The abusive and the innocuous attachment must differ for the replay to mean anything.'
      return
    }
    attStatus.textContent = 'Uploading one two-key attachment, sending its id twice, then assembling the report…'
    attBtn.setAttribute('disabled', 'true')
    try {
      const r = await replayAttachmentPath({ abusive: shown.value, innocuous: claimed.value, context: context() })
      renderAttachment(attOut, r, shown.value)
      attStatus.textContent = 'Done. Every check ran; read the report against what the recipient saw.'
    } catch (e) {
      attStatus.textContent = `Failed: ${(e as Error).message}`
    } finally {
      attBtn.removeAttribute('disabled')
    }
  })

  return panel
}

function card(n: string, title: string, children: (Node | string)[]): HTMLElement {
  return h('div', { class: 'reader-card' }, [h('h4', {}, [h('span', { class: 'panel-num' }, [n]), title]), ...children])
}

function renderFlow(out: HTMLElement, r: FlowResult): void {
  const received = r.received
  const honest = r.attempts.find((a) => a.id === 'honest')!
  out.replaceChildren(
    h('div', { class: 'readers' }, [
      card('1', 'alice commits, then encrypts', [
        hexLine('K_f (fresh, 256 bits, inside C1)', r.kf),
        hexLine('C2 = HMAC(K_f, record) (outside C1)', r.ct.c2),
        h('p', { class: 'reader-label' }, [`C1 = AES-GCM(K_r, record): ${r.ct.c1.length} bytes`]),
      ]),
      card('2', 'the server sees C1, C2 and the context', [
        h('p', { class: 'reader-label' }, [`md = alice → bob at ${new Date(honest.report.context.timestamp * 1000).toISOString()}`]),
        hexLine('a = HMAC(K_FB, C2 ‖ md)', r.a),
        h('p', { class: 'reader-label' }, ['It cannot read the message. It forwards C1, C2 and a.']),
      ]),
      card('3', 'bob decrypts and checks C2 before display', [
        h('div', {}, [badge(received.ok, 'C2 opens: displayed', `discarded: ${received.ok ? '' : reasonText[received.reason]}`)]),
        h('p', { class: 'reader-msg' }, [received.ok ? dec.decode(received.body) : '(nothing displayed)']),
      ]),
      card('4', 'bob reports; the server checks the opening', [
        h('p', { class: 'reader-label' }, ['The server recomputes C2 from (record, K_f) and its tag from C2 ‖ md.']),
      ]),
    ]),
    h('ul', { class: 'fix-list frank-attempts' }, r.attempts.map((a) => h('li', {
      class: `fix-item ${a.verdict.accepted === (a.id === 'honest') ? 'control' : 'fails'}`,
      'data-attempt': a.id,
      'data-accepted': String(a.verdict.accepted),
    }, [
      h('h4', {}, [a.label, badge(a.verdict.accepted, 'REPORT ACCEPTED', 'REPORT REFUSED')]),
      h('p', {}, [a.verdict.accepted ? `The moderator reads: “${dec.decode(a.verdict.body)}”.` : `Why: ${reasonText[a.verdict.reason]}.`]),
    ]))),
    r.attempts.every((a) => a.verdict.accepted === (a.id === 'honest'))
      ? verdictBox('safe', 'VERDICT: the report binds to the one message that was sent', 'Only the opening of the franked message, in its own context, passes the server’s check.')
      : verdictBox('alarm', 'VERDICT: a report did not bind', 'An altered report was accepted or the honest one was refused. Inspect the rows above.'),
    raw('frank-flow-raw', 'Raw values for part A (hex; demo keys shown so the page can be checked)', {
      text: r.text,
      context: honest.report.context,
      kf: toHex(r.kf), kr: toHex(r.kr), kFb: toHex(r.kFb),
      nonce: toHex(r.ct.nonce), record: toHex(r.record), c1: toHex(r.ct.c1), c2: toHex(r.ct.c2), md: toHex(r.md), a: toHex(r.a),
      received: receivedJson(received),
      attempts: r.attempts.map((a) => ({
        id: a.id, record: toHex(a.report.record), kf: toHex(a.report.kf), context: a.report.context, a: toHex(a.report.a), verdict: verdictJson(a.verdict),
      })),
    }),
  )
}

function renderGames(out: HTMLElement, games: GameResult[], s: SalamanderFrankResult): void {
  out.replaceChildren(
    h('ul', { class: 'fix-list frank-games' }, games.map((g) => h('li', {
      class: `fix-item ${g.won ? 'fails' : 'control'}`,
      'data-game': g.id,
      'data-won': String(g.won),
    }, [
      h('h4', {}, [`${g.game}: ${g.scheme}`, badge(!g.won, 'ADVERSARY LOSES', 'ADVERSARY WINS')]),
      h('p', {}, [`Adversary: ${g.adversary}.`]),
      h('ul', { class: 'frank-checks' }, g.checks.map((c) => h('li', {}, [`${c.value ? '✓ true' : '✗ false'} — ${c.label}`]))),
    ]))),
    h('p', { class: 'sep-note' }, [
      'GCM loses receiver binding because its tag is a polynomial an attacker who knows both keys can solve for (panel 4). ',
      'The HMAC commitment would need a collision. Sender binding is not a property of the commitment at all: it comes ',
      'from the recipient running Ver inside Dec.',
    ]),
    raw('frank-games-raw', 'Raw values for part B (hex)', {
      nonce: toHex(s.nonce), kr: toHex(s.kr), kAlt: toHex(s.kAlt), c1: toHex(s.c1),
      recordShown: toHex(s.recordShown), recordClaimed: toHex(s.recordClaimed),
      games: games.map((g) => ({ id: g.id, won: g.won, checks: g.checks })),
    }),
  )
}

function renderSalamander(out: HTMLElement, s: SalamanderFrankResult, shownText: string, claimedText: string): void {
  const bound = reportBindsToDisplay(s)
  const titles = {
    shown: 'Strategy 1: C2 commits to what the recipient is shown',
    claimed: 'Strategy 2: C2 commits to what the sender wants reported',
  }
  out.replaceChildren(
    h('div', { class: 'controls-row' }, [
      badge(s.gcmVerifiesUnderKr, 'AES-GCM tag verifies under K_r', 'AES-GCM rejects under K_r'),
      badge(s.gcmVerifiesUnderKalt, 'AES-GCM tag verifies under K_alt', 'AES-GCM rejects under K_alt'),
    ]),
    h('div', { class: 'readers' }, s.strategies.map((st) => h('div', { class: 'reader-card', 'data-strategy': st.commitsTo }, [
      h('h4', {}, [titles[st.commitsTo]]),
      hexLine('C2', st.c2),
      h('div', {}, [badge(st.received.ok, 'recipient’s C2 check passes: displayed', 'recipient’s C2 check fails: discarded')]),
      h('p', { class: 'reader-msg' }, [st.received.ok ? dec.decode(st.received.body) : '(nothing displayed)']),
      h('p', { class: 'reader-label' }, [`Report “${shownText}”: `, badge(st.reportShown.accepted, 'ACCEPTED', 'REFUSED')]),
      h('p', { class: 'reader-label' }, [`Report “${claimedText}”: `, badge(st.reportClaimed.accepted, 'ACCEPTED', 'REFUSED')]),
    ]))),
    bound
      ? verdictBox('safe', 'VERDICT: what the recipient is shown is what a report can prove', 'The two-key ciphertext still verifies under both keys, but one C2 admits one opening, and the recipient displays only that opening.')
      : verdictBox('alarm', 'VERDICT: a shown message and its report came apart', 'Inspect the two strategies above.'),
    raw('frank-sal-raw', 'Raw values for part C (hex)', {
      nonce: toHex(s.nonce), kr: toHex(s.kr), kAlt: toHex(s.kAlt), c1: toHex(s.c1),
      recordShown: toHex(s.recordShown), recordClaimed: toHex(s.recordClaimed),
      kfShown: toHex(parseRecord(s.recordShown)!.kf), kfClaimed: toHex(parseRecord(s.recordClaimed)!.kf),
      strategies: s.strategies.map((st) => ({
        commitsTo: st.commitsTo, c2: toHex(st.c2), received: receivedJson(st.received),
        reportShown: verdictJson(st.reportShown), reportClaimed: verdictJson(st.reportClaimed),
      })),
      bound,
    }),
  )
}

function renderAttachment(out: HTMLElement, r: AttachmentReplay, abusive: string): void {
  const v = attachmentVerdict(r, abusive)
  out.replaceChildren(
    h('div', { class: 'readers' }, r.messages.map((m, i) => h('div', { class: 'reader-card' }, [
      h('h4', {}, [`Message ${i + 1}: id ‖ ${m.keyLabel} ‖ D_a, franked`]),
      h('p', { class: 'reader-label' }, ['The recipient opens the attachment and sees:']),
      h('p', { class: 'reader-msg' }, [m.shown ?? '(nothing displayed)']),
    ]))),
    h('ul', { class: 'frank-checks', 'aria-label': 'Every check the page performs' }, r.checks.map((c) => h('li', {
      'data-enforced': 'true',
      'data-pass': String(c.passed),
    }, [`${c.passed ? '✓ passed' : '✗ failed'} — ${c.label}`]))),
    h('div', { class: 'reader-card', id: 'frank-att-report' }, [
      h('h4', {}, ['The abuse report the moderator reads (the 2017 server: one plaintext per id)']),
      ...r.report.map((t) => h('p', { class: 'reader-msg' }, [t])),
    ]),
    v.greenAndMissing
      ? verdictBox('alarm', 'VERDICT: EVERY CHECK PASSED — AND THE ABUSIVE ATTACHMENT IS NOT IN THE REPORT', 'The recipient was shown it; no check failed; the report does not contain it.', 'frank-att-verdict')
      : verdictBox('safe', 'VERDICT: the report holds what the recipient saw, or a check failed', 'Inspect the checks and the report above.', 'frank-att-verdict'),
    h('p', { class: 'scope-note', id: 'frank-limit' }, [
      h('strong', {}, ['What franking does not bind. ']),
      'Franking binds a report to the bytes that were franked. Here those bytes are an id, a key and a digest. The ',
      'attachment they point at is AES-GCM, which opens to two plaintexts under two keys, and the report builder kept ',
      'one plaintext per id. Nothing failed, so there was no error to raise. The fix Facebook deployed stopped ',
      'deduplicating by id; Dodis et al. argue for encrypting attachments with a committing AEAD instead.',
    ]),
    h('div', { class: 'reader-card', id: 'frank-att-fixed' }, [
      h('h4', {}, ['The same report without deduplication by id (Facebook’s server-side fix)']),
      ...r.reportWithoutDedup.map((t) => h('p', { class: 'reader-msg' }, [t])),
    ]),
    raw('frank-att-raw', 'Raw values for part D (hex)', {
      id: toHex(r.id), stored: toHex(r.stored), digest: toHex(r.digest),
      messages: r.messages.map((m) => ({ metadata: toHex(m.metadata), keyLabel: m.keyLabel, shown: m.shown })),
      checks: r.checks, recipientSaw: r.recipientSaw, report: r.report, reportWithoutDedup: r.reportWithoutDedup, verdict: v,
    }),
  )
}
