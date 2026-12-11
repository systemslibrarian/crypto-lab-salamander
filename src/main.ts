import './style.css'
import { h } from './ui/dom'
import { buildAttackPanel } from './ui/attack'
import { buildImagePanel } from './ui/images'
import { buildConstraintPanel } from './ui/constraint'
import { buildMathPanel } from './ui/mathstep'
import { buildAbusePanel } from './ui/abuse'
import { buildFixPanel } from './ui/fix'
import { buildAffectedPanel, buildScopeNotes } from './ui/affected'
import { buildPropertyScope } from './ui/property-scope'
import { mountCmtChallenge } from './student-challenge'
import { readingNoteMarkup, readingSectionMarkup, READING_DATA } from './reading'

function installChallengeShell(): void {
  const main = document.querySelector('main')
  const hero = main?.querySelector('.cl-hero')
  const panels = document.getElementById('panels')
  const footer = document.querySelector('footer')
  if (!main || !hero || !panels || !footer) throw new Error('The page shell is incomplete.')

  const callout = document.createElement('p')
  callout.className = 'challenge-callout'
  callout.innerHTML = '<a href="#challenge">🎯 Challenge — write your own attack in Python and measure it →</a>'
  hero.insertAdjacentElement('afterend', callout)

  const challenge = document.createElement('section')
  challenge.id = 'challenge'
  challenge.setAttribute('aria-label', 'Challenge')
  panels.append(challenge)

  const reading = document.createElement('section')
  reading.id = 'lecture-reading'
  reading.className = 'lecture-reading'
  reading.setAttribute('aria-labelledby', 'lecture-reading-title')
  reading.innerHTML = readingSectionMarkup()
  footer.before(reading)

  const redirectLegacyChallengeHash = (): void => {
    if (location.hash !== '#attack-challenge' && location.hash !== '#student-adversary') return
    history.replaceState(null, '', '#challenge')
    challenge.scrollIntoView({ block: 'start' })
  }
  redirectLegacyChallengeHash()
  window.addEventListener('hashchange', redirectLegacyChallengeHash)
}

function installReadingNotes(): void {
  for (const id of Object.keys(READING_DATA.exhibits)) {
    if (id === 'challenge') continue
    const heading = document.getElementById(id)
    const host = heading?.closest('section') ?? heading?.parentElement
    if (!heading || !host) throw new Error(`Further-reading exhibit ${id} is missing.`)
    const note = document.createElement('p')
    note.className = 'reading-note'
    note.innerHTML = readingNoteMarkup(id as keyof typeof READING_DATA.exhibits)
    host.append(note)
  }
}

/** Plain-language on-ramp: what this is / why it matters, zero math, up front. */
function buildIntro(): HTMLElement {
  return h('section', { class: 'panel intro', 'aria-labelledby': 'intro-h' }, [
    h('h2', { id: 'intro-h' }, ['What is this?']),
    h('p', {}, [
      'Successful AES-GCM decryption gives probabilistic integrity assurance for the supplied key, nonce, ciphertext, ',
      'associated data, and tag. It is not independent proof of who sent the record, where its bytes historically came ',
      'from, or ',
      h('em', {}, ['which key']),
      ' uniquely owns it.',
    ]),
    h('p', {}, [
      'That gap has a name: AES-GCM is not ',
      h('strong', {}, ['key-committing']),
      '. On this page you will build one ciphertext that two different people, holding two different keys, both decrypt ',
      'to a valid — but different — message. Both of their tag checks pass. A moderation system trusting “the tag ',
      'verified” is trusting something the math never promised. The primitive holds; the system’s assumption fails.',
    ]),
    h('p', { class: 'dim' }, [
      'The standard-GCM exhibits below run real AES-GCM in your browser, and WebCrypto’s own verifier accepts their ',
      'forgeries. The Challenge labels its custom CAU-C1 and CAU-C4 controls separately and checks them against ',
      'independent fixtures rather than attributing those constructions to WebCrypto.',
    ]),
  ])
}

function mount(): void {
  const panels = document.getElementById('panels')
  if (!panels) return
  panels.append(
    buildIntro(),
    buildAttackPanel(),
    buildImagePanel(),
    buildConstraintPanel(),
    buildMathPanel(),
    buildAbusePanel(),
    buildFixPanel(),
    buildAffectedPanel(),
    buildPropertyScope(),
    buildScopeNotes(),
  )
  installChallengeShell()
  mountCmtChallenge()
  installReadingNotes()
  autoRun()
}

/**
 * Show the payoff on load: run the headline and image forgeries once so a visitor
 * lands on a live result, not an empty button. Everything stays fully interactive
 * — the same buttons re-run with edited inputs or fresh keys.
 */
function autoRun(): void {
  setTimeout(() => {
    document.getElementById('attack-forge')?.click()
    document.getElementById('image-forge')?.click()
  }, 60)
}

mount()
