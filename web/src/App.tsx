import { useState } from 'react'
import type { FormEvent } from 'react'

// Beat two of this.i @zwvdsj: a walk through the ceremony that is deliberately unstyled, so that
// review comments land on the sequence rather than on the colours. There is no CSS import here on
// purpose. The visual pass is a later beat, and it is much harder to hear "step four asks for
// something I cannot produce" over an opinion about a button.

const API = '/v1/merti/ceremonies'

type Stage = 'challenge' | 'address' | 'code' | 'terms' | 'issued'

type Problem = {
  code: string
  title: string
  detail: string
  hint?: string
  retryable: boolean
}

type Started = { aid: string; witnesses: string[]; stage: Stage; nonce: string }

/** What the fake identifier port accepts. A real signature comes from your own tooling. */
const fakeSignature = (data: string) => `signed:${data}`

async function call<T>(path: string, init: RequestInit & { token?: string } = {}): Promise<T> {
  const { token, ...rest } = init
  const response = await fetch(path, {
    ...rest,
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { 'Merti-Ceremony-Token': token } : {}),
      ...(rest.headers ?? {}),
    },
  })
  const body = await response.json()
  if (!response.ok) throw body as Problem
  return body as T
}

function Refusal({ problem }: { problem: Problem }) {
  return (
    <div role="alert">
      <p>
        <strong>{problem.title}</strong>
      </p>
      <p>{problem.detail}</p>
      {problem.hint && <p>{problem.hint}</p>}
      <p>
        <small>
          {problem.code} — {problem.retryable ? 'trying again may help' : 'trying again will not help'}
        </small>
      </p>
    </div>
  )
}

export default function App() {
  const [problem, setProblem] = useState<Problem | null>(null)
  const [started, setStarted] = useState<Started | null>(null)
  const [token, setToken] = useState('')
  const [stage, setStage] = useState<Stage | null>(null)
  const [grant, setGrant] = useState('')

  const [oobi, setOobi] = useState('http://witness.example/oobi/EAlice')
  const [signature, setSignature] = useState('')
  const [address, setAddress] = useState('')
  const [consent, setConsent] = useState(false)
  const [code, setCode] = useState('')
  const [codeSignature, setCodeSignature] = useState('')

  const attempt = (work: () => Promise<void>) => async (event: FormEvent) => {
    event.preventDefault()
    setProblem(null)
    try {
      await work()
    } catch (failure) {
      setProblem(failure as Problem)
    }
  }

  const begin = attempt(async () => {
    const result = await call<Started>(API, { method: 'POST', body: JSON.stringify({ oobi }) })
    setStarted(result)
    setStage(result.stage)
    setSignature('')
  })

  const prove = attempt(async () => {
    const result = await call<{ token: string; stage: Stage }>(`${API}/${started!.aid}/proof`, {
      method: 'PUT',
      body: JSON.stringify({ signature }),
    })
    setToken(result.token)
    setStage(result.stage)
  })

  const offerAddress = attempt(async () => {
    const result = await call<{ stage: Stage }>(`${API}/${started!.aid}/address`, {
      method: 'PUT',
      token,
      body: JSON.stringify({ address, consent }),
    })
    setStage(result.stage)
  })

  const proveAddress = attempt(async () => {
    const result = await call<{ stage: Stage }>(`${API}/${started!.aid}/address/proof`, {
      method: 'PUT',
      token,
      body: JSON.stringify({ code, signature: codeSignature }),
    })
    setStage(result.stage)
  })

  const issue = attempt(async () => {
    const result = await call<{ grant: string; stage: Stage }>(
      `${API}/${started!.aid}/credential`,
      { method: 'POST', token },
    )
    setGrant(result.grant)
    setStage(result.stage)
  })

  return (
    <main>
      <h1>merti — prove you control an email address</h1>

      <p>
        This walk is <strong>deliberately unstyled</strong>, and every adapter behind it is a fake.
        Nothing here verifies a real signature, sends real mail, or issues a real credential.
      </p>

      <section>
        <h2>Before you start</h2>
        <p>
          An <dfn>AID</dfn> is an identifier you make for yourself and keep control of with a private
          key. Nobody issues it to you and nobody can take it away, which is why a credential can be
          bound to it. An <dfn>OOBI</dfn> is a web address that tells me where to find the key history
          behind an AID, so I can check that a signature really came from it — your tooling prints one
          for you.
        </p>
        <p>
          You need tooling that can sign with your AID&apos;s keys and receive a credential. If you do
          not have an AID yet, this is not the place to get one: see keripy&apos;s <code>kli</code>,
          and expect an afternoon rather than five minutes.
        </p>
      </section>

      {problem && <Refusal problem={problem} />}

      <section>
        <h2>1. Your identifier</h2>
        <form onSubmit={begin}>
          <label>
            OOBI{' '}
            <input value={oobi} onChange={(e) => setOobi(e.target.value)} size={60} name="oobi" />
          </label>{' '}
          <button type="submit">{started ? 'Start again' : 'Start'}</button>
        </form>
        {started && (
          <p>
            I resolved <code>{started.aid}</code>, witnessed by{' '}
            <code>{started.witnesses.join(', ')}</code>. Is that yours?
          </p>
        )}
      </section>

      {started && (
        <section>
          <h2>2. Sign the challenge</h2>
          <p>
            Sign these bytes with the identifier you just gave me: <code>{started.nonce}</code>. I
            never see your keys, and I cannot do this step for you — if I could, the credential would
            be worthless.
          </p>
          <p>
            <small>
              The fake port accepts <code>{fakeSignature(started.nonce)}</code>.
            </small>
          </p>
          <form onSubmit={prove}>
            <label>
              Signature{' '}
              <input
                value={signature}
                onChange={(e) => setSignature(e.target.value)}
                size={60}
                name="signature"
              />
            </label>{' '}
            <button type="submit">Prove</button>
          </form>
        </section>
      )}

      {stage === 'address' && (
        <section>
          <h2>3. Your address</h2>
          <p>
            Before I send anything: I keep the address for as long as the credential is valid, because
            it goes in the credential, and a digest of this ceremony indefinitely, so the issuance
            stays auditable. Not the message, and not your IP beyond rate limiting.
          </p>
          <form onSubmit={offerAddress}>
            <label>
              Email{' '}
              <input
                value={address}
                onChange={(e) => setAddress(e.target.value)}
                size={40}
                name="address"
              />
            </label>{' '}
            <label>
              <input
                type="checkbox"
                checked={consent}
                onChange={(e) => setConsent(e.target.checked)}
                name="consent"
              />{' '}
              I agree to that
            </label>{' '}
            <button type="submit">Send me a code</button>
          </form>
        </section>
      )}

      {stage === 'code' && (
        <section>
          <h2>4. The code I emailed</h2>
          <p>
            Paste the code back, signed, so the answer is bound to the same identifier that answered
            the challenge. Nothing was really emailed — read it at{' '}
            <a href="/dev/mailbox">/dev/mailbox</a>.
          </p>
          <form onSubmit={proveAddress}>
            <label>
              Code{' '}
              <input value={code} onChange={(e) => setCode(e.target.value)} name="code" />
            </label>{' '}
            <label>
              Signature{' '}
              <input
                value={codeSignature}
                onChange={(e) => setCodeSignature(e.target.value)}
                size={40}
                name="code-signature"
              />
            </label>{' '}
            <button type="submit">Answer</button>
          </form>
          {code && (
            <p>
              <small>
                The fake port accepts <code>{fakeSignature(code)}</code>.
              </small>
            </p>
          )}
        </section>
      )}

      {stage === 'terms' && (
        <section>
          <h2>5. The terms</h2>
          <p>
            This credential says only that whoever holds your identifier could read mail sent to that
            address. It does not say who you are. I do not check whether the address is a shared
            mailbox or a mailing list, so a verifier should not assume it is personal.
          </p>
          <p>
            There is no box to tick. Accepting the credential is what accepts these terms: in the next
            step your tooling will <em>admit</em> it, and that is the moment you agree. If you would
            rather not, close this page and nothing is issued to you.
          </p>
          <form onSubmit={issue}>
            <button type="submit">Issue it</button>
          </form>
        </section>
      )}

      {stage === 'issued' && (
        <section>
          <h2>6. Done</h2>
          <p>Admit this grant in your tooling. That admit is your acceptance of the terms.</p>
          <pre>{grant}</pre>
          <p>
            <a
              href={URL.createObjectURL(new Blob([grant], { type: 'application/octet-stream' }))}
              download="grant.cesr"
            >
              Download the grant
            </a>
          </p>
        </section>
      )}
    </main>
  )
}
