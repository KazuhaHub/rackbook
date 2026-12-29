// The SSH keys an AI client proposed over MCP, on the SSH keys page. Import-free so scripts/check-console-logic.mts can test it.

/** The same key, whatever its comment and spacing. */
export const sameKey = (a: string, b: string) => {
  const of = (k: string) => k.trim().split(/\s+/).slice(0, 2).join(' ')
  return of(a) === of(b)
}

/** Whether an AI client proposed this key: the add form was opened from its proposal, or the proposal is still waiting. */
export const isProposed = (key: string, marked: string | undefined, waiting: { key: string }[]) =>
  (!!marked && sameKey(key, marked)) || waiting.some((p) => sameKey(p.key, key))

/** The SHA256 fingerprint in a text, such as a whole line that ssh-keygen -lf printed; null when there is none. */
export const fingerprintIn = (text: string): string | null => /SHA256:[A-Za-z0-9+/]{43}/.exec(text)?.[0] ?? null

const keyFiles: Record<string, string> = {
  'ssh-ed25519': '~/.ssh/id_ed25519.pub',
  'ecdsa-sha2-nistp256': '~/.ssh/id_ecdsa.pub',
  'sk-ssh-ed25519@openssh.com': '~/.ssh/id_ed25519_sk.pub',
  'sk-ecdsa-sha2-nistp256@openssh.com': '~/.ssh/id_ecdsa_sk.pub',
}

/** The name ssh-keygen gives the public key file of a key type. */
export const keyFile = (type: string) => keyFiles[type] ?? keyFiles['ssh-ed25519']

/** Where a proposed key stands: in the list unsaved, in the saved list, held up by what the add form holds, or ready to check. */
export type ProposalState = 'draft' | 'saved' | 'busy' | 'ready'

export function proposalState(key: string, rows: { name: string; key: string; fresh: boolean }[], add: { line: string }, addPending: boolean): ProposalState {
  if (rows.some((r) => r.fresh && sameKey(r.key, key))) return 'draft'
  // also a row marked for removal: the list in the repository still has it
  if (rows.some((r) => !r.fresh && sameKey(r.key, key))) return 'saved'
  // a name typed without a key counts too: what was typed is never written over
  return addPending && !sameKey(add.line, key) ? 'busy' : 'ready'
}
