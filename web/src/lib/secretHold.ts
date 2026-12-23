import { sameData } from './versionValue.ts'

/** A write the server held because something in it looks like a secret, and whether the person said that it is not one. */
export type SecretHold = { sent: unknown; ticked: boolean }

/** Whether "this is not a secret" holds for what is about to be sent: only for exactly what the server held, never for a later change. */
export const holdConfirmed = (hold: SecretHold | null, data: unknown): boolean => !!hold?.ticked && sameData(hold.sent, data)
