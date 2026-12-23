import { Activity, CalendarClock, FileClock, KeyRound, Layers, LayoutDashboard, List, LockKeyhole, PlugZap, Puzzle, Server, Shapes, ShieldCheck, Users } from 'lucide-react'

/** By the id of a page in lib/navPages.ts, which stays free of components. */
export const NAV_ICONS: Record<string, typeof Server> = {
  dashboard: LayoutDashboard,
  activity: Activity,
  expiring: CalendarClock,
  infra: Server,
  hosts: Server,
  groups: Layers,
  sshKeys: KeyRound,
  certs: ShieldCheck,
  iplists: List,
  commits: FileClock,
  users: Users,
  signin: LockKeyhole,
  tokens: KeyRound,
  grants: PlugZap,
  types: Shapes,
  modules: Puzzle,
}
