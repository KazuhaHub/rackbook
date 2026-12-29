// Classes of the rows of the console's tables. On their own so that DataTable and use-row-nav can both import them
// without importing each other; everyone else takes them from DataTable.

/** A body row: one line, 44 px, a line above it, cells centred. */
export const ROW = 'h-11 border-t [&>td]:py-0 [&>td]:align-middle [&>td]:whitespace-nowrap'
/** A row of a tick list or package list inside a small scroll box: 36 px. */
export const ROW_DENSE = 'h-9 border-t [&>td]:py-0 [&>td]:align-middle [&>td]:whitespace-nowrap'
export const HEAD_ROW = 'text-left text-xs text-muted-foreground'
