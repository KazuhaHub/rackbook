import js from '@eslint/js'
import globals from 'globals'
import reactHooks from 'eslint-plugin-react-hooks'
import reactRefresh from 'eslint-plugin-react-refresh'
import tseslint from 'typescript-eslint'

// Dates and numbers follow the console language through src/i18n/format.ts; a bare
// toLocaleString() would use the browser's language instead.
const BARE_LOCALE_STRING = {
  selector: 'CallExpression[callee.property.name=/^toLocale(Date|Time)?String$/][arguments.length=0]',
  message: 'Use formatDate, formatDateTime or formatNumber from @/i18n/format.',
}
// Every table of the console has rows of one height; see "Tables" in docs/design.md.
const OWN_TABLE = {
  selector: 'JSXOpeningElement[name.name="table"]',
  message: 'Use DataTable from @/components/DataTable: rows of one height (docs/design.md, Tables).',
}

export default tseslint.config(
  { ignores: ['dist', 'node_modules'] },
  {
    files: ['**/*.{ts,tsx}'],
    extends: [js.configs.recommended, ...tseslint.configs.recommended],
    languageOptions: { globals: { ...globals.browser, ...globals.node } },
    plugins: { 'react-hooks': reactHooks, 'react-refresh': reactRefresh },
    rules: {
      ...reactHooks.configs.recommended.rules,
      'react-refresh/only-export-components': 'off',
      '@typescript-eslint/no-explicit-any': 'off',
    },
  },
  {
    files: ['src/**/*.{ts,tsx}'],
    ignores: ['src/i18n/format.ts'],
    rules: { 'no-restricted-syntax': ['error', BARE_LOCALE_STRING, OWN_TABLE] },
  },
  {
    // these draw a <table> of their own: the shared one, and tables of another shape
    files: [
      'src/components/DataTable.tsx',
      'src/components/modules/CertList.tsx',
      'src/components/BackrefTable.tsx',
      'src/pages/CollectionList.tsx',
      'src/pages/InfraGroups.tsx',
    ],
    rules: { 'no-restricted-syntax': ['error', BARE_LOCALE_STRING] },
  },
)
