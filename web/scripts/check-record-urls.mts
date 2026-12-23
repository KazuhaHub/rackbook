import { afterSaveHref, idFromPath, recordHref, recordReturn } from '../src/lib/recordUrl.ts'

let failed = 0
// Ids as the server builds them: "/" inside a key value is %2F, "%" is %25,
// and "/" between key fields is a plain separator.
for (const id of ['1Panel %2F aaPanel 面板', 'web-1/SSH', '50%25 of a%2Fb', 'all/NTP (UDP 123)', 'é ü #?&=+']) {
  for (const suffix of ['', '/edit']) {
    const href = recordHref('ports', id) + suffix
    const got = idFromPath(href)
    if (got !== id || href.split('/').length !== 4 + (suffix ? 1 : 0)) {
      console.error('FAIL', JSON.stringify(id), href, JSON.stringify(got))
      failed++
    }
  }
}
if (idFromPath('/c/ports') !== undefined || idFromPath('/c/ports/') !== undefined) {
  console.error('FAIL empty id')
  failed++
}
function eq(name: string, got: unknown, want: unknown) {
  if (got !== want) {
    console.error('FAIL', name, JSON.stringify(got), '!=', JSON.stringify(want))
    failed++
  }
}

// Where "add related" goes back to: only a record page of a known collection.
const known = new Set(['devices', 'ports'])
for (const id of ['web-1', 'web-1/SSH', '50%25 of a%2Fb', '1Panel %2F aaPanel 面板', 'é ü #?&=+']) {
  for (const tab of ['', '#services', '#addresses:generic']) {
    const href = recordHref('devices', id) + tab
    // as the form reads it: out of a query string
    eq(`return ${id}${tab}`, recordReturn(new URLSearchParams(String(new URLSearchParams({ _return: href }))).get('_return'), known), href)
  }
}
for (const bad of [
  null, '', '/', '/c', '/c/devices', '/c/devices/', '/c/devices/web-1/edit', '/c/devices/-/new', '/c/unknown/x', '/c/devices/x?y=1', '/c/devices/%E0%A4%A',
  'https://example.com/c/devices/x', '//example.com/c/devices/x', '/\\example.com', '/c\\devices\\x', '/auth/logout', '/c/devices/..', '/c/devices/%2E%2E', '/c/devices/.', 'c/devices/x',
]) eq(`refused ${bad}`, recordReturn(bad, known), undefined)

const save = { collection: 'devices', savedId: 'web-2' }
eq('after create', afterSaveHref(save), '/c/devices/web-2')
eq('after edit', afterSaveHref({ ...save, id: 'web-2' }), '/c/devices/web-2')
eq('after rename', afterSaveHref({ ...save, id: 'web-1' }), '/c/devices/web-2')
eq('create as pull request', afterSaveHref({ ...save, pr: true }), '/c/devices')
eq('edit as pull request', afterSaveHref({ ...save, id: 'web-1', pr: true }), '/c/devices/web-1')
eq('with a return target', afterSaveHref({ ...save, returnTo: '/c/ports/a#services' }), '/c/ports/a#services')
eq('with a return target and a pull request', afterSaveHref({ ...save, pr: true, returnTo: '/c/ports/a' }), '/c/ports/a')

if (failed) process.exit(1)
console.log('record urls: ok')
