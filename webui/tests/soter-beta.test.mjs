import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import vm from 'node:vm'
import ts from 'typescript'

function component(name) {
  const source = readFileSync(new URL(`../src/vue/${name}.vue`, import.meta.url), 'utf8')
    .split('<script setup lang="ts">')[1].split('</script>')[0]
  return ts.createSourceFile(`${name}.vue`, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
}
const ast = component('SoterDialog')
const identityAst = component('SoterIdentityDialog')

function evaluate(text, globals) {
  const code = ts.transpileModule(text, {
    compilerOptions: { target: ts.ScriptTarget.ES2022 },
  }).outputText
  return vm.runInNewContext(code, globals)
}
function method(tree, name, globals) {
  const declaration = tree.statements.find(node => ts.isFunctionDeclaration(node) && node.name?.text === name)
  assert.ok(declaration, name)
  return evaluate(`${declaration.getText(tree)}\n${name}`, globals)
}
function canApply(globals) {
  const declaration = ast.statements.filter(ts.isVariableStatement)
    .flatMap(statement => [...statement.declarationList.declarations])
    .find(node => node.name.getText(ast) === 'canApply')
  return evaluate(`(${declaration.initializer.getText(ast)})`, {
    ...globals, computed: callback => ({ get value() { return callback() } }),
  })
}
function setup() {
  return {
    preview: false, busy: { value: false }, status: { value: 'ready' },
    enabled: { value: false }, policyReady: { value: true }, policyError: { value: '' },
    soterHalEnabled: { value: false }, soterLocalActive: { value: false },
    errorMessage: { value: '' }, generation: 0, emit: () => {}, tr: (_key, fallback) => fallback,
    afterPaint: async () => {},
    props: { modelValue: true, cli: {
      getSoterBeta: async () => ({ enabled: true }),
      getSoterHal: async () => ({ enabled: false, app_enabled: false }),
      getSoterLocal: async () => ({ enabled: true, apps: { 'com.wallet@10': { identity: 'local' } } }),
    } },
  }
}

test('Beta enable respects native local priority while disabling remains available', () => {
  const globals = setup()
  const computed = canApply(globals)
  globals.enabled.value = true
  assert.equal(computed.value, true)
  globals.soterLocalActive.value = true
  assert.equal(computed.value, false)
  globals.enabled.value = false
  assert.equal(computed.value, true)
  globals.busy.value = true
  assert.equal(computed.value, false)
})

test('unknown native or HAL policy keeps raw Beta visible and allows only disabling', async () => {
  for (const failing of ['getSoterLocal', 'getSoterHal']) {
    const globals = setup()
    const load = method(ast, 'load', globals)
    await load()
    assert.equal(globals.enabled.value, true)
    assert.equal(globals.policyReady.value, true)
    globals.props.cli[failing] = async () => { throw new Error('policy unavailable') }
    await load()
    assert.equal(globals.status.value, 'ready')
    assert.equal(globals.enabled.value, true)
    assert.equal(globals.policyReady.value, false)
    assert.ok(globals.policyError.value.includes('policy unavailable'))
    assert.equal(canApply(globals).value, false)
    globals.enabled.value = false
    assert.equal(canApply(globals).value, true)
    globals.props.cli.getSoterBeta = async () => { throw new Error('Beta unreadable') }
    await load()
    assert.equal(globals.status.value, 'error')
  }
})

test('partial Beta save can be undone or retried unchanged after reopening', async () => {
  const globals = setup()
  globals.canApply = canApply(globals)
  let saved = false
  let fail = true
  const requests = []
  globals.props.cli.getSoterBeta = async () => ({ enabled: saved })
  globals.props.cli.getSoterLocal = async () => ({ enabled: false, apps: {} })
  globals.props.cli.setSoterBeta = async enabled => {
    saved = enabled
    requests.push(enabled)
    if (fail) throw new Error('settings saved; refresh failed')
  }
  const apply = method(ast, 'apply', globals)
  globals.enabled.value = true
  await apply()
  assert.equal(saved, true)
  assert.equal(globals.enabled.value, true)
  assert.ok(globals.errorMessage.value.includes('refresh failed'))
  assert.equal(globals.canApply.value, true)
  fail = false
  await method(ast, 'load', globals)()
  assert.equal(globals.enabled.value, true)
  assert.equal(globals.canApply.value, true)
  await apply()
  globals.enabled.value = false
  assert.equal(globals.canApply.value, true)
  await apply()
  assert.deepEqual(requests, [true, true, false])
  assert.equal(saved, false)
})

function identitySetup() {
  return {
    busy: { value: false }, state: { value: { version: 1, enabled: true, identities: [], apps: {} } },
    error: { value: '' }, refreshPending: { value: false }, refreshNotice: { value: '' }, pendingDelete: { value: null },
    i18n: { t: key => key },
    isDev: () => false, afterPaint: async () => {}, requestClose: () => {}, props: { cli: {} },
  }
}

test('partial identity Add reads back committed state and retries only host refresh', async () => {
  const globals = identitySetup()
  let actual = globals.state.value
  let adds = 0
  let refreshes = 0
  globals.props.cli.changeSoterLocal = async value => {
    assert.equal(value.action, 'add')
    adds++
    actual = { ...actual, identities: [{ id: 'local', name: 'Local 1' }] }
    throw new Error('settings saved; refresh failed')
  }
  globals.props.cli.getSoterLocal = async () => actual
  globals.props.cli.refreshSoterHost = async () => { refreshes++ }
  await method(identityAst, 'change', globals)({ action: 'add', name: 'Local 1' })
  assert.equal(globals.state.value.identities.length, 1)
  assert.ok(globals.error.value.includes('refresh failed'))
  assert.equal(globals.refreshPending.value, true)
  await method(identityAst, 'retryRefresh', globals)()
  assert.equal(adds, 1)
  assert.equal(refreshes, 1)
  assert.equal(globals.refreshPending.value, false)
  assert.ok(globals.error.value.includes('refresh failed'))
  assert.equal(globals.refreshNotice.value, 'soter_local_refresh_done')
})

test('failed identity readback blocks stale mutations and retains both errors', async () => {
  const globals = identitySetup()
  globals.props.cli.changeSoterLocal = async () => { throw new Error('unlink failed') }
  globals.props.cli.getSoterLocal = async () => { throw new Error('readback failed') }
  globals.props.cli.refreshSoterHost = async () => { throw new Error('refresh failed') }
  const change = method(identityAst, 'change', globals)
  await change({ action: 'remove', id: 'local' })
  assert.equal(globals.state.value, null)
  assert.ok(globals.error.value.includes('unlink failed'))
  assert.ok(globals.error.value.includes('readback failed'))
  await method(identityAst, 'retryRefresh', globals)()
  assert.equal(globals.refreshPending.value, true)
  assert.ok(globals.error.value.includes('refresh failed'))
  assert.ok(globals.error.value.includes('unlink failed'))
  assert.ok(globals.error.value.includes('readback failed'))
  assert.equal(globals.busy.value, false)
  globals.props.cli.getSoterLocal = async () => ({ version: 1, enabled: false, identities: [], apps: {} })
  globals.props.cli.refreshSoterHost = async () => {}
  await method(identityAst, 'retryRefresh', globals)()
  assert.notEqual(globals.state.value, null)
  assert.equal(globals.refreshPending.value, false)
  assert.ok(globals.error.value.includes('unlink failed'))
})

test('refresh client invokes only the fixed host command and checks its acknowledgement', async () => {
  const source = readFileSync(new URL('../src/cli.ts', import.meta.url), 'utf8')
  const tree = ts.createSourceFile('cli.ts', source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const declaration = tree.statements.find(ts.isClassDeclaration).members
    .find(node => node.name?.getText(tree) === 'refreshSoterHost')
  assert.ok(declaration)
  const calls = []
  let output = 'soter_host_refreshed'
  const Subject = evaluate(`class Subject {
    async #getHelperPaths() { return { keymint: '/fixture/keymint' } }
    async #run(...args) { return run(...args) }
    ${declaration.getText(tree)}
  }; Subject`, { run: (...args) => { calls.push(args); return output } })
  await new Subject().refreshSoterHost()
  assert.equal(JSON.stringify(calls), JSON.stringify([['/fixture/keymint', ['--webui-refresh-soter-host'], 256]]))
  output = 'not-confirmed'
  await assert.rejects(new Subject().refreshSoterHost(), /unexpected Soter refresh result/)
})
