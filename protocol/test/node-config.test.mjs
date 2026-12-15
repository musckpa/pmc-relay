// Runtime settings a node admin can adjust: access mode, login allowlist, group member cap (§7.1, §9.4).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  GROUP_MAX_LIMIT, GROUP_MAX_MIN, GROUP_SIZE_RECOMMENDED, GROUP_SIZE_TIERS, LEGACY_NODE_MODES, NODE_MODES,
  READABLE_NODE_MODES, defaultNodeConfig, groupTierFloor, isLegacyMode, mergeStoredConfig, normalizeAllowlist,
  normalizeConfigUpdate,
} from '../node-config.js'

const A = '0x1111111111111111111111111111111111111111'
const B = '0x2222222222222222222222222222222222222222'

test('env defaults are fail-closed and bounded to 20–100', () => {
  assert.deepEqual(NODE_MODES, ['allowlist'])
  assert.deepEqual(LEGACY_NODE_MODES, ['private', 'open'])
  assert.deepEqual(READABLE_NODE_MODES, ['private', 'open', 'allowlist'])
  assert.equal(isLegacyMode('private'), true)
  assert.equal(isLegacyMode('open'), true)
  assert.equal(isLegacyMode('allowlist'), false)
  assert.equal(GROUP_MAX_MIN, 20)
  assert.equal(GROUP_MAX_LIMIT, 100)
  assert.deepEqual(defaultNodeConfig({}), {
    mode: 'private',
    groupMaxMembers: 20,
    allowlist: [],
  })
  assert.deepEqual(defaultNodeConfig({
    RELAY_MODE: 'allowlist',
    GROUP_MAX_MEMBERS: '60',
    RELAY_ALLOWLIST: `${A}, ${B}`,
  }), {
    mode: 'allowlist',
    groupMaxMembers: 50, // legacy 60 snaps DOWN to the 50 tier
    allowlist: [A, B],
  })
  // An unsupported env value never widens access.
  assert.equal(defaultNodeConfig({ RELAY_MODE: 'open-sesame' }).mode, 'private')
  assert.equal(defaultNodeConfig({ GROUP_MAX_MEMBERS: '500' }).groupMaxMembers, 20)
  assert.equal(defaultNodeConfig({ GROUP_MAX_MEMBERS: '3' }).groupMaxMembers, 20)
})

test('group size tiers are 20 / 50 / 100 and legacy values only tighten', () => {
  assert.deepEqual(GROUP_SIZE_TIERS, [20, 50, 100])
  assert.equal(GROUP_SIZE_RECOMMENDED, 50)
  assert.equal(groupTierFloor(20), 20)
  assert.equal(groupTierFloor(49), 20)
  assert.equal(groupTierFloor(50), 50)
  assert.equal(groupTierFloor(99), 50)
  assert.equal(groupTierFloor(100), 100)
  assert.equal(groupTierFloor(19), null)
  assert.equal(groupTierFloor(1.5), null)
})

test('allowlist normalises addresses, dedupes and rejects malformed input', () => {
  assert.deepEqual(normalizeAllowlist([A, A.toLowerCase(), ` ${B} `]), [A, B])
  assert.deepEqual(normalizeAllowlist([]), [])
  assert.throws(() => normalizeAllowlist(['not-an-address']), /bad-allowlist/)
  assert.throws(() => normalizeAllowlist('not-an-array'), /bad-allowlist/)
  assert.throws(() => normalizeAllowlist(new Array(201).fill(A)), /bad-allowlist/)
})

test('stored overrides merge over env defaults without widening bounds', () => {
  const base = defaultNodeConfig({ RELAY_MODE: 'private', GROUP_MAX_MEMBERS: '30' })
  assert.deepEqual(mergeStoredConfig(base, null), { ...base, source: 'env' })
  assert.deepEqual(mergeStoredConfig(base, { mode: 'allowlist' }), {
    mode: 'allowlist', groupMaxMembers: 20, allowlist: [], source: 'runtime',
  })
  const merged = mergeStoredConfig(base, {
    mode: 'open', groupMaxMembers: 90, allowlist: [A], updatedAt: 123,
  })
  assert.equal(merged.mode, 'open')
  assert.equal(merged.groupMaxMembers, 50, 'a stored legacy 90 is read as the 50 tier')
  assert.deepEqual(merged.allowlist, [A])
  assert.equal(merged.source, 'runtime')
  // A corrupt stored row is ignored instead of changing access.
  assert.deepEqual(mergeStoredConfig(base, { mode: 'bogus' }), { ...base, source: 'env' })
})

test('config update accepts a partial patch and validates every field', () => {
  const current = defaultNodeConfig({})
  assert.deepEqual(normalizeConfigUpdate({ mode: 'allowlist', allowlist: [A] }, current), {
    mode: 'allowlist', groupMaxMembers: 20, allowlist: [A],
  })
  assert.deepEqual(normalizeConfigUpdate({ groupMaxMembers: 100 }, current), {
    mode: 'private', groupMaxMembers: 100, allowlist: [],
  })
  assert.deepEqual(normalizeConfigUpdate({ allowlist: [B] }, current), {
    mode: 'private', groupMaxMembers: 20, allowlist: [B],
  })
  // CH-SRV-05: allowlist mode with empty list must be rejected.
  assert.throws(() => normalizeConfigUpdate({ mode: 'allowlist', allowlist: [] }, { ...current, mode: 'open' }), /empty-allowlist/)
  assert.throws(() => normalizeConfigUpdate({ mode: 'bogus' }, current), /bad-mode/)
  assert.throws(() => normalizeConfigUpdate({ groupMaxMembers: 19 }, current), /bad-group-max/)
  assert.throws(() => normalizeConfigUpdate({ groupMaxMembers: 101 }, current), /bad-group-max/)
  assert.throws(() => normalizeConfigUpdate({ groupMaxMembers: 60 }, current), /bad-group-max/)
  assert.deepEqual(normalizeConfigUpdate({ groupMaxMembers: 50 }, current).groupMaxMembers, 50)
  // An inherited legacy value is snapped, not rejected, so other fields stay editable.
  assert.equal(normalizeConfigUpdate({ mode: 'allowlist', allowlist: [A] }, { ...current, groupMaxMembers: 80 }).groupMaxMembers, 50)
  assert.throws(() => normalizeConfigUpdate({ allowlist: ['nope'] }, current), /bad-allowlist/)
  assert.throws(() => normalizeConfigUpdate({ unknown: 1 }, current), /bad-config/)
})

test('access is allowlist-only: legacy modes are still read but can never be chosen', () => {
  const legacy = defaultNodeConfig({}) // private
  // A legacy node keeps working: reading never changes the effective mode.
  assert.equal(legacy.mode, 'private')
  assert.equal(mergeStoredConfig(legacy, { mode: 'open' }).mode, 'open')
  // Moving off a legacy mode is the only allowed change, and it needs a list.
  assert.equal(normalizeConfigUpdate({ mode: 'allowlist', allowlist: [A] }, legacy).mode, 'allowlist')
  assert.throws(() => normalizeConfigUpdate({ mode: 'allowlist' }, legacy), /empty-allowlist/)
  // Nobody can switch a node TO private/open, from any starting point.
  const listed = { ...legacy, mode: 'allowlist', allowlist: [A] }
  assert.throws(() => normalizeConfigUpdate({ mode: 'private' }, listed), /bad-mode/)
  assert.throws(() => normalizeConfigUpdate({ mode: 'open' }, listed), /bad-mode/)
  assert.throws(() => normalizeConfigUpdate({ mode: 'open' }, legacy), /bad-mode/)
  // An older client that always sends `mode` can still edit the other fields.
  assert.deepEqual(normalizeConfigUpdate({ mode: 'private', groupMaxMembers: 50 }, legacy), {
    mode: 'private', groupMaxMembers: 50, allowlist: [],
  })
})
