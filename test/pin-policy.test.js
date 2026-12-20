'use strict';

const assert = require('assert');
const path = require('path');
const pug = require('pug');
const pinPolicy = require('../class/pin-policy');
const { decode, describe, technicalRows, violations, DENY_LISTS, STRINGS } = pinPolicy;

let passed = 0;
function test(name, fn) {
  try {
    fn();
    passed++;
    console.log('ok   - ' + name);
  } catch (e) {
    console.error('FAIL - ' + name);
    console.error(e);
    process.exitCode = 1;
  }
}

function valid(query) {
  const r = decode(query);
  assert.deepStrictEqual(r.errors, []);
  assert.ok(r.policy, 'policy expected');
  return { policy: r.policy, rules: describe(r.policy) };
}

function invalid(query, message) {
  const r = decode(query);
  assert.strictEqual(r.policy, null);
  assert.ok(r.errors.length > 0, 'errors expected');
  if (message) assert.ok(r.errors.indexOf(message) >= 0, 'expected error: ' + message + ' got ' + JSON.stringify(r.errors));
  return r;
}

const byId = (rules, id) => rules.find((r) => r.id === id);
const E = STRINGS.errors;

/* ---------------- acceptance table ---------------- */
test('first product: full policy with TH1', () => {
  const { rules } = valid({ v: '1', p: '063F800103000502140000', d: 'TH1' });
  assert.strictEqual(byId(rules, 'length').text, 'Your PIN must have between 6 and 63 characters.');
  assert.strictEqual(byId(rules, 'characters').text, 'Any character is allowed.');
  assert.ok(byId(rules, 'adjacent').text.indexOf('At most 3 identical') === 0);
  assert.ok(byId(rules, 'sequence').text.indexOf('more than 5') > 0);
  assert.ok(byId(rules, 'block').text.indexOf('more than 2') > 0);
  assert.strictEqual(byId(rules, 'denyList').list.length, 20);
  assert.strictEqual(byId(rules, 'history'), undefined);
  assert.strictEqual(byId(rules, 'warning'), undefined);
});

test('complexity off: length and characters only', () => {
  const { rules } = valid({ v: '1', p: '063F8000' });
  assert.deepStrictEqual(rules.map((r) => r.id), ['length', 'characters', 'noOther']);
  assert.strictEqual(byId(rules, 'noOther').text, 'No other rule is enforced by this security key.');
  assert.ok(byId(rules, 'length').text.indexOf('between 6 and 63') > 0);
});

test('empty p: defaults and warning', () => {
  const { policy, rules } = valid({ v: '1', p: '' });
  assert.strictEqual(policy.c4, '043F8001000000000000' + '00');
  assert.strictEqual(byId(rules, 'length').text, 'Your PIN must have between 4 and 63 characters.');
  assert.strictEqual(byId(rules, 'characters').text, 'Any character is allowed.');
  assert.ok(byId(rules, 'warning'));
});

test('063F8001: warning', () => {
  const { rules } = valid({ v: '1', p: '063F8001' });
  assert.ok(byId(rules, 'warning'));
  assert.strictEqual(byId(rules, 'noOther'), undefined);
});

test('required classes not allowed', () => {
  const r = invalid({ v: '1', p: '0608010F' });
  assert.ok(r.errors.indexOf(E.classNotAllowed.upper) >= 0);
  assert.ok(r.errors.indexOf(E.classNotAllowed.lower) >= 0);
  assert.strictEqual(r.errors.indexOf(E.classNotAllowed.digit), -1);
});

test('min greater than max', () => invalid({ v: '1', p: '0A04' }, E.minGtMax));
test('more than 11 bytes', () => invalid({ v: '1', p: '063F80010000000000000203' }, E.tooLong));
test('unsupported version', () => invalid({ v: '2', p: '06' }, E.unsupportedVersion));
test('deny list with capacity 0', () => invalid({ v: '1', p: '063F800103000502000000', d: 'TH1' }, E.denyNoCapacity));
test('unknown deny list', () => invalid({ v: '1', p: '063F800103000502140000', d: 'XX9' }, E.denyUnknown));
test('invalid hex <script>', () => {
  const r = invalid({ v: '1', p: '<script>' }, E.badHex);
  assert.ok(JSON.stringify(r.errors).indexOf('script') === -1);
});
test('no p, v or d: link builder', () => {
  const r = decode({});
  assert.strictEqual(r.builder, true);
  assert.deepStrictEqual(r.errors, []);
});

/* ---------------- more validation ---------------- */
test('p missing but d given', () => invalid({ d: 'TH1' }, E.missingP));
test('p missing but v given', () => invalid({ v: '1' }, E.missingP));
test('v defaults to 1', () => valid({ p: '063F8000' }));
test('odd hex digits', () => invalid({ v: '1', p: '063' }, E.oddHex));
test('maxLength above 63', () => invalid({ v: '1', p: '0640' }, E.maxTooBig));
test('minLength 1 to 3', () => invalid({ v: '1', p: '0220' }, E.minRange));
test('reserved bits', () => {
  invalid({ v: '1', p: '063F8041' }, E.reservedMask);
  invalid({ v: '1', p: '063F8081' }, E.reservedMask);
  invalid({ v: '1', p: '063F2001' }, E.undefinedCharset);
  invalid({ v: '1', p: '063F4001' }, E.undefinedCharset);
});
test('history depth above capacity', () => invalid({ v: '1', p: '063F800100000000000203' }, E.historyDepth));
test('every error is listed', () => {
  const r = invalid({ v: '1', p: '5040' });
  assert.ok(r.errors.length >= 2);
});
test('normalisation: spaces, colons, dashes, case', () => {
  const a = decode({ p: '06:3f-80 01' }).policy;
  const b = decode({ p: '063F8001' }).policy;
  assert.strictEqual(a.c4, b.c4);
});
test('non-string parameters', () => {
  invalid({ p: ['06', '07'] }, E.badParam);
  invalid({ p: { a: '1' } }, E.badParam);
  invalid({ v: ['1'], p: '06' }, E.badParam);
  invalid({ v: '1', p: '06', d: ['TH1'] }, E.badParam);
});
test('d = __proto__ / constructor is unknown', () => {
  invalid({ p: '063F800103000502140000', d: '__proto__' }, E.denyUnknown);
  invalid({ p: '063F800103000502140000', d: 'constructor' }, E.denyUnknown);
});
test('v = __proto__ is unsupported', () => invalid({ v: '__proto__', p: '06' }, E.unsupportedVersion));
test('very long parameter is rejected', () => invalid({ p: '0'.repeat(500) }, E.badParam));
test('empty d is ignored', () => valid({ p: '063F8001', d: '' }));
test('deny list without d: generic sentence', () => {
  const { rules } = valid({ p: '063F800100000000140000' });
  assert.strictEqual(byId(rules, 'denyList').text, 'A list of common PINs defined by your organisation is refused.');
});
test('history rule', () => {
  const { rules } = valid({ p: '063F800100000000000302' });
  assert.ok(byId(rules, 'history'));
});
test('technical rows', () => {
  const { policy } = valid({ p: '063F800103000502140000', d: 'TH1' });
  const rows = technicalRows(policy);
  assert.strictEqual(rows.length, 11);
  assert.strictEqual(rows[0].hex, '06h');
  assert.strictEqual(policy.c4.length, 22);
});
test('deny list registry fits the capacity of the first product', () => {
  assert.strictEqual(DENY_LISTS.TH1.entries.length, 20);
});

/* ---------------- examples really violate their rule ---------------- */
test('generated examples violate their rule', () => {
  const configs = [
    '063F800103000502140000',
    '063F800102020302000000',
    '063F800101010101000000',
    '08200101050405030000',       // digits only
    '0A3F0601030303030000',       // letters only
    '063F0801020202020000',       // ASCII
    '063F1001020202020000',       // Latin-1 only
  ];
  let checked = 0;
  configs.forEach((c) => {
    const r = decode({ p: c });
    if (!r.policy) return;
    const f = r.policy.fields;
    describe(r.policy).forEach((rule) => {
      if (rule.example === undefined) return;
      assert.ok(violations(rule.example, f).indexOf(rule.id) >= 0, c + ' ' + rule.id + ' ' + rule.example);
      checked++;
    });
  });
  assert.ok(checked >= 8, 'examples checked: ' + checked);
});
test('example of the first product respect the other rules', () => {
  const { policy, rules } = valid({ p: '063F800103000502140000', d: 'TH1' });
  ['adjacent', 'sequence', 'block'].forEach((id) => {
    const ex = byId(rules, id).example;
    assert.ok(ex, id);
    assert.deepStrictEqual(violations(ex, policy.fields), [id]);
  });
  assert.strictEqual(byId(rules, 'sequence').example, '123456');
});

/* ---------------- rendering never injects the query ---------------- */
test('pug rendering escapes everything', () => {
  const file = path.join(__dirname, '..', 'views', 'pin-rules.pug');
  const bad = '<script>alert(1)</script>';
  [{ p: bad }, { p: '063F8001', d: '"><img src=x onerror=alert(1)>' }, { p: ['<script>'] }].forEach((q) => {
    const r = decode(q);
    const html = pug.renderFile(file, {
      mode: 'error', S: STRINGS, errors: r.errors, title: STRINGS.page.title,
    });
    assert.ok(html.indexOf('navbar') === -1 && html.indexOf('<script') === -1 && html.indexOf('optionModal') === -1);
    assert.ok(html.indexOf('<script>alert') === -1);
    assert.ok(html.indexOf('onerror') === -1);
    assert.ok(html.indexOf(r.errors[0]) >= 0);
  });
});

test('module has no Express dependency', () => {
  const src = require('fs').readFileSync(path.join(__dirname, '..', 'class', 'pin-policy.js'), 'utf8');
  assert.ok(!/require\(/.test(src));
});

/* ---------------- technical details are opt-in ---------------- */
test('tech flag: only tech=1 enables it', () => {
  assert.strictEqual(decode({ p: '063F8001' }).tech, false);
  assert.strictEqual(decode({ p: '063F8001', tech: '1' }).tech, true);
  assert.strictEqual(decode({ p: '063F8001', tech: '0' }).tech, false);
  assert.strictEqual(decode({ p: '063F8001', tech: ['1'] }).tech, false);
  assert.strictEqual(decode({ tech: '1' }).builder, true);
});
test('technical section rendered only with tech', () => {
  const file = path.join(__dirname, '..', 'views', 'pin-rules.pug');
  const r = decode({ p: '063F800103000502140000', d: 'TH1' });
  const base = { mode: 'rules', S: STRINGS, title: 't', rules: describe(r.policy), policy: r.policy };
  const off = pug.renderFile(file, Object.assign({ tech: null }, base));
  const on = pug.renderFile(file, Object.assign({ tech: technicalRows(r.policy) }, base));
  assert.ok(!/Technical details|maxLength|063F8001/i.test(off));
  assert.ok(off.indexOf(r.policy.c4) === -1);
  assert.ok(on.indexOf('Technical details') >= 0 && on.indexOf(r.policy.c4) >= 0);
});
console.log(passed + ' tests passed');

