'use strict';

/*
 * PIN policy of a Thales FIDO security key (CTAP pinComplexityPolicyURL).
 *
 * Pure module: no Express, no file access, no network.
 *   decode(query)  -> { policy, errors, builder, tech }
 *   describe(policy) -> [rules]
 *   technicalRows(policy) -> [rows]
 *
 * The query string is untrusted: every value is validated here and the
 * error messages are fixed strings that never echo the input.
 */

/* ------------------------------------------------------------------ */
/* Deny list registry (editable)                                       */
/* ------------------------------------------------------------------ */
const DENY_LISTS = {
  TH1: {
    name: 'Thales common-PIN list 1',
    entries: [
      '123456', '123123', '654321', '123321', '112233', '121212',
      '123456789', 'password', 'qwerty', '12345678', '1234567', '520520',
      '123654', '1234567890', '159753', 'qwerty123', 'abc123', 'password1',
      'iloveyou', '1q2w3e4r',
    ],
  },
};

/* ------------------------------------------------------------------ */
/* User-facing strings (one object, ready for translation)             */
/* ------------------------------------------------------------------ */
function plural(n, one, many) {
  return n === 1 ? one : many;
}

function joinAnd(items) {
  if (items.length <= 1) return items.join('');
  return items.slice(0, -1).join(', ') + ' and ' + items[items.length - 1];
}

const STRINGS = {
  lang: 'en',
  page: {
    title: 'PIN rules of your security key',
    subtitle: 'Rules enforced by the key when you create or change your PIN',
    exampleLabel: 'Refused example:',
    footer:
      'Your organisation may have changed the rules after delivery; the minimum length shown by your computer is the current one. ' +
      'After too many wrong PIN entries the key is blocked and must be reset, which deletes all its passkeys.',
    warningLabel: 'Warning',
    technicalTitle: 'Technical details',
    techColByte: 'Byte',
    techColField: 'Field',
    techColHex: 'Hex value',
    techColMeaning: 'Meaning',
    techC4: 'C4 value (normalised)',
    techVersion: 'Rule version',
    techDenyId: 'Deny list id',
    none: 'none',
    errorTitle: 'These PIN rules cannot be shown',
    errorHelp: 'The link is not valid. Please use the link given by your security key, or contact your administrator.',
    builderTitle: 'Build a link',
    builderIntro: 'Enter the C4 value of the key to see its PIN rules.',
    builderC4: 'C4 value (hexadecimal, 0 to 11 bytes)',
    builderDeny: 'Deny list id (optional)',
    builderButton: 'Show the rules',
    builderTech: 'Show technical details',
  },
  errors: {
    badParam: 'A parameter of the link is not valid.',
    unsupportedVersion: 'This rule version is not supported.',
    missingP: 'The link does not contain the PIN policy (parameter p).',
    badHex: 'The PIN policy is not a valid hexadecimal value.',
    oddHex: 'The PIN policy has an odd number of hexadecimal digits.',
    tooLong: 'The PIN policy is longer than 11 bytes.',
    minGtMax: 'The minimum PIN length is greater than the maximum PIN length.',
    maxTooBig: 'The maximum PIN length is greater than 63.',
    minRange: 'The minimum PIN length must be 0 or at least 4.',
    reservedMask: 'The required character types use reserved bits.',
    undefinedCharset: 'The allowed characters use undefined bits.',
    historyDepth: 'The number of previous PINs that cannot be reused is greater than the PIN history size.',
    classNotAllowed: {
      digit: 'A digit is required but digits are not allowed.',
      upper: 'An uppercase letter is required but uppercase letters are not allowed.',
      lower: 'A lowercase letter is required but lowercase letters are not allowed.',
      symbol: 'A symbol is required but symbols are not allowed.',
      nonascii: 'A non-ASCII character is required but non-ASCII characters are not allowed.',
    },
    denyNoCapacity: 'A deny list is given but the key has no deny list capacity.',
    denyUnknown: 'The deny list is unknown.',
    denyTooBig: 'The deny list has more entries than the key can hold.',
  },
  rules: {
    length: {
      title: 'PIN length',
      text: (min, max) => `Your PIN must have between ${min} and ${max} characters.`,
    },
    characters: {
      title: 'Allowed characters',
      any: 'Any character is allowed.',
      some: (list) => `You can use ${list}.`,
      digit: 'digits (0-9)',
      lower: 'lowercase letters (a-z)',
      upper: 'uppercase letters (A-Z)',
      ascii: 'any ASCII character',
      latin1: 'accented Latin-1 letters',
    },
    required: {
      title: 'Required characters',
      text: (list) => `Your PIN must contain at least ${list}.`,
      digit: 'one digit',
      upper: 'one uppercase letter',
      lower: 'one lowercase letter',
      symbol: 'one symbol',
      nonascii: 'one non-ASCII character',
    },
    adjacent: {
      title: 'Identical characters in a row',
      text: (n) =>
        `At most ${n} identical ${plural(n, 'character', 'characters')} in a row. Upper and lower case count as the same character.`,
    },
    occurrences: {
      title: 'Same character used several times',
      text: (n) =>
        `The same character can appear at most ${n} ${plural(n, 'time', 'times')} in your PIN. Upper and lower case count as the same character.`,
    },
    sequence: {
      title: 'Sequences',
      text: (n) =>
        `No run of more than ${n} consecutive ${plural(n, 'character', 'characters')} going up or down, such as 1234, abcd or 4321.`,
    },
    block: {
      title: 'Repeated blocks',
      text: (n) =>
        `A block of more than ${n} ${plural(n, 'character', 'characters')} cannot be repeated right after itself.`,
    },
    denyList: {
      title: 'Common PINs',
      withList: (count, name) => `These ${count} common PINs are refused (${name}).`,
      withoutList: 'A list of common PINs defined by your organisation is refused.',
      summary: 'Show the refused PINs',
    },
    history: {
      title: 'Previous PINs',
      text: (n) => `You cannot reuse your last ${n} ${plural(n, 'PIN', 'PINs')}.`,
    },
    noOther: {
      title: 'Other rules',
      text: 'No other rule is enforced by this security key.',
    },
    warning: {
      title: 'Incomplete policy',
      text: 'The key announces a PIN complexity policy, but no rule beyond length and characters is configured.',
    },
  },
  fields: {
    minLength: 'Minimum PIN length (0 = off, 4 is used)',
    maxLength: 'Maximum PIN length (0 = off, 63 is used)',
    allowedCharset: 'Allowed character classes (0 = no restriction)',
    requiredTypesMask: 'Complexity policy bit and required character types',
    maxAdjacentRepeat: 'Max identical characters in a row (0 = off)',
    maxOccurrences: 'Max occurrences of one character (0 = off)',
    maxSequenceLength: 'Max ascending or descending run (0 = off)',
    maxRepeatedBlockSize: 'Max size of an immediately repeated block (0 = off)',
    maxDenyListSize: 'Deny list capacity (0 = off)',
    maxHistorySize: 'PIN history capacity (0 = off)',
    activeHistoryDepth: 'Previous PINs that cannot be reused (0 = off)',
  },
};

/* ------------------------------------------------------------------ */
/* Version 1 layout                                                    */
/* ------------------------------------------------------------------ */
const CTAP_MIN_PIN = 4;
const CTAP_MAX_PIN = 63;
const MAX_RAW_LENGTH = 200; // sanity bound on any raw parameter

const V1_FIELDS = [
  { key: 'minLength', def: 0x04 },
  { key: 'maxLength', def: 0x3f },
  { key: 'allowedCharset', def: 0x80 },
  { key: 'requiredTypesMask', def: 0x01 },
  { key: 'maxAdjacentRepeat', def: 0x00 },
  { key: 'maxOccurrences', def: 0x00 },
  { key: 'maxSequenceLength', def: 0x00 },
  { key: 'maxRepeatedBlockSize', def: 0x00 },
  { key: 'maxDenyListSize', def: 0x00 },
  { key: 'maxHistorySize', def: 0x00 },
  { key: 'activeHistoryDepth', def: 0x00 },
];

const CHARSET = { DIGIT: 0x01, LOWER: 0x02, UPPER: 0x04, ASCII: 0x08, LATIN1: 0x10, ANY: 0x80 };
const REQ = { COMPLEXITY: 0x01, DIGIT: 0x02, UPPER: 0x04, LOWER: 0x08, SYMBOL: 0x10, NONASCII: 0x20 };

function hasOwn(obj, key) {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

/* Which character classes does allowedCharset accept? */
function allowedClasses(cs) {
  const all = cs === 0 || (cs & CHARSET.ANY) !== 0;
  const ascii = (cs & CHARSET.ASCII) !== 0;
  return {
    digit: all || ascii || (cs & CHARSET.DIGIT) !== 0,
    lower: all || ascii || (cs & CHARSET.LOWER) !== 0,
    upper: all || ascii || (cs & CHARSET.UPPER) !== 0,
    symbol: all || ascii,
    nonascii: all || (cs & CHARSET.LATIN1) !== 0,
  };
}

function requiredClasses(mask) {
  return {
    digit: (mask & REQ.DIGIT) !== 0,
    upper: (mask & REQ.UPPER) !== 0,
    lower: (mask & REQ.LOWER) !== 0,
    symbol: (mask & REQ.SYMBOL) !== 0,
    nonascii: (mask & REQ.NONASCII) !== 0,
  };
}

function decodeV1(params) {
  const E = STRINGS.errors;
  if (params.p === undefined) return { policy: null, errors: [E.missingP] };

  if (params.p.length > MAX_RAW_LENGTH) return { policy: null, errors: [E.badHex] };
  const hex = params.p.replace(/[ :-]/g, '');
  if (!/^[0-9a-fA-F]*$/.test(hex)) return { policy: null, errors: [E.badHex] };
  if (hex.length % 2 !== 0) return { policy: null, errors: [E.oddHex] };
  if (hex.length / 2 > V1_FIELDS.length) return { policy: null, errors: [E.tooLong] };

  const bytes = V1_FIELDS.map((f) => f.def);
  for (let i = 0; i < hex.length / 2; i++) bytes[i] = parseInt(hex.substr(i * 2, 2), 16);

  const f = {};
  V1_FIELDS.forEach((field, i) => { f[field.key] = bytes[i]; });
  f.effMin = f.minLength === 0 ? CTAP_MIN_PIN : f.minLength;
  f.effMax = f.maxLength === 0 ? CTAP_MAX_PIN : f.maxLength;
  f.complexity = (f.requiredTypesMask & REQ.COMPLEXITY) !== 0;

  const errors = [];
  if (f.maxLength !== 0 && f.minLength > f.maxLength) errors.push(E.minGtMax);
  if (f.maxLength > CTAP_MAX_PIN) errors.push(E.maxTooBig);
  if (f.minLength >= 1 && f.minLength <= 3) errors.push(E.minRange);
  if (f.requiredTypesMask & 0xc0) errors.push(E.reservedMask);
  if (f.allowedCharset & 0x60) errors.push(E.undefinedCharset);
  if (f.activeHistoryDepth > f.maxHistorySize) errors.push(E.historyDepth);

  // Every required class must be allowed (only meaningful when the policy is on).
  if (f.allowedCharset !== 0 && f.complexity) {
    const allowed = allowedClasses(f.allowedCharset);
    const required = requiredClasses(f.requiredTypesMask);
    ['digit', 'upper', 'lower', 'symbol', 'nonascii'].forEach((cls) => {
      if (required[cls] && !allowed[cls]) errors.push(E.classNotAllowed[cls]);
    });
  }

  // Deny list
  let deny = null;
  let denyId = null;
  if (params.d !== undefined && params.d !== '') {
    denyId = params.d;
    if (f.maxDenyListSize === 0) errors.push(E.denyNoCapacity);
    if (!hasOwn(DENY_LISTS, denyId)) {
      errors.push(E.denyUnknown);
    } else {
      deny = { id: denyId, name: DENY_LISTS[denyId].name, entries: DENY_LISTS[denyId].entries.slice() };
      if (f.maxDenyListSize !== 0 && deny.entries.length > f.maxDenyListSize) errors.push(E.denyTooBig);
    }
  }

  if (errors.length) return { policy: null, errors };

  const policy = {
    version: 1,
    c4: bytes.map((b) => (b < 16 ? '0' : '') + b.toString(16).toUpperCase()).join(''),
    bytes,
    fields: f,
    deny,
    denyId: deny ? deny.id : null,
  };
  return { policy, errors: [] };
}

/* ------------------------------------------------------------------ */
/* PIN checker (used to build and verify the refused examples)         */
/* ------------------------------------------------------------------ */
function classOf(ch) {
  if (/[0-9]/.test(ch)) return 'digit';
  if (/[a-z]/.test(ch)) return 'lower';
  if (/[A-Z]/.test(ch)) return 'upper';
  if (ch.codePointAt(0) > 0x7f) return 'nonascii';
  return 'symbol';
}

/* Returns the ids of the rules the PIN violates under the v1 fields. */
function violations(pin, f) {
  const out = [];
  const chars = Array.from(pin);
  const lower = chars.map((c) => c.toLowerCase());
  const cps = lower.map((c) => c.codePointAt(0));

  if (chars.length < f.effMin || chars.length > f.effMax) out.push('length');

  const allowed = allowedClasses(f.allowedCharset);
  if (chars.some((c) => !allowed[classOf(c)])) out.push('charset');

  if (!f.complexity) return out;

  const required = requiredClasses(f.requiredTypesMask);
  const present = {};
  chars.forEach((c) => { present[classOf(c)] = true; });
  if (Object.keys(required).some((cls) => required[cls] && !present[cls])) out.push('required');

  if (f.maxAdjacentRepeat > 0) {
    let run = 1;
    let best = 1;
    for (let i = 1; i < lower.length; i++) {
      run = lower[i] === lower[i - 1] ? run + 1 : 1;
      best = Math.max(best, run);
    }
    if (best > f.maxAdjacentRepeat) out.push('adjacent');
  }

  if (f.maxOccurrences > 0) {
    const count = {};
    lower.forEach((c) => { count[c] = (count[c] || 0) + 1; });
    if (Object.keys(count).some((c) => count[c] > f.maxOccurrences)) out.push('occurrences');
  }

  if (f.maxSequenceLength > 0) {
    let best = 1;
    [1, -1].forEach((step) => {
      let run = 1;
      for (let i = 1; i < cps.length; i++) {
        run = cps[i] - cps[i - 1] === step ? run + 1 : 1;
        best = Math.max(best, run);
      }
    });
    if (best > f.maxSequenceLength) out.push('sequence');
  }

  if (f.maxRepeatedBlockSize > 0) {
    let found = false;
    for (let k = f.maxRepeatedBlockSize + 1; !found && 2 * k <= lower.length; k++) {
      for (let i = 0; !found && i + 2 * k <= lower.length; i++) {
        found = lower.slice(i, i + k).join('') === lower.slice(i + k, i + 2 * k).join('');
      }
    }
    if (found) out.push('block');
  }

  return out;
}

/* ------------------------------------------------------------------ */
/* Example generation                                                  */
/* ------------------------------------------------------------------ */
const CLASS_ORDER = ['digit', 'lower', 'upper', 'symbol', 'nonascii'];
// Fillers: distinct letters between lower and upper, no neighbours in the alphabet order.
const POOLS = {
  digit: Array.from('1357924680'),
  lower: Array.from('kbxmejzp'),
  upper: Array.from('TWHRVNLD'),
  symbol: Array.from('!#%&*+=?'),
  nonascii: Array.from('éàüñöçï'),
};

function orderedPool(allowed) {
  const out = [];
  CLASS_ORDER.forEach((cls) => { if (allowed[cls]) POOLS[cls].forEach((c) => out.push(c)); });
  return out;
}

/* First candidate not already used (case-insensitive) and not a neighbour of the last char. */
function pickFiller(chars, candidates) {
  const used = new Set(chars.map((c) => c.toLowerCase()));
  const prev = chars.length ? chars[chars.length - 1].toLowerCase().codePointAt(0) : null;
  for (const c of candidates) {
    if (used.has(c.toLowerCase())) continue;
    if (prev !== null && Math.abs(c.toLowerCase().codePointAt(0) - prev) === 1) continue;
    return c;
  }
  return null;
}

function runOf(allowed, length) {
  const runs = [];
  if (allowed.digit) runs.push(length <= 9 ? '123456789' : '0123456789');
  if (allowed.lower) runs.push('abcdefghijklmnopqrstuvwxyz');
  if (allowed.upper) runs.push('ABCDEFGHIJKLMNOPQRSTUVWXYZ');
  for (const run of runs) if (run.length >= length) return Array.from(run).slice(0, length);
  return null;
}

/* Build a PIN that breaks `target` and respects the other rules as far as possible. */
function buildExample(target, f) {
  const allowed = allowedClasses(f.allowedCharset);
  const pool = orderedPool(allowed);
  if (!pool.length) return null;
  let chars;

  if (target === 'adjacent') {
    chars = new Array(f.maxAdjacentRepeat + 1).fill(pool[0]);
  } else if (target === 'occurrences') {
    chars = [pool[0]];
    for (let i = 0; i < f.maxOccurrences; i++) {
      const filler = pickFiller(chars, pool);
      if (filler === null) return null;
      chars.push(filler, pool[0]);
    }
  } else if (target === 'sequence') {
    chars = runOf(allowed, f.maxSequenceLength + 1);
    if (!chars) return null;
  } else if (target === 'block') {
    const block = [];
    for (let i = 0; i < f.maxRepeatedBlockSize + 1; i++) {
      const filler = pickFiller(block, pool);
      if (filler === null) return null;
      block.push(filler);
    }
    chars = block.concat(block);
  } else {
    return null;
  }

  // Add the required classes, then pad to the minimum length.
  const required = requiredClasses(f.requiredTypesMask);
  CLASS_ORDER.forEach((cls) => {
    if (required[cls] && allowed[cls] && !chars.some((c) => classOf(c) === cls)) {
      const filler = pickFiller(chars, POOLS[cls]);
      if (filler !== null) chars.push(filler);
    }
  });
  while (chars.length < f.effMin) {
    const filler = pickFiller(chars, pool);
    if (filler === null) break;
    chars.push(filler);
  }

  const pin = chars.join('');
  return violations(pin, f).indexOf(target) >= 0 ? pin : null;
}

/* ------------------------------------------------------------------ */
/* Description (rules shown to the user)                               */
/* ------------------------------------------------------------------ */
function describeV1(policy) {
  const R = STRINGS.rules;
  const f = policy.fields;
  const rules = [];

  rules.push({ id: 'length', kind: 'rule', title: R.length.title, text: R.length.text(f.effMin, f.effMax) });

  // Allowed characters
  const cs = f.allowedCharset;
  let charText;
  if (cs === 0 || (cs & CHARSET.ANY)) {
    charText = R.characters.any;
  } else {
    const parts = [];
    if (cs & CHARSET.DIGIT) parts.push(R.characters.digit);
    if (cs & CHARSET.LOWER) parts.push(R.characters.lower);
    if (cs & CHARSET.UPPER) parts.push(R.characters.upper);
    if (cs & CHARSET.ASCII) parts.push(R.characters.ascii);
    if (cs & CHARSET.LATIN1) parts.push(R.characters.latin1);
    charText = R.characters.some(joinAnd(parts));
  }
  rules.push({ id: 'characters', kind: 'rule', title: R.characters.title, text: charText });

  if (!f.complexity) {
    rules.push({ id: 'noOther', kind: 'note', title: R.noOther.title, text: R.noOther.text });
    return rules;
  }

  let others = 0;

  const required = requiredClasses(f.requiredTypesMask);
  const reqItems = ['digit', 'upper', 'lower', 'symbol', 'nonascii']
    .filter((cls) => required[cls])
    .map((cls) => R.required[cls]);
  if (reqItems.length) {
    others++;
    rules.push({ id: 'required', kind: 'rule', title: R.required.title, text: R.required.text(joinAnd(reqItems)) });
  }

  [
    ['adjacent', 'maxAdjacentRepeat'],
    ['occurrences', 'maxOccurrences'],
    ['sequence', 'maxSequenceLength'],
    ['block', 'maxRepeatedBlockSize'],
  ].forEach(([id, key]) => {
    if (f[key] === 0) return;
    others++;
    const rule = { id, kind: 'rule', title: R[id].title, text: R[id].text(f[key]) };
    const example = buildExample(id, f);
    if (example) rule.example = example;
    rules.push(rule);
  });

  if (f.maxDenyListSize > 0) {
    others++;
    if (policy.deny) {
      rules.push({
        id: 'denyList',
        kind: 'rule',
        title: R.denyList.title,
        text: R.denyList.withList(policy.deny.entries.length, policy.deny.name),
        listSummary: R.denyList.summary,
        list: policy.deny.entries.slice(),
      });
    } else {
      rules.push({ id: 'denyList', kind: 'rule', title: R.denyList.title, text: R.denyList.withoutList });
    }
  }

  if (f.activeHistoryDepth > 0) {
    others++;
    rules.push({ id: 'history', kind: 'rule', title: R.history.title, text: R.history.text(f.activeHistoryDepth) });
  }

  if (others === 0) {
    rules.push({ id: 'warning', kind: 'warning', title: R.warning.title, text: R.warning.text });
  }
  return rules;
}

function technicalRowsV1(policy) {
  return V1_FIELDS.map((field, i) => ({
    byte: i + 1,
    name: field.key,
    hex: (policy.bytes[i] < 16 ? '0' : '') + policy.bytes[i].toString(16).toUpperCase() + 'h',
    meaning: STRINGS.fields[field.key],
  }));
}

/* ------------------------------------------------------------------ */
/* Version dispatch: add `2: {...}` here for a future layout           */
/* ------------------------------------------------------------------ */
const VERSIONS = {
  1: { decode: decodeV1, describe: describeV1, technicalRows: technicalRowsV1 },
};

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */
function decode(query) {
  const E = STRINGS.errors;
  const q = query && typeof query === 'object' ? query : {};
  const params = {};
  let bad = false;
  // Technical details are opt-in (tech=1); any other value means off.
  const tech = hasOwn(q, 'tech') && q.tech === '1';

  ['v', 'p', 'd'].forEach((key) => {
    const value = hasOwn(q, key) ? q[key] : undefined;
    if (value === undefined) return;
    if (typeof value !== 'string' || value.length > MAX_RAW_LENGTH) { bad = true; return; }
    params[key] = value;
  });

  if (bad) return { policy: null, errors: [E.badParam], builder: false, tech };
  if (params.v === undefined && params.p === undefined && params.d === undefined) {
    return { policy: null, errors: [], builder: true, tech };
  }

  const version = params.v === undefined ? '1' : params.v;
  if (!hasOwn(VERSIONS, version)) return { policy: null, errors: [E.unsupportedVersion], builder: false, tech };

  const result = VERSIONS[version].decode(params);
  return { policy: result.policy, errors: result.errors, builder: false, tech };
}

function describe(policy) {
  return VERSIONS[policy.version].describe(policy);
}

function technicalRows(policy) {
  return VERSIONS[policy.version].technicalRows(policy);
}

module.exports = { decode, describe, technicalRows, violations, DENY_LISTS, STRINGS };
