import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rego } from '../src/index.js';
import { base64UrlDecode } from '../src/builtins/base64-hex.js';

function call(name, input) {
  const query = `x := ${name}(input)`;
  return JSON.parse(rego({ query, input: JSON.stringify(input), strict: true }))[0].bindings.x;
}

test('UTF-8 across byte widths and both base64 alphabets', () => {
  const text = '😀é中!';
  assert.equal(call('hex.encode', text), 'f09f9880c3a9e4b8ad21');
  assert.equal(call('hex.decode', 'F09F9880C3A9E4B8AD21'), text);
  assert.equal(call('base64.encode', text), '8J+YgMOp5LitIQ==');
  assert.equal(call('base64url.encode_no_pad', text), '8J-YgMOp5LitIQ');
  assert.equal(call('base64url.decode', '8J-YgMOp5LitIQ'), text);
  assert.equal(call('hex.decode', 'e282'), '��');
});

test('URL helper preserves raw bytes and rejects malformed input', () => {
  assert.deepEqual(base64UrlDecode('_w'), [255]);
  assert.deepEqual(base64UrlDecode('_w=='), [255]);
  assert.equal(base64UrlDecode('_w='), null);
  assert.equal(base64UrlDecode('/w=='), null);
});

test('standard validation and Go padding rules', () => {
  assert.equal(call('base64.is_valid', false), false);
  assert.equal(call('base64.is_valid', 'YQ'), false);
  assert.equal(call('base64.decode', 'Y\rR=\n='), 'a');
});

test('strict errors preserve byte offsets and error precedence', () => {
  for (const [name, input, detail] of [
    ['base64.decode', 'YQ==\n?', 'illegal base64 data at input byte 5'],
    ['base64url.decode', 'a', 'illegal base64url string: a'],
    ['hex.decode', 'abc', 'encoding/hex: odd length hex string'],
    ['hex.decode', 'abg', "encoding/hex: invalid byte: U+0067 'g'"],
  ]) {
    assert.throws(() => call(name, input), {
      name: 'RegoError', code: 'eval_builtin_error', message: `${name}: ${detail}`,
    });
  }
});
