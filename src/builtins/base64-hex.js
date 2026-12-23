// L070-base64-hex. Keep bytes separate from Rego strings until the builtin boundary.
import { builtinError, operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';

const COMMON = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const STANDARD = COMMON + '+/';
const URL_SAFE = COMMON + '-_';
const HEX = '0123456789abcdef';

function utf8(text) {
  const bytes = [];
  for (const ch of text) {
    const n = ch.codePointAt(0);
    if (n < 128) {
      bytes.push(n);
      continue;
    }
    const count = n < 2048 ? 1 : n < 65536 ? 2 : 3;
    bytes.push((256 - (128 >> count)) | (n >> (6 * count)));
    for (let k = count - 1; k >= 0; k--) bytes.push(128 | ((n >> (6 * k)) & 63));
  }
  return bytes;
}

// Go consumes just one byte for each malformed rune, even for truncated sequences.
function readRune(bytes, i) {
  const first = bytes[i];
  if (first < 128) return [first, 1];
  if (first < 194 || first > 244) return [0xfffd, 1];
  const size = first < 224 ? 2 : first < 240 ? 3 : 4;
  let point = first & (127 >> size);
  for (let j = 1; j < size; j++) {
    const byte = bytes[i + j];
    if ((byte & 192) !== 128) return [0xfffd, 1];
    point = point * 64 + (byte & 63);
  }
  if ((size === 3 && point < 2048) || (size === 4 && point < 65536) ||
      (point >= 0xd800 && point <= 0xdfff) || point > 0x10ffff) return [0xfffd, 1];
  return [point, size];
}

function asString(bytes) {
  let result = '';
  for (let i = 0; i < bytes.length;) {
    const [point, size] = readRune(bytes, i);
    result += String.fromCodePoint(point);
    i += size;
  }
  return result;
}

function encode64(text, alphabet, pad = true) {
  let result = '';
  let bits = 0;
  let pending = 0;
  for (const byte of utf8(text)) {
    pending = (pending << 8) | byte;
    bits += 8;
    while (bits >= 6) {
      bits -= 6;
      result += alphabet[(pending >> bits) & 63];
    }
  }
  if (bits) result += alphabet[(pending << (6 - bits)) & 63];
  return pad ? result.padEnd(Math.ceil(result.length / 4) * 4, '=') : result;
}

function corrupt(index) {
  return { error: `illegal base64 data at input byte ${index}` };
}

function skipLines(input, i) {
  while (input[i] === 10 || input[i] === 13) i++;
  return i;
}

// Preserve offsets in the original input, including CR/LF skipped by Go's decoder.
function finish(input, i, digits, bytes) {
  if (digits < 2) return corrupt(i);
  let next = skipLines(input, i + 1);
  if (digits === 2) {
    if (next === input.length) return corrupt(next);
    if (input[next] !== 61) return corrupt(next - 1);
    next = skipLines(input, next + 1);
  }
  return next === input.length ? { bytes } : corrupt(next);
}

function decode64(text, alphabet) {
  const input = utf8(text);
  if (alphabet === URL_SAFE && !text.endsWith('=')) {
    if (input.length % 4 === 1) return { error: `illegal base64url string: ${text}` };
    while (input.length % 4) input.push(61);
  }
  const bytes = [];
  let digits = 0;
  let pending = 0;
  for (let i = 0; i < input.length; i++) {
    const byte = input[i];
    if (byte === 10 || byte === 13) continue;
    if (byte === 61) return finish(input, i, digits, bytes);
    const value = alphabet.indexOf(String.fromCharCode(byte));
    if (value < 0) return corrupt(i);
    pending = (pending << 6) | value;
    if (digits) bytes.push((pending >> (6 - digits * 2)) & 255);
    digits = (digits + 1) % 4;
  }
  return digits ? corrupt(input.length - digits) : { bytes };
}

export function base64UrlDecode(text) {
  return decode64(text, URL_SAFE).bytes ?? null;
}

function decodeString(name, text, alphabet) {
  const { bytes, error } = decode64(text, alphabet);
  if (error) throw builtinError(name, error);
  return asString(bytes);
}

function encodeHex(text) {
  let result = '';
  for (const byte of utf8(text)) result += HEX[byte >> 4] + HEX[byte & 15];
  return result;
}

function hexDigit(byte) {
  const ch = String.fromCharCode(byte);
  const digit = HEX.indexOf(ch.toLowerCase());
  if (digit >= 0) return digit;
  // Go's %#U includes the quoted character only for printable bytes.
  const printable = (byte >= 32 && byte <= 126) || (byte >= 161 && byte !== 173);
  const code = byte.toString(16).toUpperCase().padStart(4, '0');
  throw builtinError('hex.decode', `encoding/hex: invalid byte: U+${code}${printable ? " '" + ch + "'" : ''}`);
}

function decodeHex(text) {
  const input = utf8(text);
  const bytes = [];
  for (let i = 0; i < input.length; i += 2) {
    const high = hexDigit(input[i]);
    if (i + 1 === input.length) throw builtinError('hex.decode', 'encoding/hex: odd length hex string');
    bytes.push(high * 16 + hexDigit(input[i + 1]));
  }
  return asString(bytes);
}

function unary(name, transform) {
  defineBuiltin(name, { fn: ([value]) => transform(operandOf(name, 1, value, 'string'), name) });
}

unary('base64.encode', (text) => encode64(text, STANDARD));
unary('base64.decode', (text, name) => decodeString(name, text, STANDARD));
defineBuiltin('base64.is_valid', {
  fn: ([value]) => typeof value === 'string' && !decode64(value, STANDARD).error,
});
unary('base64url.encode', (text) => encode64(text, URL_SAFE));
unary('base64url.encode_no_pad', (text) => encode64(text, URL_SAFE, false));
unary('base64url.decode', (text, name) => decodeString(name, text, URL_SAFE));
unary('hex.encode', encodeHex);
unary('hex.decode', decodeHex);
