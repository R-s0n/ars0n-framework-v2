import { describe, it, expect } from 'vitest';
import { applyTextEdit, indentJsonText } from './rawRequestText';

const compact = (text) => text.replace(/"(?:[^"\\]|\\.)*"|\s+/g, (m) => (m[0] === '"' ? m : ''));

describe('indentJsonText', () => {
  it.each([
    ['an id with 19 digits', '{"id":1234567890123456789,"n":-0,"e":1E400}'],
    ['a number that ends in .0', '{"price":1.0,"x":1.50e+3}'],
    ['a repeated key', '{"role":"user","role":"admin"}'],
    ['unicode escapes', '{"q":"\\u003cb\\u003e \\ud83d \\/ é"}'],
    ['brackets, commas and colons in strings', '{"a":"{[,:]}\\"}","b":["\\\\"]}'],
    ['odd spacing', ' {  "a" :\t1 ,\r\n"b":[ ] , "c" : { } }\n'],
    ['a key named __proto__', '{"__proto__":{"a":1},"2":0,"1":0}'],
  ])('keeps every token of %s', (_, text) => {
    const out = indentJsonText(text);
    expect(compact(out)).toBe(compact(text));
    expect(indentJsonText(out)).toBe(out);
  });

  it('lays plain JSON out as JSON.stringify does', () => {
    const value = { a: 1, b: [], c: {}, d: [1, { e: 'x y', f: null }], g: { h: [true, [false]] } };
    expect(indentJsonText(JSON.stringify(value))).toBe(JSON.stringify(value, null, 2));
    expect(indentJsonText('[1,2]', '\r\n')).toBe('[\r\n  1,\r\n  2\r\n]');
    expect(indentJsonText('"x"')).toBe('"x"');
  });

  it('refuses what is not JSON', () => {
    ['{"a":1,,}', '', '{"a":1', "{'a':1}", '{"a":1}{"b":2}'].forEach((text) => {
      expect(indentJsonText(text)).toBeNull();
    });
  });
});

describe('applyTextEdit', () => {
  const seen = (text) => text.replace(/\r\n|\r/g, '\n');
  // The head has CRLF, the body mixes every kind of line break and ends with one.
  const source = 'POST /a HTTP/1.1\r\nHost: h\r\n\r\n{\n "a": 1,\r\n "b": 2\r}\n';

  it('changes nothing when nothing was typed', () => {
    expect(applyTextEdit(source, seen(source), '\r\n')).toBe(source);
  });

  it('changes only the characters that were typed', () => {
    expect(applyTextEdit(source, seen(source).replace('"a": 1', '"a": 10'), '\r\n'))
      .toBe(source.replace('"a": 1', '"a": 10'));
    expect(applyTextEdit(source, seen(source).replace('Host: h', 'Host: h\nX-A: 1'), '\r\n'))
      .toBe(source.replace('Host: h', 'Host: h\r\nX-A: 1'));
    expect(applyTextEdit(source, seen(source).slice(0, -1), '\r\n')).toBe(source.slice(0, -1));
    expect(applyTextEdit(source, '', '\r\n')).toBe('');
    expect(applyTextEdit('', 'GET / HTTP/1.1\nHost: h', '\r\n')).toBe('GET / HTTP/1.1\r\nHost: h');
  });

  it('gives the right text for any edit', () => {
    let seed = 7;
    const rand = (n) => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed % n; };
    const bits = ['a', '\n', '\r\n', '\r', '"', ' '];
    for (let round = 0; round < 500; round += 1) {
      const text = Array.from({ length: rand(20) }, () => bits[rand(bits.length)]).join('');
      const shown = seen(text);
      const from = rand(shown.length + 1);
      const to = from + rand(shown.length - from + 1);
      const typed = shown.slice(0, from) + ['', 'x', '\n', 'a\n'][rand(4)] + shown.slice(to);
      expect(seen(applyTextEdit(text, typed, '\r\n'))).toBe(typed);
    }
  });
});
