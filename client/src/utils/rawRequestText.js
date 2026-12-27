// Helpers for editing raw HTTP requests without changing a byte that nobody typed.

// Lays JSON out over several lines. Only the white space between the tokens changes: strings, numbers
// and repeated keys stay as they are, which JSON.parse and JSON.stringify do not promise (a 19 digit
// id comes back rounded). Returns null when the text is not JSON.
export function indentJsonText(text, newline = '\n') {
  const source = String(text == null ? '' : text);
  try { JSON.parse(source); } catch { return null; }
  const tokens = source.match(/"[^"\\]*(?:\\[\s\S][^"\\]*)*"|[{}[\],:]|[^\s{}[\],:"]+/g) || [];
  const out = [];
  let depth = 0;
  const line = () => out.push(newline, '  '.repeat(depth));
  tokens.forEach((token, i) => {
    if (token === '{' || token === '[') {
      out.push(token);
      depth += 1;
      if (tokens[i + 1] !== '}' && tokens[i + 1] !== ']') line();
    } else if (token === '}' || token === ']') {
      depth -= 1;
      if (tokens[i - 1] !== '{' && tokens[i - 1] !== '[') line();
      out.push(token);
    } else if (token === ',') {
      out.push(token);
      line();
    } else {
      out.push(token === ':' ? ': ' : token);
    }
  });
  return out.join('');
}

// A text area gives every line break back as \n. This puts the edit into the text it was made in, so
// the line breaks that were not touched keep their own form. New ones get `newline`.
export function applyTextEdit(source, typed, newline = '\n') {
  const text = String(source == null ? '' : source);
  const next = String(typed == null ? '' : typed).replace(/\r\n|\r/g, '\n');
  // at[i] is where character i of the text area's text starts in the source.
  const shown = [];
  const at = [];
  for (let i = 0; i < text.length; i += 1) {
    at.push(i);
    if (text[i] === '\r') {
      shown.push('\n');
      if (text[i + 1] === '\n') i += 1;
    } else {
      shown.push(text[i]);
    }
  }
  at.push(text.length);

  let start = 0;
  while (start < shown.length && start < next.length && shown[start] === next[start]) start += 1;
  let end = 0;
  while (end < shown.length - start && end < next.length - start
    && shown[shown.length - 1 - end] === next[next.length - 1 - end]) end += 1;
  return text.slice(0, at[start])
    + next.slice(start, next.length - end).replace(/\n/g, newline)
    + text.slice(at[shown.length - end]);
}
