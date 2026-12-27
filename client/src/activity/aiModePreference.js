const KEY = 'ars0n.aiMode.openByItself';

export function readOpenByItself() {
  try { return window.localStorage.getItem(KEY) === '1'; } catch { return false; }
}

export function writeOpenByItself(on) {
  try { window.localStorage.setItem(KEY, on ? '1' : '0'); } catch { /* storage is off */ }
}
