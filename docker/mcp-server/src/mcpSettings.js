// The MCP server section of the Settings window: the on/off switch, how many rows a tool returns and
// how much scan output it shows when the assistant does not ask for a number itself.
//
// Read again every few seconds, so a change in the window takes effect without a restart. When the
// database does not answer, the last known values stay in use.
const FACTORY = Object.freeze({ enabled: true, max_results: 50, result_truncation_length: 3000 });
const TTL_MS = 10000;
const WAIT_MS = 2000;

let current = FACTORY;
let loadedAt = 0;
let loading = null;

async function readRow() {
  const { query } = require('./db');
  const res = await query('SELECT enabled, max_results, result_truncation_length FROM mcp_server_config LIMIT 1');
  return res.rows[0];
}

async function load(read) {
  try {
    const row = await read();
    if (row) {
      current = Object.freeze({
        enabled: row.enabled !== false,
        max_results: positive(row.max_results, FACTORY.max_results),
        result_truncation_length: positive(row.result_truncation_length, FACTORY.result_truncation_length),
      });
    }
  } catch (err) {
    console.error('[MCP] Could not read the MCP server settings:', err.message);
  } finally {
    loadedAt = Date.now();
    loading = null;
  }
}

function positive(value, fallback) {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 ? n : fallback;
}

// Refreshes the cached settings and returns them. A slow database must not hold up every call, so
// this waits a moment at most and then answers with what is known.
async function refreshSettings({ read = readRow, force = false } = {}) {
  if (!force && loadedAt && Date.now() - loadedAt < TTL_MS) return current;
  if (!loading) loading = load(read);
  let timer;
  await Promise.race([loading, new Promise((resolve) => { timer = setTimeout(resolve, WAIT_MS); })]);
  clearTimeout(timer);
  return current;
}

// The row count for a caller that named none. A tool with its own default keeps it, unless the
// setting was lowered below what the server ships with.
function defaultRows(own) {
  const setting = current.max_results;
  if (own === undefined) return setting;
  return setting < FACTORY.max_results ? Math.min(own, setting) : own;
}

// The same for the length of scan output.
function defaultChars(own) {
  const setting = current.result_truncation_length;
  return setting === FACTORY.result_truncation_length ? own : setting;
}

const TURNED_OFF = 'The MCP server is turned off. An admin can turn it on in Settings, under MCP server.';

function _reset(values) {
  current = values ? Object.freeze({ ...FACTORY, ...values }) : FACTORY;
  loadedAt = values ? Date.now() : 0;
  loading = null;
}

module.exports = { FACTORY, TURNED_OFF, refreshSettings, defaultRows, defaultChars, _reset };
