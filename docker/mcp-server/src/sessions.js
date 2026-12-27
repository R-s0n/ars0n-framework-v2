// The open /mcp sessions. A client that is killed never sends DELETE, so each one it leaves behind
// is closed once nothing has used it for two hours.
const IDLE_MS = 2 * 60 * 60 * 1000;
const SWEEP_MS = 5 * 60 * 1000;

function createSessionStore({ idleMs = IDLE_MS, now = Date.now } = {}) {
  const sessions = new Map();

  return {
    get size() { return sessions.size; },
    get: (id) => sessions.get(String(id)),
    delete: (id) => sessions.delete(String(id)),
    add(id, entry) {
      sessions.set(String(id), { ...entry, lastSeen: now(), open: 0 });
    },

    // Counts a request as use until its response is closed. A client that listens on GET /mcp keeps
    // that response open, so a quiet but connected client is never idle.
    track(id, res) {
      const entry = sessions.get(String(id));
      if (!entry) return;
      entry.open += 1;
      entry.lastSeen = now();
      res.on('close', () => {
        entry.open -= 1;
        entry.lastSeen = now();
      });
    },

    async closeIdle() {
      const cutoff = now() - idleMs;
      const idle = [...sessions].filter(([, entry]) => entry.open === 0 && entry.lastSeen < cutoff);
      for (const [id, entry] of idle) {
        sessions.delete(id);
        try {
          await entry.transport.close();
        } catch (err) {
          console.error('[MCP] Closing an idle session failed:', err.message);
        }
      }
      return idle.length;
    },

    // unref, so the timer never keeps the process alive on its own.
    startSweep(everyMs = SWEEP_MS) {
      return setInterval(() => { this.closeIdle(); }, everyMs).unref();
    },
  };
}

module.exports = { createSessionStore, IDLE_MS };
