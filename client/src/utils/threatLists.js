// The server stores the steps and controls of a threat as text. The app and the MCP server write JSON,
// but the API takes any text, so what is not JSON is shown as it is and never lost.
function parseList(value) {
  if (Array.isArray(value)) return value;
  if (!value) return [];
  try {
    const parsed = JSON.parse(value);
    if (Array.isArray(parsed)) return parsed;
    return parsed === null ? [] : [String(value)];
  } catch {
    return String(value).split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  }
}

export const threatSteps = (value) => parseList(value).map((step) => (typeof step === 'string' ? step : JSON.stringify(step)));

export const threatControls = (value) => parseList(value).map((item) => (item && typeof item === 'object'
  ? { control: item.control || '', explanation: item.explanation || '' }
  : { control: String(item), explanation: '' }));
