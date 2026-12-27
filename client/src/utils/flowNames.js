// How a flow is called on screen. The server fills an empty name with a placeholder, so an unnamed
// flow is called by the request that started it, for example "GET /login".
export const DEFAULT_DETECTED_FLOW_NAME = '(Automated Flow Detected)';
const PLACEHOLDER_NAMES = [DEFAULT_DETECTED_FLOW_NAME, '(Untitled Built Flow)'];

export function isPlaceholderFlowName(name) {
  return PLACEHOLDER_NAMES.includes(String(name == null ? '' : name).trim());
}

// 'built' (steps made in the flow builder) or 'detected' (read from recorded requests). A server that
// does not send the kind is judged by the id: a detected flow has three parts joined with ~, so an id is
// never checked as a UUID. A link to a flow carries the same facts as flow_kind and flow_id.
export function flowKindOf(flow) {
  if (!flow) return '';
  const kind = String(flow.kind || flow.flow_kind || '').trim().toLowerCase();
  if (kind === 'built' || kind === 'detected') return kind;
  return String(flow.id || flow.flow_id || '').split('~').length === 3 ? 'detected' : 'built';
}

// The name somebody chose, or an empty string.
export function givenFlowName(flow) {
  const name = String((flow && flow.name) || '').trim();
  return isPlaceholderFlowName(name) ? '' : name;
}

// The label of a built flow says where it came from and is not a request, so it is no title.
export function flowTitle(flow) {
  const name = givenFlowName(flow);
  if (name) return name;
  const label = String((flow && flow.label) || '').trim();
  return (flowKindOf(flow) === 'detected' && label) || 'Flow without a name';
}
