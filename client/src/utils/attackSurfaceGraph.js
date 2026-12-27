// What the attack surface window draws. A company can have thousands of assets, which nobody can read at once,
// so each type is one node with its count until somebody opens it.

/** So few assets are drawn one by one from the start. */
export const OPEN_UP_TO = 40;
/** So many assets of one type are drawn when it is open. */
export const DRAWN_PER_TYPE = 100;

// The types stand on a ring in this order, so that those with links between them are neighbours.
const RING = ['asn', 'network_range', 'ip_address', 'live_web_server', 'fqdn', 'cloud_asset'];

/** The parts of a name between its dots that can be a domain, such as "a.example.com" in "a.example.com.s3.test". */
function namesInside(name) {
  const labels = String(name || '').toLowerCase().split('.');
  const names = [];
  for (let from = 0; from < labels.length; from += 1) {
    for (let to = from + 2; to <= labels.length; to += 1) names.push(labels.slice(from, to).join('.'));
  }
  return names;
}

/** One link for each pair of assets that belong together. */
export function assetLinks(assets) {
  const ids = new Set(assets.map((a) => a.id));
  const domains = new Map();
  const addresses = new Map();
  for (const a of assets) {
    if (a.asset_type === 'fqdn' && a.fqdn) domains.set(a.fqdn.toLowerCase(), a.id);
    if (a.asset_type === 'ip_address' && a.ip_address) addresses.set(a.ip_address, a.id);
  }

  const links = new Map();
  const add = (source, target, type) => {
    if (source === target || !ids.has(source) || !ids.has(target)) return;
    const pair = source < target ? `${source} ${target}` : `${target} ${source}`;
    if (!links.has(pair)) links.set(pair, { source, target, type });
  };
  for (const a of assets) {
    for (const rel of a.relationships || []) add(rel.parent_asset_id, rel.child_asset_id, rel.relationship_type);
  }
  for (const a of assets) {
    if (a.asset_type === 'fqdn') {
      for (const ip of a.resolved_ips || []) add(a.id, addresses.get(ip), 'resolves_to');
    } else if (a.asset_type === 'live_web_server') {
      add(domains.get(String(a.domain || '').toLowerCase()), a.id, 'hosts');
      add(addresses.get(a.ip_address), a.id, 'runs_on');
    } else if (a.asset_type === 'cloud_asset') {
      for (const name of namesInside(a.domain)) add(domains.get(name), a.id, 'cloud_service');
    }
  }
  return [...links.values()];
}

/**
 * The nodes and links to draw. An open type shows its best connected assets around its own node. Links of
 * assets that are not drawn count for the node of their type. `known` keeps the node objects, because the
 * graph library stores their positions in them.
 */
export function graphView({ assets, links, isOpen, known = new Map() }) {
  const types = new Map();
  for (const a of assets) {
    if (!types.has(a.asset_type)) types.set(a.asset_type, []);
    types.get(a.asset_type).push(a);
  }
  const degree = new Map();
  for (const { source, target } of links) {
    degree.set(source, (degree.get(source) || 0) + 1);
    degree.set(target, (degree.get(target) || 0) + 1);
  }

  const nodes = [];
  const groups = [];
  const drawnAs = new Map();
  const drawnLinks = new Map();
  const node = (id, props) => {
    const own = Object.assign(known.get(id) || { id }, props);
    known.set(id, own);
    return own;
  };
  const place = (type) => (RING.includes(type) ? RING.indexOf(type) : RING.length);
  const ring = [...types].sort(([a], [b]) => place(a) - place(b));
  // The assets of an open type stand around it and need room to the next type.
  const mostDrawn = Math.max(0, ...ring.map(([type, all]) => (isOpen(type) ? Math.min(all.length, DRAWN_PER_TYPE) : 0)));
  const radius = ring.length < 2 ? 0 : 150 + 2 * mostDrawn;
  ring.forEach(([type, all], index) => {
    const angle = (index / ring.length) * 2 * Math.PI - Math.PI / 2;
    const x = radius * Math.cos(angle);
    const y = radius * Math.sin(angle);
    const drawn = isOpen(type)
      ? [...all].sort((a, b) => (degree.get(b.id) || 0) - (degree.get(a.id) || 0)).slice(0, DRAWN_PER_TYPE)
      : [];
    const group = node(`type:${type}`, { group: true, type, total: all.length, drawn: drawn.length, x, y, fx: x, fy: y });
    groups.push(group);
    for (const a of all) drawnAs.set(a.id, group.id);
    drawn.forEach((a, i) => {
      drawnAs.set(a.id, a.id);
      const isNew = !known.has(a.id);
      const own = node(a.id, { type, asset: a, label: a.asset_identifier });
      // A new asset starts next to its type instead of flying in from the middle.
      if (isNew) Object.assign(own, { x: x + 40 * Math.cos(i), y: y + 40 * Math.sin(i) });
      nodes.push(own);
      drawnLinks.set(`${group.id} ${a.id}`, { source: group.id, target: a.id, member: true, count: 0 });
    });
  });

  for (const link of links) {
    const source = drawnAs.get(link.source);
    const target = drawnAs.get(link.target);
    if (!source || !target || source === target) continue;
    const pair = source < target ? `${source} ${target}` : `${target} ${source}`;
    const same = drawnLinks.get(pair);
    if (same) same.count += 1;
    else drawnLinks.set(pair, { source, target, type: link.type, count: 1 });
  }
  // The types come last, so that their names are drawn over the assets.
  return { nodes: [...nodes, ...groups], links: [...drawnLinks.values()] };
}
