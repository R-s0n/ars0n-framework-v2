import { describe, expect, test } from 'vitest';
import { DRAWN_PER_TYPE, assetLinks, graphView } from './attackSurfaceGraph';

const domain = (id, name, rest = {}) => ({ id, asset_type: 'fqdn', asset_identifier: name, fqdn: name, ...rest });
const address = (id, ip) => ({ id, asset_type: 'ip_address', asset_identifier: ip, ip_address: ip });

describe('the links of the attack surface graph', () => {
  test('come from the server and from what the assets have in common, once for each pair', () => {
    const assets = [
      domain('d1', 'www.shop.test', { resolved_ips: ['192.0.2.1'] }),
      domain('d2', 'shop.test'),
      address('i1', '192.0.2.1'),
      { id: 's1', asset_type: 'live_web_server', domain: 'www.shop.test', ip_address: '192.0.2.1' },
      { id: 'c1', asset_type: 'cloud_asset', domain: 'assets.shop.test.s3.cloud.test' },
      { id: 'c2', asset_type: 'cloud_asset', domain: 'notshop.test' },
      {
        id: 'n1', asset_type: 'network_range',
        relationships: [
          { parent_asset_id: 'd1', child_asset_id: 'i1', relationship_type: 'resolves_to' },
          { parent_asset_id: 'n1', child_asset_id: 'i1', relationship_type: 'contains' },
          { parent_asset_id: 'n1', child_asset_id: 'gone', relationship_type: 'contains' },
        ],
      },
    ];
    expect(assetLinks(assets).map((l) => `${l.source} ${l.type} ${l.target}`)).toEqual([
      'd1 resolves_to i1', 'n1 contains i1', 'd1 hosts s1', 'i1 runs_on s1', 'd2 cloud_service c1',
    ]);
  });

  test('of thousands of assets are found at once', () => {
    const assets = [];
    for (let i = 0; i < 5000; i += 1) {
      assets.push(domain(`d${i}`, `h${i}.test`, { resolved_ips: [`ip${i}`] }), address(`i${i}`, `ip${i}`));
    }
    const started = performance.now();
    expect(assetLinks(assets)).toHaveLength(5000);
    expect(performance.now() - started).toBeLessThan(1000);
  });
});

describe('the graph', () => {
  const assets = [domain('d1', 'a.test'), domain('d2', 'b.test'), address('i1', '192.0.2.1'), address('i2', '192.0.2.2')];
  const links = [
    { source: 'd1', target: 'i1', type: 'resolves_to' },
    { source: 'd2', target: 'i1', type: 'resolves_to' },
    { source: 'd2', target: 'i2', type: 'resolves_to' },
  ];
  const drawn = (view) => view.links.map((l) => `${l.source} ${l.target} ${l.count}`);

  test('counts the links between closed types', () => {
    const view = graphView({ assets, links, isOpen: () => false });
    expect(view.nodes.map((n) => n.id)).toEqual(['type:ip_address', 'type:fqdn']);
    expect(drawn(view)).toEqual(['type:fqdn type:ip_address 3']);
  });

  test('draws the assets of an open type and links them to the closed one', () => {
    const view = graphView({ assets, links, isOpen: (type) => type === 'fqdn' });
    // The best connected one comes first.
    expect(view.nodes.map((n) => n.id)).toEqual(['d2', 'd1', 'type:ip_address', 'type:fqdn']);
    expect(drawn(view)).toEqual(['type:fqdn d2 0', 'type:fqdn d1 0', 'd1 type:ip_address 1', 'd2 type:ip_address 2']);
  });

  test('draws a limited number, and leaves out links to assets that a filter hides', () => {
    const many = Array.from({ length: DRAWN_PER_TYPE + 20 }, (_, i) => domain(`m${i}`, `m${i}.test`));
    const view = graphView({ assets: many, links, isOpen: () => true });
    expect(view.nodes).toHaveLength(DRAWN_PER_TYPE + 1);
    expect(view.nodes.at(-1)).toMatchObject({ total: DRAWN_PER_TYPE + 20, drawn: DRAWN_PER_TYPE });
    expect(view.links.every((l) => l.member)).toBe(true);
  });

  test('keeps the places of the nodes, and starts new ones next to their type', () => {
    const known = new Map();
    const { nodes } = graphView({ assets, links, isOpen: () => true, known });
    const first = nodes[0];
    const group = nodes.find((n) => n.group && n.type === first.type);
    expect(Math.hypot(first.x - group.x, first.y - group.y)).toBeCloseTo(40);
    first.x = 7;
    graphView({ assets, links, isOpen: () => false, known });
    const again = graphView({ assets, links, isOpen: () => true, known });
    expect(again.nodes[0]).toBe(first);
    expect(first.x).toBe(7);
  });

  test('has room between the types, and more when one is open', () => {
    const many = [address('i1', '192.0.2.1'), ...Array.from({ length: 90 }, (_, i) => domain(`m${i}`, `m${i}.test`))];
    const gap = (isOpen) => {
      const [a, b] = graphView({ assets: many, links: [], isOpen }).nodes.filter((n) => n.group);
      return Math.hypot(a.x - b.x, a.y - b.y);
    };
    expect(gap(() => false)).toBeGreaterThan(200);
    expect(gap(() => true)).toBeGreaterThan(2 * gap(() => false));
  });
});
