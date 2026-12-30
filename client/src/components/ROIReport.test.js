import { describe, expect, it } from 'vitest';
import { calculateROIScore, scoreTargetURL } from './ROIReport';

// The server scores with the same rules (roiScore.go), so a rule here has a twin there.
const GATE = { id: 'gateway', label: 'NetScaler gateway', text: 'The page names its product.', points: 15, rare: true, counted: false };
const AWAY = { id: 'away', label: 'Name leads elsewhere', text: 'It leads to 203.0.113.205.', points: 10, rare: false, counted: false };
const CERT = { id: 'mismatch', label: 'Mismatched certificate', text: 'A certificate for another name.', points: 15, rare: false, counted: true };

describe('calculateROIScore with clues', () => {
  const row = { url: 'https://203.0.113.27', status_code: 200 };

  it('adds the clues that no other rule counts, and names them', () => {
    const { score, breakdown } = calculateROIScore({ ...row, has_mismatched_ssl: true, clues: [GATE, AWAY, CERT] });
    expect(score).toBe(15 + 15 + 15 + 10);
    expect(breakdown.filter((b) => b.category === 'clue')).toEqual([
      { label: 'NetScaler gateway: The page names its product.', points: 15, category: 'clue' },
      { label: 'Name leads elsewhere: It leads to 203.0.113.205.', points: 10, category: 'clue' },
    ]);
    expect(breakdown.reduce((n, b) => n + b.points, 0)).toBe(score);
  });

  it('judges a hidden server by the page it shows for its name', () => {
    const by_name_page = {
      status_code: 200,
      title: 'Welcome to nginx',
      http_response_headers: { 'Content-Security-Policy': "default-src 'self'", 'X-Frame-Options': 'DENY' },
      http_response: '<form action="/login"><input type="password"></form>',
    };
    const hidden = { ...row, status_code: 404, title: 'Not found', http_response: '404', by_name_page };
    expect(calculateROIScore(hidden).score).toBe(calculateROIScore({ ...row, ...by_name_page }).score);
    expect(calculateROIScore(hidden).score).toBeGreaterThan(calculateROIScore({ ...hidden, by_name_page: undefined }).score);
    expect(scoreTargetURL(hidden).by_name_page.http_response).toBe('');
    expect(scoreTargetURL(hidden)._roi.score).toBe(calculateROIScore(hidden).score);
  });

  it('takes no points for a sign-in service in front of a server with a rare clue', () => {
    const wall = { ...row, http_response: '<script src="https://northwind.okta.com/x.js"></script>' };
    const penalty = (extra) => calculateROIScore({ ...wall, ...extra }).breakdown.some((b) => b.category === 'ssowall');
    expect(penalty({})).toBe(true);
    expect(penalty({ clues: [AWAY] })).toBe(true);
    expect(penalty({ clues: [GATE] })).toBe(false);
  });

  it('changes nothing for a row without clues', () => {
    expect(calculateROIScore(row).score).toBe(15);
  });
});
