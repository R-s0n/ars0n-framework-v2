import React from 'react';
import { describe, test, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { looksLikeKey, maskSecrets } from './maskSecrets';
import SecretText from '../components/ui/SecretText';

describe('maskSecrets and SecretText (BUILD-SPEC 3.19.1, 3.18 check 23f)', () => {
  beforeEach(() => {
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: vi.fn().mockResolvedValue(undefined) },
    });
  });

  test('looksLikeKey detects API keys and JWTs without matching hostnames or paths', () => {
    expect(looksLikeKey('abc123def456ghi789jkl')).toBe(true);
    expect(looksLikeKey('eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig12345')).toBe(true);
    expect(looksLikeKey('ghp_1234567890abcdef1234567890')).toBe(true);
    expect(looksLikeKey('sk-proj1234567890abcdef')).toBe(true);

    expect(looksLikeKey('api.northwind.example.com')).toBe(false);
    expect(looksLikeKey('https://api.northwind.example/v1/users')).toBe(false);
    expect(looksLikeKey('/usr/share/wordlists/subdomains-top1million.txt')).toBe(false);
    expect(looksLikeKey('two words here')).toBe(false);
    expect(looksLikeKey('ars0n-framework-v2-subfinder-1')).toBe(false);
  });

  test('maskSecrets masks query params, auth headers, custom secretValues, and bare tokens', () => {
    const r1 = maskSecrets('curl "https://api.shodan.io/dns/domain/example.com?key=abc123def456ghi789jkl"');
    expect(r1.masked).toBe('curl "https://api.shodan.io/dns/domain/example.com?key=****"');
    expect(r1.found).toBe(1);

    const r2 = maskSecrets('nuclei -H "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig" -u https://app.example.com');
    expect(r2.masked).toBe('nuclei -H "Authorization: Bearer ****" -u https://app.example.com');
    expect(r2.found).toBe(1);

    const r3 = maskSecrets('httpx -H "X-Custom-BugBounty: hunter-secret-99" -u https://app.example.com', {
      secretValues: ['hunter-secret-99'],
    });
    expect(r3.masked).toBe('httpx -H "X-Custom-BugBounty: ****" -u https://app.example.com');
    expect(r3.found).toBe(1);
  });

  test('SecretText hides Reveal from non-admins and copies masked text until revealed by admin', async () => {
    const cmd = 'curl "https://api.shodan.io/host?key=abc123def456ghi789jkl"';

    const { rerender } = render(<SecretText text={cmd} canReveal={false} />);
    expect(screen.queryByRole('button', { name: 'Reveal' })).toBeNull();
    expect(screen.getByText(/key=\*\*\*\*/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Copy command' }));
    await waitFor(() => {
      expect(navigator.clipboard.writeText).toHaveBeenLastCalledWith(
        'curl "https://api.shodan.io/host?key=****"'
      );
    });

    rerender(<SecretText text={cmd} canReveal />);
    const revealBtn = screen.getByRole('button', { name: 'Reveal' });
    fireEvent.click(revealBtn);
    expect(screen.getByText(/abc123def456ghi789jkl/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Copy command|Copied/ }));
    await waitFor(() => {
      expect(navigator.clipboard.writeText).toHaveBeenLastCalledWith(cmd);
    });
  });
});
