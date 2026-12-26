import React from 'react';
import { render, screen, fireEvent } from '@testing-library/react';
import EndpointScanResultsModal from './EndpointScanResultsModal';

const RESULTS = {
  status: 'success',
  validation: { status: 'success', counts: { valid: 1 } },
  validation_results: [{
    url: 'https://a.example/x', method: 'GET', status: 'valid', reason_code: 'valid.distinct', reason: 'Differs.',
    confidence: 'measured', http_status: 200, falsifier: 'A second control with the same body',
    control_url: 'https://a.example/not-there',
  }],
  investigation: {
    status: 'success',
    target_findings: [{
      kind: 'api_cors_null', severity: 'p1', title: 'Null origin allowed', detail: 'Present on 30 of 40 endpoints.',
      evidence: 'Access-Control-Allow-Origin: null', dedupe_key: 'k',
    }],
    tier1_notes: ['robots.txt was read once'],
    endpoints: [{
      endpoint_id: 'e1', url: 'https://a.example/x', method: 'GET', status_code: 403, technologies: ['nginx', 'React'],
      security_headers: { missing: ['Content-Security-Policy'] },
      signals: [{ severity: 'p2', title: 'Debug header', detail: 'A detail', evidence: 'X-Debug: 1' }],
    }],
  },
};

beforeEach(() => {
  global.fetch = vi.fn(async () => ({ ok: true, json: async () => RESULTS }));
});

const expandFirstRow = () => fireEvent.click(screen.getAllByRole('button', { name: /expand|show details/i })[0]);

test('the Investigate tab lists target-level findings, probe notes and the evidence of each signal', async () => {
  render(<EndpointScanResultsModal show handleClose={() => {}} scopeTargetId="t1" />);
  fireEvent.click(await screen.findByRole('tab', { name: /Investigate/ }));

  expect(await screen.findByText('Null origin allowed')).toBeInTheDocument();
  expect(screen.getByText('p1')).toBeInTheDocument();
  expect(screen.getByText('Present on 30 of 40 endpoints.')).toBeInTheDocument();
  expect(screen.getByText('Access-Control-Allow-Origin: null')).toBeInTheDocument();
  expect(screen.getByText('robots.txt was read once')).toBeInTheDocument();
  expect(screen.getByText('403')).toBeInTheDocument();

  expandFirstRow();
  expect(screen.getByText('X-Debug: 1')).toBeInTheDocument();
  expect(screen.getByText('nginx, React')).toBeInTheDocument();
  expect(screen.getByText('Content-Security-Policy')).toBeInTheDocument();
});

test('a Validate row says what would disprove it and which control it was compared with', async () => {
  render(<EndpointScanResultsModal show handleClose={() => {}} scopeTargetId="t1" />);
  await screen.findByText('Content differs from the not-found control');
  expandFirstRow();
  expect(screen.getByText('A second control with the same body')).toBeInTheDocument();
  expect(screen.getByText('https://a.example/not-there')).toBeInTheDocument();
});

test('redirect targets, assumptions and methods that were not sent are shown', async () => {
  const [row] = RESULTS.validation_results;
  const [endpoint] = RESULTS.investigation.endpoints;
  global.fetch = vi.fn(async () => ({
    ok: true,
    json: async () => ({
      ...RESULTS,
      validation: { ...RESULTS.validation, assumptions: ['The saved session was not checked.'] },
      validation_results: [{ ...row, http_status: 302, location: 'https://a.example/login' }],
      investigation: { ...RESULTS.investigation, endpoints: [{ ...endpoint, method: 'POST', verb_not_replayed: 'POST' }] },
    }),
  }));
  render(<EndpointScanResultsModal show handleClose={() => {}} scopeTargetId="t1" />);
  expect(await screen.findByText('The saved session was not checked.')).toBeInTheDocument();
  expandFirstRow();
  expect(screen.getByText('https://a.example/login')).toBeInTheDocument();

  fireEvent.click(screen.getByRole('tab', { name: /Investigate/ }));
  expandFirstRow();
  expect(screen.getByText('POST not sent, checked with GET')).toBeInTheDocument();
});
