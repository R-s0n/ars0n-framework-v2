import React, { useMemo, useState } from 'react';
import Button from './ui/Button';
import Callout from './ui/Callout';
import DataTable from './ui/DataTable';

// Single source of truth for the capture corpus query language (BUILD-SPEC 3.5.5).
// Matches BuildCaptureFilter in server/utils/replayRequestQuery.go.

export const QUERY_FIELDS = [
  ['method', 'Request method', 'method = POST'],
  ['status', 'Response status code', 'status >= 400'],
  ['host', 'Hostname from the url', 'host ~ proseware'],
  ['domain', 'Same as host', 'domain = api.example.com'],
  ['path', 'Url path, no query string', 'path ^= /api'],
  ['url', 'The whole url', 'url ~ /admin'],
  ['query', 'The raw query string', 'query ~ redirect'],
  ['mime', 'Response mime type', 'mime ~ json'],
  ['ext', 'File extension from the path', 'ext = js'],
  ['body', 'Request body', 'body ~ password'],
  ['resp.body', 'Response body. Recorded bodies only, see the note below', 'resp.body ~ token'],
  ['size', 'Response body length in bytes. Recorded bodies only', 'size > 10000'],
  ['time', 'Request duration in milliseconds', 'time > 2000'],
  ['status_class', 'First digit of the status: 1, 2, 3, 4 or 5', 'status_class = 4'],
  ['resource_type', 'Browser resource type', 'resource_type = xhr'],
  ['initiator', 'What issued the request', 'initiator ~ main.js'],
  ['is_direct', 'On the scope target host itself: true or false', 'is_direct = true'],
  ['graphql', 'GraphQL operation name', 'graphql ~ mutation'],
  ['header.<NAME>', 'A REQUEST header, by name', 'header.cookie ~ session'],
  ['resp.header.<NAME>', 'A RESPONSE header, by name', 'resp.header.server ~ nginx'],
  ['param.<NAME>', 'A GET or POST parameter, by name', 'param.id = 5'],
  ['has:header.<NAME>', 'Presence test on a request header', 'has:header.authorization'],
  ['has:param.<NAME>', 'Presence test on a parameter', 'has:param.debug'],
];

export const QUERY_OPERATORS = [
  ['=', 'Equals, case insensitive', 'method = GET'],
  ['!=', 'Not equals', 'method != GET'],
  ['~', 'Contains, case insensitive', 'host ~ proseware'],
  ['!~', 'Does not contain', 'path !~ /static'],
  ['^=', 'Starts with', 'path ^= /api'],
  ['$=', 'Ends with', 'url $= .json'],
  ['=~', 'Matches a regular expression (RE2)', 'path =~ ^/api/v[0-9]+/'],
  ['>  <  >=  <=', 'Numeric. Valid on status, size, time and status_class', 'size >= 5000'],
];

export const QUERY_EXAMPLES = [
  ['method = POST AND status >= 400', 'Writes that the application rejected.'],
  ['host ~ proseware AND (ext = js OR ext = json)', 'Script and data files on one host.'],
  ['has:header.authorization AND NOT path ^= /static', 'Authenticated requests, minus the asset noise.'],
  ['resp.header.content-type ~ json AND size > 5000', 'Substantial JSON responses.'],
  ['header.cookie ~ session AND method != GET', 'Session-carrying requests that change state.'],
  ['login', 'A bare term. Substring match across url, method and status.'],
  ['status_class = 5 AND time > 2000', 'Server errors that were also slow.'],
  ['path =~ ^/api/v[0-9]+/ AND method != GET', 'Versioned API routes that are not reads.'],
  ['param.id = 5 OR has:param.redirect', 'Object references and redirect parameters.'],
  ['graphql ~ mutation AND resp.body ~ error', 'GraphQL mutations whose response mentioned an error.'],
  ['is_direct = true AND resource_type = xhr', 'XHR traffic on the scope target host itself.'],
  ['path = "/a b/c"', 'Double quotes for any value containing spaces.'],
];

/**
 * Initial query presets declared as data (BUILD-SPEC 3.5.5).
 * Every field referenced here must exist in QUERY_FIELDS.
 */
export const QUERY_PRESETS = Object.freeze([
  Object.freeze({
    key: 'post-errors',
    label: 'POST, 400 and up',
    query: 'method = POST AND status >= 400',
  }),
  Object.freeze({
    key: 'direct-only',
    label: 'Direct only',
    query: 'is_direct = true',
  }),
  Object.freeze({
    key: 'json-bodies',
    label: 'JSON bodies',
    query: 'header.content-type ~ "json"',
  }),
  Object.freeze({
    key: 'auth-headers',
    label: 'Auth headers',
    query: 'header.authorization != ""',
  }),
]);

export function QueryLanguageHelpBody({ onExample, extra = null }) {
  const fieldRows = useMemo(
    () => QUERY_FIELDS.map(([name, meaning, example]) => ({ id: name, name, meaning, example })),
    []
  );
  const operatorRows = useMemo(
    () => QUERY_OPERATORS.map(([symbol, meaning, example]) => ({ id: symbol, symbol, meaning, example })),
    []
  );
  const exampleRows = useMemo(
    () => QUERY_EXAMPLES.map(([example, meaning]) => ({ id: example, example, meaning })),
    []
  );

  const fieldCols = useMemo(
    () => [
      { key: 'name', label: 'Field', type: 'text', mono: true, sortable: false },
      { key: 'meaning', label: 'Meaning', type: 'text', sortable: false },
      { key: 'example', label: 'Example', type: 'text', mono: true, sortable: false },
    ],
    []
  );

  const opCols = useMemo(
    () => [
      { key: 'symbol', label: 'Operator', type: 'text', mono: true, sortable: false },
      { key: 'meaning', label: 'Meaning', type: 'text', sortable: false },
      { key: 'example', label: 'Example', type: 'text', mono: true, sortable: false },
    ],
    []
  );

  const exCols = useMemo(
    () => [
      { key: 'example', label: 'Example', type: 'text', mono: true, wrap: true, sortable: false },
      { key: 'meaning', label: 'Matches', type: 'text', sortable: false },
    ],
    []
  );

  return (
    <div className="af-query-help-body">
      <div className="af-query-help-sec">
        <h4 className="af-drawer-sec-title">Fields (click a row to insert example)</h4>
        <DataTable
          filter={false}
          density="compact"
          columnCap={Infinity}
          maxHeight="14rem"
          columns={fieldCols}
          rows={fieldRows}
          rowKey={(r) => r.id}
          onRowClick={onExample ? (r) => onExample(r.example) : null}
        />
      </div>

      <div className="af-query-help-sec">
        <h4 className="af-drawer-sec-title">Operators</h4>
        <DataTable
          filter={false}
          density="compact"
          columnCap={Infinity}
          maxHeight="12rem"
          columns={opCols}
          rows={operatorRows}
          rowKey={(r) => r.id}
          onRowClick={onExample ? (r) => onExample(r.example) : null}
        />
      </div>

      <div className="af-query-help-sec">
        <h4 className="af-drawer-sec-title">Examples</h4>
        <DataTable
          filter={false}
          density="compact"
          columnCap={Infinity}
          maxHeight="14rem"
          columns={exCols}
          rows={exampleRows}
          rowKey={(r) => r.id}
          onRowClick={onExample ? (r) => onExample(r.example) : null}
        />
      </div>

      <Callout tone="info" compact>
        Combine clauses with <code>AND</code>, <code>OR</code>, <code>NOT</code>, and parentheses.
        Use double quotes for values containing spaces. Response body filters (<code>size</code>,{' '}
        <code>resp.body</code>) cover captures whose response body was recorded.
      </Callout>

      {extra}
    </div>
  );
}

function QueryLanguageHelp({ onExample, extra = null, variant = 'disclosure' }) {
  const [open, setOpen] = useState(false);

  if (variant === 'popover') {
    return <QueryLanguageHelpBody onExample={onExample} extra={extra} />;
  }

  return (
    <div className="af-query-help-disclosure">
      <Button
        tier="ghost"
        size="sm"
        icon={open ? 'bi-chevron-down' : 'bi-question-circle'}
        aria-expanded={open}
        onClick={() => setOpen((prev) => !prev)}
      >
        Query help
      </Button>
      {open && (
        <div className="af-query-help-inline">
          <QueryLanguageHelpBody onExample={onExample} extra={extra} />
        </div>
      )}
    </div>
  );
}

export default QueryLanguageHelp;
