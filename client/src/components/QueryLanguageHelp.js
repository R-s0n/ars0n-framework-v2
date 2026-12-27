import React, { useMemo, useState } from 'react';
import Button from './ui/Button';
import Callout from './ui/Callout';
import DataTable from './ui/DataTable';

// Single source of truth for the capture corpus query language (BUILD-SPEC 3.5.5).
// Matches BuildCaptureFilter in server/utils/replayRequestQuery.go.

export const QUERY_FIELDS = [
  ['method', 'Request method', 'method = POST'],
  ['status', 'Response status code', 'status >= 400'],
  ['host', 'Host name', 'host ~ example.com'],
  ['domain', 'Same as host', 'domain = api.example.com'],
  ['path', 'Path, without the query string', 'path ^= /api'],
  ['url', 'The whole address', 'url ~ /admin'],
  ['query', 'The raw query string', 'query ~ redirect'],
  ['mime', 'Response mime type', 'mime ~ json'],
  ['ext', 'File extension from the path', 'ext = js'],
  ['body', 'Request body', 'body ~ password'],
  ['resp.body', 'Response body, where it was recorded', 'resp.body ~ token'],
  ['size', 'Length of the response body in bytes, where it was recorded', 'size > 10000'],
  ['time', 'Request duration in milliseconds', 'time > 2000'],
  ['status_class', 'First digit of the status: 1, 2, 3, 4 or 5', 'status_class = 4'],
  ['resource_type', 'Browser resource type', 'resource_type = xhr'],
  ['initiator', 'What started the request', 'initiator ~ main.js'],
  ['is_direct', 'Sent to the host of the target itself: true or false', 'is_direct = true'],
  ['graphql', 'GraphQL operation name', 'graphql ~ mutation'],
  ['header.<NAME>', 'A request header, by name', 'header.cookie ~ session'],
  ['resp.header.<NAME>', 'A response header, by name', 'resp.header.server ~ nginx'],
  ['param.<NAME>', 'A GET or POST parameter, by name', 'param.id = 5'],
  ['has:header.<NAME>', 'The request has this header', 'has:header.authorization'],
  ['has:param.<NAME>', 'The request has this parameter', 'has:param.debug'],
];

export const QUERY_OPERATORS = [
  ['=', 'Equals, case insensitive', 'method = GET'],
  ['!=', 'Not equals', 'method != GET'],
  ['~', 'Contains, case insensitive', 'host ~ example.com'],
  ['!~', 'Does not contain', 'path !~ /static'],
  ['^=', 'Starts with', 'path ^= /api'],
  ['$=', 'Ends with', 'url $= .json'],
  ['=~', 'Matches a regular expression (RE2)', 'path =~ ^/api/v[0-9]+/'],
  ['>  <  >=  <=', 'Numeric. Valid on status, size, time and status_class', 'size >= 5000'],
];

export const QUERY_EXAMPLES = [
  ['method = POST AND status >= 400', 'Writes that the application refused.'],
  ['host ~ example.com AND (ext = js OR ext = json)', 'Script and data files on one host.'],
  ['has:header.authorization AND NOT path ^= /static', 'Signed-in requests, without static files.'],
  ['resp.header.content-type ~ json AND size > 5000', 'Large JSON responses.'],
  ['header.cookie ~ session AND method != GET', 'Requests with a session that may change data.'],
  ['login', 'A word alone. It searches the address, the method and the status.'],
  ['status_class = 5 AND time > 2000', 'Slow server errors.'],
  ['path =~ ^/api/v[0-9]+/ AND method != GET', 'Versioned API routes that are not reads.'],
  ['param.id = 5 OR has:param.redirect', 'Requests with an ID of 5, or with a redirect parameter.'],
  ['graphql ~ mutation AND resp.body ~ error', 'GraphQL mutations whose response mentioned an error.'],
  ['is_direct = true AND resource_type = xhr', 'Script requests to the host of the target itself.'],
  ['path = "/a b/c"', 'Use double quotes for a value with spaces.'],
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
      { key: 'meaning', label: 'Meaning', type: 'text', wrap: true, sortable: false },
      { key: 'example', label: 'Example', type: 'text', mono: true, sortable: false },
    ],
    []
  );

  const opCols = useMemo(
    () => [
      { key: 'symbol', label: 'Operator', type: 'text', mono: true, sortable: false },
      { key: 'meaning', label: 'Meaning', type: 'text', wrap: true, sortable: false },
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
        <h4 className="af-drawer-sec-title">Fields</h4>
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
        {onExample && 'Click a row to use its example. '}
        Join parts with <code>AND</code>, <code>OR</code>, <code>NOT</code> and brackets.{' '}
        <code>size</code> and <code>resp.body</code> only find requests whose response body was recorded.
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
