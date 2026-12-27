import jsyaml from 'js-yaml';

// Reads an OpenAPI 3 or Swagger 2 file and builds the requests that it describes.
//
//   readApiFile(text)          the endpoints, and the address the file gives for the API
//   buildApiRequest(endpoint)  one request: method, full URL, headers and body text

const METHODS = ['get', 'post', 'put', 'patch', 'delete', 'options', 'head'];
// The default YAML rules turn 2026-01-01 into a date object, and an example has to stay as written.
const YAML_RULES = jsyaml.CORE_SCHEMA.extend({ implicit: [jsyaml.types.merge] });
const FORM = 'application/x-www-form-urlencoded';
const BOUNDARY = '----ExampleBoundary7MA4YWxkTrZu0gW';
// Enough for any real body, and an end for schemas that point at each other in many ways.
const MAX_VALUES = 3000;
const MAX_DEPTH = 10;

const SAMPLE_TEXT = {
  date: '2026-01-01',
  'date-time': '2026-01-01T00:00:00Z',
  time: '00:00:00Z',
  uuid: '00000000-0000-4000-8000-000000000001',
  email: 'user@example.com',
  uri: 'https://example.com/',
  url: 'https://example.com/',
  hostname: 'example.com',
  ipv4: '192.0.2.1',
  ipv6: '2001:db8::1',
  byte: 'ZXhhbXBsZQ==',
  binary: 'example file',
};

const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const isAbsolute = (url) => /^https?:\/\/[^/?#{}\s]+([/?#]|$)/i.test(url);
const asText = (v) => (v !== null && typeof v === 'object' ? JSON.stringify(v) : String(v));
const firstExample = (examples, deref) => (isObject(examples) ? deref(Object.values(examples)[0])?.value : undefined);

/** The address as it goes in front of a path, or '' when it is not one. */
export function cleanBaseUrl(text) {
  const given = String(text || '').trim();
  const url = /^[a-z][a-z0-9+.-]*:\/\//i.test(given) ? given : `https://${given}`;
  try {
    return isAbsolute(url) && new URL(url).host ? url.replace(/\/+$/, '') : '';
  } catch {
    return '';
  }
}

function serverAddress(server) {
  return String(server?.url || '').replace(/\{([^}]+)\}/g, (all, name) => {
    const variable = server.variables?.[name];
    return String(variable?.default ?? variable?.enum?.[0] ?? all);
  });
}

// A value that the file itself gives for a schema.
function givenValue(schema) {
  if (schema.const !== undefined) return schema.const;
  if (schema.example !== undefined) return schema.example;
  if (Array.isArray(schema.examples) && schema.examples.length > 0) return schema.examples[0];
  if (schema['x-example'] !== undefined) return schema['x-example'];
  if (schema.default !== undefined) return schema.default;
  return Array.isArray(schema.enum) ? schema.enum.find((v) => v !== null) : undefined;
}

function typeOf(schema) {
  const type = Array.isArray(schema.type) ? schema.type.find((t) => t !== 'null') : schema.type;
  if (type) return type;
  if (schema.properties) return 'object';
  return schema.items ? 'array' : 'string';
}

const isFile = (schema) => schema.type === 'file' || schema.format === 'binary'
  || (Boolean(schema.contentMediaType) && !schema.contentEncoding);

function sampleNumber(schema) {
  const { minimum, maximum, exclusiveMinimum: above } = schema;
  if (typeof above === 'number') return Math.floor(above) + 1;
  if (typeof minimum === 'number') return above === true ? minimum + 1 : minimum;
  return typeof maximum === 'number' && maximum < 1 ? maximum : 1;
}

function sampleString(schema, name) {
  let text = SAMPLE_TEXT[schema.format] ?? `example_${name}`;
  if (schema.maxLength > 0) text = text.slice(0, schema.maxLength);
  return text.padEnd(Math.min(schema.minLength || 0, 1000), 'x');
}

// Everything that has to look things up in the file.
function schemaReader(spec) {
  let unresolved = false;
  let left = MAX_VALUES;

  // Follows "$ref" inside the file. In 3.1 other keys may stand next to it, and they win.
  const deref = (node, depth = 0) => {
    if (typeof node?.$ref !== 'string') return node;
    const { $ref, ...rest } = node;
    const target = $ref.startsWith('#/') && depth < MAX_DEPTH
      ? $ref.slice(2).split('/').reduce(
        (at, key) => at?.[decodeURIComponent(key).replace(/~1/g, '/').replace(/~0/g, '~')], spec)
      : undefined;
    if (!isObject(target)) {
      unresolved = true;
      return rest;
    }
    return { ...deref(target, depth + 1), ...rest };
  };

  // One plain schema out of $ref, allOf and the first choice of oneOf or anyOf.
  const flat = (node, depth = 0) => {
    const schema = deref(node);
    if (!isObject(schema)) return {};
    const { allOf, oneOf, anyOf, ...rest } = schema;
    const choice = (oneOf || anyOf || []).find((s) => s?.type !== 'null');
    if (depth > MAX_DEPTH) return rest;
    return [...(allOf || []), ...(choice ? [choice] : [])]
      .map((part) => flat(part, depth + 1))
      .reduce((all, part) => ({
        ...part,
        ...all,
        ...(all.properties || part.properties ? { properties: { ...all.properties, ...part.properties, ...all.properties } } : {}),
        required: [...[all.required].flat(), ...[part.required].flat()].filter((key) => typeof key === 'string'),
      }), rest);
  };

  const sample = (node, name, open = []) => {
    left -= 1;
    if (left < 0 || open.length > MAX_DEPTH || (node?.$ref && open.includes(node.$ref))) return undefined;
    const schema = flat(node);
    const given = givenValue(schema);
    if (given !== undefined) return given;
    if (isFile(schema)) return SAMPLE_TEXT.binary;
    const inside = [...open, node?.$ref || ''];
    switch (typeOf(schema)) {
      case 'object': {
        const entries = Object.entries(schema.properties || {})
          .filter(([, prop]) => !flat(prop).readOnly)
          .map(([key, prop]) => [key, sample(prop, key, inside)]);
        return Object.fromEntries(entries.filter(([, value]) => value !== undefined));
      }
      case 'array': {
        const item = schema.items ? sample(schema.items, name, inside) : undefined;
        return item === undefined ? [] : [item];
      }
      case 'integer':
      case 'number':
        return sampleNumber(schema);
      case 'boolean':
        return false;
      case 'null':
        return null;
      default:
        return sampleString(schema, name);
    }
  };

  return {
    deref,
    flat,
    // Starts a new endpoint: a fresh limit, and no memory of parts that are missing.
    start: () => { unresolved = false; left = MAX_VALUES; },
    sample,
    isIncomplete: () => unresolved,
  };
}

// Whether the person has to say the value: it is required and the file gives none.
function askFor(where, name, required, schema, sample, description) {
  const type = typeOf(schema);
  if (!required || givenValue(schema) !== undefined || isFile(schema)) return null;
  if (!['string', 'integer', 'number'].includes(type)) return null;
  return { key: `${where}:${name}`, name, where, type, sample, description: description || schema.description || '' };
}

const typed = (input, text) => (input.type !== 'string' && Number.isFinite(Number(text)) ? Number(text) : text);

// The name and value pairs of one parameter or form field, already encoded.
function encodedPairs({ name, style = 'form', explode = style === 'form', allowReserved }, value, encode = encodeURIComponent) {
  const enc = (v) => (allowReserved ? encodeURI(asText(v)).replace(/[&#+]/g, encodeURIComponent) : encode(asText(v)));
  const key = encode(name);
  if (Array.isArray(value)) {
    if (value.length === 0) return [];
    if (explode) return value.map((v) => `${key}=${enc(v)}`);
    const between = { spaceDelimited: '%20', pipeDelimited: '%7C', tabDelimited: '%09' }[style] || ',';
    return [`${key}=${value.map(enc).join(between)}`];
  }
  if (isObject(value)) {
    const entries = Object.entries(value);
    if (style === 'deepObject') return entries.map(([k, v]) => `${encode(`${name}[${k}]`)}=${enc(v)}`);
    if (explode) return entries.map(([k, v]) => `${encode(k)}=${enc(v)}`);
    return [`${key}=${entries.flatMap(([k, v]) => [encode(k), enc(v)]).join(',')}`];
  }
  return [`${key}=${enc(value)}`];
}

// A value inside a path or a header.
function encodedSegment({ name, style, explode }, value, encode) {
  const enc = (v) => encode(asText(v));
  let parts = [enc(value)];
  if (Array.isArray(value)) parts = value.map(enc);
  else if (isObject(value)) {
    parts = Object.entries(value).flatMap(([k, v]) => (explode ? [`${encode(k)}=${enc(v)}`] : [encode(k), enc(v)]));
  }
  if (style === 'label') return `.${parts.join(explode ? '.' : ',')}`;
  if (style === 'matrix') {
    if (explode && isObject(value)) return `;${parts.join(';')}`;
    return explode ? parts.map((part) => `;${name}=${part}`).join('') : `;${name}=${parts.join(',')}`;
  }
  return parts.join(',');
}

function multipartBody(schema, encoding, value, flat) {
  const parts = Object.entries(value).flatMap(([name, all]) => {
    const prop = flat(schema.properties?.[name]);
    const file = isFile(prop) || isFile(flat(prop.items));
    const own = String(encoding[name]?.contentType || '').split(',')[0].trim();
    return (Array.isArray(all) ? all : [all]).map((item) => {
      const type = own || (file && 'application/octet-stream') || (isObject(item) && 'application/json');
      return `--${BOUNDARY}\r\nContent-Disposition: form-data; name="${name.replace(/"/g, '%22')}"`
        + `${file ? '; filename="example.txt"' : ''}\r\n${type ? `Content-Type: ${type}\r\n` : ''}\r\n${asText(item)}\r\n`;
    });
  });
  return `${parts.join('')}--${BOUNDARY}--\r\n`;
}

function xmlText(name, node, value, flat) {
  const schema = flat(node);
  const tag = schema.xml?.name || name;
  const escape = (v) => asText(v).replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`);
  if (Array.isArray(value)) {
    const items = value.map((item) => xmlText(flat(schema.items).xml?.name || tag, schema.items, item, flat)).join('');
    return schema.xml?.wrapped ? `<${tag}>${items}</${tag}>` : items;
  }
  if (!isObject(value)) return `<${tag}>${escape(value)}</${tag}>`;
  let attributes = '';
  let children = '';
  Object.entries(value).forEach(([key, v]) => {
    const prop = flat(schema.properties?.[key]);
    if (prop.xml?.attribute) attributes += ` ${prop.xml.name || key}="${escape(v)}"`;
    else children += xmlText(key, schema.properties?.[key], v, flat);
  });
  return `<${tag}${attributes}>${children}</${tag}>`;
}

// The body of an endpoint out of "content", which Swagger 2 bodies are turned into as well.
function readBody(requestBody, reader) {
  const { deref, flat, sample } = reader;
  const body = deref(requestBody);
  const types = Object.keys(body?.content || {});
  if (types.length === 0) return null;
  const listed = types.find((t) => /json|x-www-form-urlencoded|^multipart\/|xml|^text\//i.test(t)) || types[0];
  const contentType = listed.includes('*') ? 'application/json' : listed;
  const media = deref(body.content[listed]) || {};
  const schema = flat(media.schema);
  const encoding = media.encoding || {};
  const example = media.example ?? firstExample(media.examples, deref);
  const value = example ?? sample(media.schema, 'body');

  const fields = example === undefined && givenValue(schema) === undefined && isObject(value)
    ? Object.entries(schema.properties || {})
      .map(([name, prop]) => askFor('body', name, [schema.required].flat().includes(name), flat(prop), value[name]))
      .filter((field) => field && field.sample !== undefined)
    : [];

  const render = (inputs) => {
    const filled = fields.reduce(
      (all, field) => (inputs[field.key] ? { ...all, [field.name]: typed(field, inputs[field.key]) } : all), value);
    if (/json/i.test(contentType)) {
      if (typeof filled === 'string' && /^\s*[{[]/.test(filled)) {
        // An example is often the JSON text itself.
        try { JSON.parse(filled); return filled; } catch { /* a plain string */ }
      }
      return JSON.stringify(filled ?? null);
    }
    if (typeof filled === 'string') return filled;
    if (contentType === FORM && isObject(filled)) {
      const plus = (v) => encodeURIComponent(v).replace(/%20/g, '+');
      return Object.entries(filled).flatMap(([name, v]) => {
        const how = encoding[name] || {};
        return encodedPairs({ name, ...how }, isObject(v) && !how.style ? JSON.stringify(v) : v, plus);
      }).join('&');
    }
    if (/^multipart\//i.test(contentType) && isObject(filled)) return multipartBody(schema, encoding, filled, flat);
    if (/xml/i.test(contentType)) {
      const name = String(media.schema?.$ref || 'body').split('/').pop();
      return `<?xml version="1.0" encoding="UTF-8"?>${xmlText(name, media.schema, filled, flat)}`;
    }
    return asText(filled ?? '');
  };

  return {
    contentType: /^multipart\//i.test(contentType) ? `${contentType}; boundary=${BOUNDARY}` : contentType,
    fields,
    render,
  };
}

// Swagger 2 keeps the schema of a parameter in the parameter, and the body among the parameters.
function fromSwagger2(params, op, spec) {
  const types = op.consumes || spec.consumes || [];
  const list = (param) => ({
    multi: { style: 'form', explode: true },
    ssv: { style: 'spaceDelimited', explode: false },
    pipes: { style: 'pipeDelimited', explode: false },
    tsv: { style: 'tabDelimited', explode: false },
  }[param.collectionFormat] || { style: 'form', explode: false });

  const parameters = params.filter((p) => !['body', 'formData'].includes(p.in)).map((p) => ({
    name: p.name, in: p.in, required: p.required, description: p.description, schema: p,
    ...(p.in === 'query' ? list(p) : {}),
  }));
  const body = params.find((p) => p.in === 'body');
  if (body) {
    return { parameters, requestBody: { content: Object.fromEntries((types.length ? types : ['application/json']).map((t) => [t, { schema: body.schema }])) } };
  }
  const form = params.filter((p) => p.in === 'formData');
  if (form.length === 0) return { parameters };
  const multipart = form.some((p) => p.type === 'file')
    || (types.includes('multipart/form-data') && !types.includes(FORM));
  return {
    parameters,
    requestBody: {
      content: {
        [multipart ? 'multipart/form-data' : FORM]: {
          schema: {
            type: 'object',
            properties: Object.fromEntries(form.map(({ required, ...p }) => [p.name, p])),
            required: form.filter((p) => p.required).map((p) => p.name),
          },
          encoding: multipart ? {} : Object.fromEntries(form.map((p) => [p.name, list(p)])),
        },
      },
    },
  };
}

// Where the API key goes. Without a word about it in the file, the two usual headers are tried.
function readAuth(spec, op, deref) {
  const schemes = spec.components?.securitySchemes || spec.securityDefinitions || {};
  const names = Object.keys(schemes);
  if (names.length === 0) return [{ in: 'header', name: 'Authorization', prefix: 'Bearer ' }, { in: 'header', name: 'X-API-Key' }];
  const needs = op.security || spec.security;
  if (needs && needs.length === 0) return [];
  const first = (needs || []).find((need) => Object.keys(need || {}).length > 0);
  return (first ? Object.keys(first) : [names[0]]).map((name) => {
    const scheme = deref(schemes[name]) || {};
    if (scheme.type === 'apiKey') return { in: scheme.in, name: scheme.name };
    const basic = scheme.type === 'basic' || String(scheme.scheme).toLowerCase() === 'basic';
    return { in: 'header', name: 'Authorization', prefix: basic ? 'Basic ' : 'Bearer ' };
  });
}

/**
 * Reads the text of an OpenAPI 3 or Swagger 2 file, JSON or YAML. `baseUrl` is '' when the file does
 * not say on which host the API is.
 */
export function readApiFile(text) {
  let spec;
  try {
    spec = JSON.parse(text);
  } catch {
    spec = jsyaml.load(text, { schema: YAML_RULES });
  }
  if (!isObject(spec?.paths)) throw new Error('it has no "paths", so it is not an OpenAPI or Swagger file.');

  const swagger2 = Boolean(spec.swagger);
  const servers = swagger2
    ? [{ url: `${spec.host ? `${(spec.schemes || ['https']).includes('https') ? 'https' : 'http'}://${spec.host}` : ''}${spec.basePath || ''}` }]
    : (spec.servers || []);
  const addresses = servers.map(serverAddress);
  const reader = schemaReader(spec);
  const { deref, flat, sample } = reader;

  const endpoints = Object.entries(spec.paths).filter(([path]) => path.startsWith('/')).flatMap(([path, node]) => {
    const item = deref(node) || {};
    return METHODS.filter((method) => isObject(item[method])).map((method) => {
      reader.start();
      const op = item[method];
      // A parameter of the endpoint replaces the one of the path with the same name and place.
      const merged = new Map([...(item.parameters || []), ...(op.parameters || [])]
        .map(deref).filter((p) => p?.name && p.in).map((p) => [`${p.in}:${p.name}`, p]));
      const shape = swagger2
        ? fromSwagger2([...merged.values()], op, spec)
        : { parameters: [...merged.values()], requestBody: op.requestBody };
      const known = new Set(shape.parameters.filter((p) => p.in === 'path').map((p) => p.name));
      const undeclared = [...path.matchAll(/\{([^}]+)\}/g)].map(([, name]) => name).filter((name) => !known.has(name));

      const parameters = [
        ...shape.parameters,
        ...undeclared.map((name) => ({ name, in: 'path', required: true, schema: { type: 'string' } })),
      ]
        // OpenAPI 3 says that these three are described elsewhere and must be ignored here.
        .filter((p) => p.in !== 'header' || !(swagger2 ? ['content-type'] : ['accept', 'content-type', 'authorization']).includes(p.name.toLowerCase()))
        .map((p) => {
          const media = p.content ? deref(Object.values(p.content)[0]) : null;
          const schema = flat(media ? media.schema : p.schema);
          const example = p.example ?? firstExample(p.examples, deref) ?? media?.example;
          const value = example ?? sample(media ? media.schema : p.schema, p.name);
          return {
            name: p.name, in: p.in, style: p.style, explode: p.explode, allowReserved: p.allowReserved,
            value: media ? asText(value) : value,
            input: example === undefined ? askFor(p.in, p.name, p.required || p.in === 'path', schema, value, p.description) : null,
          };
        });

      const body = readBody(shape.requestBody, reader);
      const own = (op.servers || item.servers || [])[0];
      return {
        id: `${method.toUpperCase()} ${path}`,
        method: method.toUpperCase(),
        path,
        summary: op.summary || op.description || '',
        server: own ? serverAddress(own) : addresses[0] || '',
        ownServer: Boolean(own),
        parameters,
        body,
        inputs: [...parameters.map((p) => p.input).filter(Boolean), ...(body?.fields || [])],
        auth: readAuth(spec, op, deref),
        incomplete: reader.isIncomplete(),
      };
    });
  });

  const usable = addresses.map(cleanBaseUrl).filter((url, i) => url && isAbsolute(addresses[i]));
  return { endpoints, baseUrl: usable[0] || '', servers: [...new Set(usable)] };
}

/** The address in front of the path of an endpoint, or '' when `baseUrl` is needed and not usable. */
export function endpointBase(endpoint, baseUrl) {
  if (endpoint.ownServer && isAbsolute(endpoint.server)) return cleanBaseUrl(endpoint.server);
  const base = cleanBaseUrl(baseUrl);
  if (!base || isAbsolute(endpoint.server) || !endpoint.server || endpoint.server === '/') return base;
  // A relative server address belongs to the host that was typed.
  try { return new URL(endpoint.server, `${base}/`).href.replace(/\/+$/, ''); } catch { return base; }
}

/** One request, ready to send. `inputs` holds what the person typed, by the key of the input. */
export function buildApiRequest(endpoint, { baseUrl = '', inputs = {}, apiKey = '' } = {}) {
  const headers = {};
  const query = [];
  const cookies = [];
  let { path } = endpoint;

  endpoint.parameters.forEach((param) => {
    const answer = param.input && inputs[param.input.key];
    const value = answer ? typed(param.input, answer) : param.value;
    if (value === undefined || value === null || (Array.isArray(value) && value.length === 0)) return;
    if (param.in === 'path') path = path.split(`{${param.name}}`).join(encodedSegment(param, value, encodeURIComponent));
    if (param.in === 'header') headers[param.name] = encodedSegment(param, value, String);
    if (param.in === 'query') query.push(...encodedPairs(param, value));
    if (param.in === 'cookie') cookies.push(...encodedPairs(param, value));
  });

  if (apiKey) {
    endpoint.auth.forEach(({ in: where, name, prefix = '' }) => {
      const key = prefix === 'Basic ' && apiKey.includes(':')
        ? btoa(String.fromCharCode(...new TextEncoder().encode(apiKey)))
        : apiKey;
      if (where === 'query') query.push(`${encodeURIComponent(name)}=${encodeURIComponent(key)}`);
      else if (where === 'cookie') cookies.push(`${name}=${key}`);
      else {
        // Header names are the same in any case, and two of one name would be sent.
        Object.keys(headers).filter((h) => h.toLowerCase() === name.toLowerCase()).forEach((h) => delete headers[h]);
        headers[name] = prefix + key;
      }
    });
  }

  const request = { method: endpoint.method, headers, body: '' };
  if (cookies.length > 0) headers.Cookie = cookies.join('; ');
  if (endpoint.body) {
    headers['Content-Type'] = endpoint.body.contentType;
    request.body = endpoint.body.render(inputs);
  }
  const tail = query.length > 0 ? `${path.includes('?') ? '&' : '?'}${query.join('&')}` : '';
  request.url = `${endpointBase(endpoint, baseUrl)}${path}${tail}`;
  return request;
}
