import { describe, it, expect } from 'vitest';
import { buildApiRequest, cleanBaseUrl, readApiFile } from './openApiRequests';

const read = (spec) => readApiFile(typeof spec === 'string' ? spec : JSON.stringify(spec));
const request = (spec, id, options = {}) => {
  const file = read(spec);
  return buildApiRequest(file.endpoints.find((e) => e.id === id), { baseUrl: file.baseUrl, ...options });
};
const v3 = (paths, more = {}) => ({ openapi: '3.0.3', servers: [{ url: 'https://api.example.test/v1/' }], paths, ...more });
const body = (content) => v3({ '/x': { post: { requestBody: { content } } } });

describe('OpenAPI 3', () => {
  const orders = `
openapi: 3.0.3
servers:
  - url: https://{region}.example.test/v1/
    variables: { region: { default: eu, enum: [eu, us] } }
  - url: https://test.example.test/v1
paths:
  /orgs/{org_id}/orders/{id}:
    parameters:
      - $ref: '#/components/parameters/Org'
      - { name: id, in: path, required: true, schema: { type: integer, minimum: 5 } }
    put:
      parameters:
        - { name: id, in: path, required: true, schema: { type: string, format: uuid } }
        - { name: tag, in: query, schema: { type: array, items: { type: string, enum: [new, old] } } }
        - { name: since, in: query, schema: { type: string, format: date }, example: 2026-01-01 }
        - { name: X-Tenant, in: header, required: true, schema: { type: string } }
        - { name: Accept, in: header, schema: { type: string } }
        - { name: theme, in: cookie, schema: { type: string, default: dark } }
      requestBody:
        $ref: '#/components/requestBodies/Order'
components:
  parameters:
    Org: { name: org_id, in: path, required: true, schema: { type: string }, example: acme/1 }
  requestBodies:
    Order:
      content:
        application/json:
          schema: { $ref: '#/components/schemas/Order' }
  schemas:
    Base: { type: object, required: [email], properties: { id: { type: integer, readOnly: true }, email: { type: string, format: email } } }
    Order:
      allOf:
        - $ref: '#/components/schemas/Base'
        - type: object
          required: [note]
          properties:
            note: { type: string }
            state: { type: string, enum: [open, paid] }
            lines: { type: array, items: { $ref: '#/components/schemas/Line' } }
            parent: { $ref: '#/components/schemas/Order' }
    Line: { type: object, properties: { sku: { type: string, example: A-1 }, qty: { type: integer }, gift: { type: boolean } } }
`;

  it('fills in the server, every kind of parameter and the body behind $ref', () => {
    expect(request(orders, 'PUT /orgs/{org_id}/orders/{id}')).toEqual({
      method: 'PUT',
      url: 'https://eu.example.test/v1/orgs/acme%2F1/orders/00000000-0000-4000-8000-000000000001?tag=new&since=2026-01-01',
      headers: { 'X-Tenant': 'example_X-Tenant', Cookie: 'theme=dark', 'Content-Type': 'application/json' },
      body: '{"email":"user@example.com","note":"example_note","state":"open","lines":[{"sku":"A-1","qty":1,"gift":false}]}',
    });
    expect(read(orders).servers).toEqual(['https://eu.example.test/v1', 'https://test.example.test/v1']);
  });

  it('asks for required values that the file does not give, and uses the answers', () => {
    const [put] = read(orders).endpoints;
    expect(put.inputs.map((i) => i.key)).toEqual(['path:id', 'header:X-Tenant', 'body:email', 'body:note']);
    const sent = buildApiRequest(put, {
      baseUrl: 'https://api.example.test', inputs: { 'path:id': 'a b', 'header:X-Tenant': 't1', 'body:note': 'hi' },
    });
    expect(sent.url).toContain('/orders/a%20b?');
    expect(sent.headers['X-Tenant']).toBe('t1');
    expect(JSON.parse(sent.body).note).toBe('hi');
  });

  it('needs a host for a relative server address, and keeps its path', () => {
    const spec = v3({
      '/pet': { get: {}, post: { servers: [{ url: 'https://write.example.test/' }] } },
    }, { servers: [{ url: '/api/v3' }] });
    const { baseUrl, endpoints } = read(spec);
    expect(baseUrl).toBe('');
    expect(buildApiRequest(endpoints[0]).url).toBe('/pet');
    expect(buildApiRequest(endpoints[0], { baseUrl: 'api.example.test' }).url).toBe('https://api.example.test/api/v3/pet');
    expect(buildApiRequest(endpoints[0], { baseUrl: 'http://api.example.test:8080/api/v3/' }).url).toBe('http://api.example.test:8080/api/v3/pet');
    expect(buildApiRequest(endpoints[1], { baseUrl: '' }).url).toBe('https://write.example.test/pet');
    const none = read({ openapi: '3.0.0', paths: { '/a': { get: {} } } });
    expect(buildApiRequest(none.endpoints[0], { baseUrl: 'https://api.example.test/base' }).url).toBe('https://api.example.test/base/a');
  });

  it('writes lists and objects in the style of the parameter', () => {
    const query = (param, value) => request(v3({
      '/x': { get: { parameters: [{ name: 'p', in: 'query', example: value, ...param }] } },
    }), 'GET /x').url.split('/x?')[1];
    expect(query({}, [1, 'a b'])).toBe('p=1&p=a%20b');
    expect(query({ explode: false }, [1, 2])).toBe('p=1,2');
    expect(query({ style: 'pipeDelimited' }, [1, 2])).toBe('p=1%7C2');
    expect(query({ style: 'deepObject' }, { a: 1, b: 'x&y' })).toBe('p%5Ba%5D=1&p%5Bb%5D=x%26y');
    expect(query({}, { a: 1, b: 2 })).toBe('a=1&b=2');
    expect(query({ allowReserved: true }, '/a?b&c')).toBe('p=/a?b%26c');
    expect(query({ content: { 'application/json': { schema: {} } } }, { a: 1 })).toBe('p=%7B%22a%22%3A1%7D');

    const path = (param) => request(v3({
      '/x/{p}': { get: { parameters: [{ name: 'p', in: 'path', required: true, example: [3, 4], ...param }] } },
    }), 'GET /x/{p}').url.split('/x/')[1];
    expect(path({})).toBe('3,4');
    expect(path({ style: 'label', explode: true })).toBe('.3.4');
    expect(path({ style: 'matrix' })).toBe(';p=3,4');
    expect(path({ style: 'matrix', explode: true })).toBe(';p=3;p=4');
  });

  it('sends form, multipart, XML and text bodies as what they are', () => {
    const schema = {
      type: 'object',
      xml: { name: 'user' },
      properties: {
        name: { type: 'string', example: 'A & B' },
        tags: { type: 'array', items: { type: 'string', example: 't' }, xml: { wrapped: true } },
        address: { type: 'object', properties: { city: { type: 'string', example: 'Oslo' } } },
      },
    };
    const form = request(body({ 'application/x-www-form-urlencoded': { schema } }), 'POST /x');
    expect(form.headers['Content-Type']).toBe('application/x-www-form-urlencoded');
    expect(form.body).toBe('name=A+%26+B&tags=t&address=%7B%22city%22%3A%22Oslo%22%7D');

    const multipart = request(body({
      'multipart/form-data': {
        schema: { ...schema, properties: { ...schema.properties, file: { type: 'string', format: 'binary' } } },
        encoding: { file: { contentType: 'image/png, image/jpeg' } },
      },
    }), 'POST /x');
    const boundary = multipart.headers['Content-Type'].split('boundary=')[1];
    expect(multipart.body.split(`--${boundary}`)).toEqual([
      '',
      '\r\nContent-Disposition: form-data; name="name"\r\n\r\nA & B\r\n',
      '\r\nContent-Disposition: form-data; name="tags"\r\n\r\nt\r\n',
      '\r\nContent-Disposition: form-data; name="address"\r\nContent-Type: application/json\r\n\r\n{"city":"Oslo"}\r\n',
      '\r\nContent-Disposition: form-data; name="file"; filename="example.txt"\r\nContent-Type: image/png\r\n\r\nexample file\r\n',
      '--\r\n',
    ]);

    expect(request(body({ 'application/xml': { schema } }), 'POST /x').body)
      .toBe('<?xml version="1.0" encoding="UTF-8"?><user><name>A &#38; B</name><tags><tags>t</tags></tags><address><city>Oslo</city></address></user>');
    expect(request(body({ 'text/plain': { example: 'hello' } }), 'POST /x').body).toBe('hello');
    expect(request(body({ 'application/json': { examples: { one: { value: '{"a": 1.0}' } } } }), 'POST /x').body).toBe('{"a": 1.0}');
    expect(request(body({ 'application/json': { schema: { type: 'string', example: '12' } } }), 'POST /x').body).toBe('"12"');
  });

  it('reads the 3.1 forms of a schema', () => {
    const spec = v3({
      '/x': {
        post: {
          requestBody: {
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    kind: { const: 'card' },
                    nick: { type: ['null', 'string'], examples: ['bo'] },
                    age: { type: 'integer', exclusiveMinimum: 17 },
                    owner: { $ref: '#/components/schemas/User', description: 'next to a $ref' },
                    pay: { anyOf: [{ type: 'null' }, { type: 'object', properties: { iban: { type: 'string', maxLength: 5 } } }] },
                  },
                },
              },
            },
          },
        },
      },
    }, { openapi: '3.1.0', components: { schemas: { User: { type: 'object', properties: { id: { type: 'integer' } } } } } });
    expect(JSON.parse(request(spec, 'POST /x').body)).toEqual({
      kind: 'card', nick: 'bo', age: 18, owner: { id: 1 }, pay: { iban: 'examp' },
    });
  });

  it('comes to an end on schemas that point at each other', () => {
    const properties = Object.fromEntries(Array.from({ length: 12 }, (_, i) => [`p${i}`, { $ref: `#/components/schemas/S${i}` }]));
    const schemas = Object.fromEntries(Array.from({ length: 12 }, (_, i) => [`S${i}`, { type: 'object', properties }]));
    const started = Date.now();
    const sent = request({
      ...body({ 'application/json': { schema: { $ref: '#/components/schemas/S0' } } }), components: { schemas },
    }, 'POST /x');
    expect(sent.body.length).toBeGreaterThan(10);
    expect(Date.now() - started).toBeLessThan(3000);
  });

  it('says when a part of an endpoint is in another file', () => {
    const { endpoints } = read(v3({
      '/a': { post: { requestBody: { $ref: 'bodies.yaml#/A' } } }, '/b': { get: {} },
    }));
    expect(endpoints.map((e) => e.incomplete)).toEqual([true, false]);
  });

  it('puts the API key where the file says', () => {
    const paths = { '/a': { get: {} }, '/b': { get: { security: [] } }, '/c': { get: { security: [{ q: [] }] } } };
    const spec = v3(paths, {
      security: [{ head: [] }],
      components: { securitySchemes: { head: { type: 'apiKey', in: 'header', name: 'X-Key' }, q: { type: 'apiKey', in: 'query', name: 'key' } } },
    });
    const options = { apiKey: 's&1' };
    expect(request(spec, 'GET /a', options).headers).toEqual({ 'X-Key': 's&1' });
    expect(request(spec, 'GET /b', options).headers).toEqual({});
    expect(request(spec, 'GET /c', options).url).toBe('https://api.example.test/v1/c?key=s%261');
    expect(request(v3(paths), 'GET /a', options).headers).toEqual({ Authorization: 'Bearer s&1', 'X-API-Key': 's&1' });
  });
});

describe('Swagger 2', () => {
  const pets = {
    swagger: '2.0',
    host: 'pets.example.test:8443',
    basePath: '/v2',
    schemes: ['http', 'https'],
    consumes: ['application/json'],
    paths: {
      '/pet/{petId}': {
        parameters: [{ name: 'petId', in: 'path', type: 'integer', required: true }],
        post: {
          consumes: ['application/x-www-form-urlencoded'],
          parameters: [
            { name: 'name', in: 'formData', type: 'string', default: 'Rex' },
            { name: 'tags', in: 'formData', type: 'array', items: { type: 'string', enum: ['a'] }, collectionFormat: 'multi' },
          ],
        },
      },
      '/pet': {
        put: { parameters: [{ in: 'body', name: 'body', schema: { $ref: '#/definitions/Pet' } }] },
        get: { parameters: [{ name: 'ids', in: 'query', type: 'array', items: { type: 'integer' }, 'x-example': [1, 2] }] },
      },
      '/upload': { post: { parameters: [{ name: 'file', in: 'formData', type: 'file', required: true }] } },
    },
    definitions: { Pet: { type: 'object', properties: { name: { type: 'string', example: 'Rex' } } } },
  };

  it('builds the address, the body and the form', () => {
    expect(request(pets, 'POST /pet/{petId}')).toEqual({
      method: 'POST',
      url: 'https://pets.example.test:8443/v2/pet/1',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'name=Rex&tags=a',
    });
    expect(request(pets, 'PUT /pet')).toMatchObject({ body: '{"name":"Rex"}', headers: { 'Content-Type': 'application/json' } });
    expect(request(pets, 'GET /pet').url).toBe('https://pets.example.test:8443/v2/pet?ids=1,2');
    const upload = request(pets, 'POST /upload');
    expect(upload.headers['Content-Type']).toMatch(/^multipart\/form-data; boundary=/);
    expect(upload.body).toContain('name="file"; filename="example.txt"');
    expect(read(pets).endpoints.find((e) => e.id === 'POST /upload').inputs).toEqual([]);
  });

  it('asks for a host when the file has none', () => {
    const { host, ...rest } = pets;
    expect(read(rest).baseUrl).toBe('');
    expect(request(rest, 'PUT /pet', { baseUrl: 'https://pets.example.test' }).url).toBe('https://pets.example.test/v2/pet');
  });
});

it('refuses a file that is no API file', () => {
  expect(() => read('just text')).toThrow('OpenAPI or Swagger');
  expect(() => read('{"a":')).toThrow();
});

it('knows a usable address', () => {
  expect(cleanBaseUrl(' api.example.test/v1/ ')).toBe('https://api.example.test/v1');
  ['', '/api', 'ftp://a.test', 'https://', 'https://a.{region}.test', 'two words'].forEach((text) => {
    expect(cleanBaseUrl(text)).toBe('');
  });
});
