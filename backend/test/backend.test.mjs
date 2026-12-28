import assert from 'node:assert/strict';
import { test } from 'node:test';
import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient } from '@aws-sdk/lib-dynamodb';

process.env.AWS_REGION = 'us-east-1';
const { createHandler: checkHandler, createKeyLoader } = await import('../src/check.mjs');
const { createHandler: reportHandler } = await import('../src/report.mjs');
const { createHandler: exportHandler } = await import('../src/export.mjs');
const { createLookups } = await import('../src/lib/lookups.mjs');
const { parsePublicUrl, registrableDomain } = await import('../src/lib/url.mjs');

const NOW = Date.parse('2026-01-15T12:00:00Z');
const post = (body) => ({ body: JSON.stringify(body) });

// In-memory stand-in for the few DynamoDB operations the backend uses.
function fakeDdb() {
  const items = new Map();
  const id = ({ pk, sk }) => `${pk}|${sk}`;
  return {
    items,
    async send(command) {
      const { input } = command;
      switch (command.constructor.name) {
        case 'GetCommand': return { Item: items.get(id(input.Key)) };
        case 'PutCommand': items.set(id(input.Item), input.Item); return {};
        case 'UpdateCommand': {
          const calls = items.get(id(input.Key))?.calls ?? 0;
          if (calls >= input.ExpressionAttributeValues[':limit']) {
            throw Object.assign(new Error('limit'), { name: 'ConditionalCheckFailedException' });
          }
          items.set(id(input.Key), { ...input.Key, calls: calls + 1 });
          return {};
        }
        default: throw new Error(`unexpected ${command.constructor.name}`);
      }
    }
  };
}

function setup({ google = {}, whois = { status: '0', date_created: '2026-01-05 12:00:00' }, limit = 10, keys } = {}) {
  const ddb = fakeDdb();
  const calls = [];
  const clock = { now: NOW };
  const fetch = async (url) => {
    calls.push(new URL(url));
    const reply = url.includes('whoapi') ? whois : google;
    if (reply instanceof Error) throw reply;
    return { ok: true, json: async () => reply };
  };
  const lookups = createLookups({
    ddb, table: 't', fetch, now: () => clock.now, whoapiDailyLimit: limit,
    getKeys: async () => keys ?? { safeBrowsing: 'g', whoapi: 'w' }
  });
  const handler = checkHandler(lookups);
  const check = async (url) => JSON.parse((await handler(post({ url }))).body);
  return { ddb, calls, clock, handler, check };
}

test('check returns both verdicts and serves repeats from cache', async () => {
  const s = setup({ google: { threats: [{ url: 'x', threatTypes: ['SOCIAL_ENGINEERING'] }], cacheDuration: '60.5s' } });
  const first = await s.check('https://login.evil.com/a?b=1');
  assert.deepEqual(first.safeBrowsing, { checked: true, isThreat: true, threatTypes: ['SOCIAL_ENGINEERING'] });
  assert.equal(first.domainAge.ageInDays, 10);
  assert.equal(s.calls.length, 2);
  assert.equal(s.calls.find((u) => u.host.includes('whoapi')).searchParams.get('domain'), 'evil.com');

  assert.deepEqual(await s.check('https://login.evil.com/a?b=1'), first);
  assert.equal(s.calls.length, 2);

  s.clock.now += 61_000; // past Google's cacheDuration, still inside the domain cache
  await s.check('https://login.evil.com/a?b=1');
  assert.equal(s.calls.length, 3);
});

test('clean URLs are cached and no scanned URL is stored in plain text', async () => {
  const s = setup({ google: { cacheDuration: '300s' } });
  assert.equal((await s.check('https://example.com/secret-path?token=abc')).safeBrowsing.isThreat, false);
  assert.doesNotMatch(JSON.stringify([...s.ddb.items]), /secret-path|token/);
});

test('one provider failing leaves the other intact', async () => {
  const s = setup({ google: new TypeError('boom') });
  const result = await s.check('https://example.com/');
  assert.deepEqual(result.safeBrowsing, { checked: false, reason: 'lookup_failed' });
  assert.equal(result.domainAge.checked, true);
});

test('WhoAPI error statuses are not treated as an age', async () => {
  const s = setup({ whois: { status: 12, status_desc: 'bad key' } });
  assert.deepEqual((await s.check('https://example.com/')).domainAge, { checked: false, reason: 'api_error' });
});

test('daily WhoAPI limit stops calls', async () => {
  const s = setup({ limit: 1 });
  await s.check('https://one.com/');
  assert.equal((await s.check('https://two.com/')).domainAge.reason, 'daily_limit');
  assert.equal(s.calls.filter((u) => u.host.includes('whoapi')).length, 1);
});

test('missing keys are reported and nothing is called', async () => {
  const s = setup({ keys: {} });
  assert.equal((await s.check('https://example.com/')).safeBrowsing.reason, 'no_key');
  assert.equal(s.calls.length, 0);
});

test('check rejects malformed and internal URLs', async () => {
  const s = setup();
  for (const url of [undefined, 'nope', 'file:///etc/passwd', 'http://localhost/', 'http://192.168.1.1/', 'http://[::1]/']) {
    assert.equal((await s.handler(post({ url }))).statusCode, 400, String(url));
  }
  assert.equal((await s.handler({ body: '{' })).statusCode, 400);
  assert.equal((await s.handler({})).statusCode, 400);
  assert.equal(s.calls.length, 0);
});

test('url helpers', () => {
  assert.equal(parsePublicUrl('https://user:pw@example.com/a#frag').href, 'https://example.com/a');
  assert.equal(registrableDomain('www.shop.co.uk'), 'shop.co.uk');
  assert.equal(registrableDomain('a.b.example.com'), 'example.com');
  assert.equal(registrableDomain('8.8.8.8'), null);
});

test('key loader caches success and retries failure', async () => {
  let calls = 0;
  const ssm = {
    async send() {
      calls += 1;
      if (calls === 1) throw new Error('down');
      return { Parameters: [{ Name: '/a', Value: 'A' }] };
    }
  };
  const load = createKeyLoader(ssm, { safeBrowsingParam: '/a', whoapiParam: '/b' });
  await assert.rejects(load());
  assert.deepEqual(await load(), { safeBrowsing: 'A', whoapi: undefined });
  await load();
  assert.equal(calls, 2);
});

test('report stores a trimmed record and validates input', async () => {
  const ddb = fakeDdb();
  const handler = reportHandler({ ddb, table: 't', now: () => NOW });
  const res = await handler(post({ url: 'https://evil.com/login?email=me@x.com', level: 'High', score: 80 }));
  assert.equal(res.statusCode, 201);
  const [item] = ddb.items.values();
  assert.equal(item.pk, 'REPORT#2026-01-15');
  assert.equal(item.url, 'https://evil.com/login');

  assert.equal((await handler(post({ url: 'https://evil.com', level: 'Bad', score: 1 }))).statusCode, 400);
  assert.equal((await handler(post({ url: 'https://evil.com', level: 'Low', score: 101 }))).statusCode, 400);
  assert.equal(ddb.items.size, 1);
});

test('export pages through yesterday and writes JSON Lines', async () => {
  const ddb = DynamoDBDocumentClient.from(new DynamoDBClient({ region: 'us-east-1' }));
  const queries = [];
  ddb.send = async ({ input }) => {
    queries.push({ ...input });
    return input.ExclusiveStartKey
      ? { Items: [{ id: '2', pk: 'p', expiresAt: 1 }] }
      : { Items: [{ id: '1', pk: 'p' }], LastEvaluatedKey: { pk: 'p', sk: '1' } };
  };
  const puts = [];
  const s3 = { send: async ({ input }) => puts.push(input) };
  const handler = exportHandler({ ddb, s3, table: 't', bucket: 'b', now: () => NOW });

  assert.deepEqual(await handler({}), { date: '2026-01-14', count: 2, key: 'reports/dt=2026-01-14/reports.jsonl' });
  assert.equal(queries[0].ExpressionAttributeValues[':pk'], 'REPORT#2026-01-14');
  assert.equal(puts[0].Body, '{"id":"1"}\n{"id":"2"}\n');

  ddb.send = async () => ({ Items: [] });
  assert.equal((await handler({ date: '2026-01-01' })).count, 0);
  assert.equal(puts.length, 1);
  await assert.rejects(handler({ date: '../x' }));
});
