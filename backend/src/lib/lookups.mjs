import { createHash } from 'node:crypto';
import { GetCommand, PutCommand, UpdateCommand } from '@aws-sdk/lib-dynamodb';

const MINUTE = 60;
const DAY = 24 * 60 * MINUTE;
const UPSTREAM_TIMEOUT_MS = 4000;

// ddb: DynamoDBDocumentClient, getKeys: async () => ({ safeBrowsing, whoapi }), now: () => ms
export function createLookups({ ddb, table, getKeys, fetch, now = Date.now, whoapiDailyLimit }) {
  const nowSeconds = () => Math.floor(now() / 1000);

  async function readCache(pk) {
    const { Item } = await ddb.send(new GetCommand({ TableName: table, Key: { pk, sk: 'CACHE' } }));
    // DynamoDB can take days to delete expired items, so check expiry on read too.
    return Item && Item.expiresAt > nowSeconds() ? Item.value : null;
  }

  function writeCache(pk, value, ttlSeconds) {
    return ddb.send(new PutCommand({
      TableName: table,
      Item: { pk, sk: 'CACHE', value, expiresAt: nowSeconds() + ttlSeconds }
    }));
  }

  // Atomically takes one unit of today's WhoAPI allowance; false once it is used up.
  async function takeWhoapiBudget() {
    const day = new Date(now()).toISOString().slice(0, 10);
    try {
      await ddb.send(new UpdateCommand({
        TableName: table,
        Key: { pk: `BUDGET#${day}`, sk: 'WHOAPI' },
        UpdateExpression: 'ADD #calls :one SET expiresAt = :expires',
        ConditionExpression: 'attribute_not_exists(#calls) OR #calls < :limit',
        ExpressionAttributeNames: { '#calls': 'calls' },
        ExpressionAttributeValues: { ':one': 1, ':limit': whoapiDailyLimit, ':expires': nowSeconds() + 2 * DAY }
      }));
      return true;
    } catch (error) {
      if (error.name === 'ConditionalCheckFailedException') return false;
      throw error;
    }
  }

  async function checkSafeBrowsing(url) {
    // Only a hash is stored, so the table never holds a browsing history.
    const pk = `URL#${createHash('sha256').update(url).digest('hex')}`;
    const cached = await readCache(pk);
    if (cached) return cached;

    const { safeBrowsing: key } = await getKeys();
    if (!key) return { checked: false, reason: 'no_key' };

    const query = new URLSearchParams({ key, urls: url, alt: 'json' });
    const response = await fetch(`https://safebrowsing.googleapis.com/v5/urls:search?${query}`, {
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS)
    });
    if (!response.ok) return { checked: false, reason: 'api_error', status: response.status };

    const { threats = [], cacheDuration } = await response.json();
    const result = {
      checked: true,
      isThreat: threats.length > 0,
      threatTypes: [...new Set(threats.flatMap((threat) => threat.threatTypes ?? []))]
    };
    // cacheDuration looks like "300.5s". Google sets how long a verdict may be reused.
    const ttl = Math.floor(parseFloat(cacheDuration)) || 5 * MINUTE;
    await writeCache(pk, result, ttl);
    return result;
  }

  async function checkDomainAge(domain) {
    if (!domain) return { checked: false, reason: 'not_a_domain' };
    const pk = `DOMAIN#${domain}`;
    let record = await readCache(pk);

    if (!record) {
      const { whoapi: key } = await getKeys();
      if (!key) return { checked: false, reason: 'no_key' };
      if (!(await takeWhoapiBudget())) return { checked: false, reason: 'daily_limit' };

      const query = new URLSearchParams({ apikey: key, r: 'whois', domain });
      const response = await fetch(`https://api.whoapi.com/?${query}`, {
        signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS)
      });
      if (!response.ok) return { checked: false, reason: 'api_error', status: response.status };

      const data = await response.json();
      // WhoAPI reports success as status 0, sent as either a string or a number.
      if (data.status == null || Number(data.status) !== 0) return { checked: false, reason: 'api_error' };

      const created = Date.parse(`${String(data.date_created).replace(' ', 'T')}Z`);
      record = { dateCreated: Number.isNaN(created) ? null : new Date(created).toISOString() };
      await writeCache(pk, record, record.dateCreated ? 7 * DAY : DAY);
    }

    if (!record.dateCreated) return { checked: false, reason: 'no_data' };
    const ageInDays = Math.floor((now() - Date.parse(record.dateCreated)) / (DAY * 1000));
    return { checked: true, ageInDays, dateCreated: record.dateCreated };
  }

  return { checkSafeBrowsing, checkDomainAge };
}
