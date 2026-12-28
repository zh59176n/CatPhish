// POST /check { url } -> { safeBrowsing, domainAge }
import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient } from '@aws-sdk/lib-dynamodb';
import { GetParametersCommand, SSMClient } from '@aws-sdk/client-ssm';
import { json, parseBody } from './lib/http.mjs';
import { createLookups } from './lib/lookups.mjs';
import { parsePublicUrl, registrableDomain } from './lib/url.mjs';

export function createKeyLoader(ssm, { safeBrowsingParam, whoapiParam }) {
  let pending;
  return () => {
    pending ??= ssm
      .send(new GetParametersCommand({ Names: [safeBrowsingParam, whoapiParam], WithDecryption: true }))
      .then(({ Parameters = [] }) => {
        const values = Object.fromEntries(Parameters.map(({ Name, Value }) => [Name, Value]));
        return { safeBrowsing: values[safeBrowsingParam], whoapi: values[whoapiParam] };
      })
      .catch((error) => {
        pending = undefined; // retry on the next request instead of caching the failure
        throw error;
      });
    return pending;
  };
}

export function createHandler(lookups) {
  // One provider failing must not hide the other's answer.
  const settle = (name, promise) =>
    promise.catch((error) => {
      // Name only: upstream error messages can contain the scanned URL or an API key.
      console.error(JSON.stringify({ lookup: name, error: error.name }));
      return { checked: false, reason: 'lookup_failed' };
    });

  return async (event) => {
    const url = parsePublicUrl(parseBody(event)?.url);
    if (!url) return json(400, { error: 'url must be a public http(s) URL' });

    const [safeBrowsing, domainAge] = await Promise.all([
      settle('safeBrowsing', lookups.checkSafeBrowsing(url.href)),
      settle('domainAge', lookups.checkDomainAge(registrableDomain(url.hostname)))
    ]);
    return json(200, { safeBrowsing, domainAge });
  };
}

export const handler = createHandler(createLookups({
  ddb: DynamoDBDocumentClient.from(new DynamoDBClient({})),
  table: process.env.TABLE_NAME,
  getKeys: createKeyLoader(new SSMClient({}), {
    safeBrowsingParam: process.env.SAFE_BROWSING_PARAM,
    whoapiParam: process.env.WHOAPI_PARAM
  }),
  fetch: globalThis.fetch,
  whoapiDailyLimit: Number(process.env.WHOAPI_DAILY_LIMIT)
}));
