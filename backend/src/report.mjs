// POST /reports { url, level, score } -> 201. Stores a user-submitted phishing report.
import { randomUUID } from 'node:crypto';
import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, PutCommand } from '@aws-sdk/lib-dynamodb';
import { json, parseBody } from './lib/http.mjs';
import { parsePublicUrl, registrableDomain } from './lib/url.mjs';

const LEVELS = ['Low', 'Medium', 'High'];
const RETENTION_SECONDS = 90 * 24 * 60 * 60;

export function createHandler({ ddb, table, now = Date.now }) {
  return async (event) => {
    const body = parseBody(event);
    const url = parsePublicUrl(body?.url);
    if (!url) return json(400, { error: 'url must be a public http(s) URL' });
    if (!LEVELS.includes(body.level)) return json(400, { error: `level must be one of ${LEVELS.join(', ')}` });
    if (!Number.isInteger(body.score) || body.score < 0 || body.score > 100) {
      return json(400, { error: 'score must be an integer from 0 to 100' });
    }

    const id = randomUUID();
    const reportedAt = new Date(now()).toISOString();
    await ddb.send(new PutCommand({
      TableName: table,
      Item: {
        pk: `REPORT#${reportedAt.slice(0, 10)}`,
        sk: `${reportedAt}#${id}`,
        id,
        reportedAt,
        url: url.origin + url.pathname, // query strings can carry the reporter's email or tokens
        domain: registrableDomain(url.hostname) ?? url.hostname,
        level: body.level,
        score: body.score,
        expiresAt: Math.floor(now() / 1000) + RETENTION_SECONDS
      }
    }));
    return json(201, { id });
  };
}

export const handler = createHandler({
  ddb: DynamoDBDocumentClient.from(new DynamoDBClient({})),
  table: process.env.TABLE_NAME
});
