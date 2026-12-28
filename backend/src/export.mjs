// Daily: writes the previous UTC day's reports to S3 as JSON Lines, partitioned for Athena.
// Invoke manually with { "date": "YYYY-MM-DD" } to backfill; re-running overwrites the same key.
import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { PutObjectCommand, S3Client } from '@aws-sdk/client-s3';
import { DynamoDBDocumentClient, paginateQuery } from '@aws-sdk/lib-dynamodb';

export function createHandler({ ddb, s3, table, bucket, now = Date.now }) {
  return async (event) => {
    const date = event?.date ?? new Date(now() - 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) throw new Error('date must be YYYY-MM-DD');

    const lines = [];
    const pages = paginateQuery({ client: ddb }, {
      TableName: table,
      KeyConditionExpression: 'pk = :pk',
      ExpressionAttributeValues: { ':pk': `REPORT#${date}` }
    });
    for await (const { Items = [] } of pages) {
      for (const { id, reportedAt, url, domain, level, score } of Items) {
        lines.push(JSON.stringify({ id, reportedAt, url, domain, level, score }));
      }
    }
    if (!lines.length) return { date, count: 0 };

    const key = `reports/dt=${date}/reports.jsonl`;
    await s3.send(new PutObjectCommand({
      Bucket: bucket,
      Key: key,
      Body: `${lines.join('\n')}\n`,
      ContentType: 'application/x-ndjson'
    }));
    return { date, count: lines.length, key };
  };
}

export const handler = createHandler({
  ddb: DynamoDBDocumentClient.from(new DynamoDBClient({})),
  s3: new S3Client({}),
  table: process.env.TABLE_NAME,
  bucket: process.env.BUCKET_NAME
});
