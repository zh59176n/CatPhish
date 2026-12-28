# CatPhish backend

A serverless AWS backend for the CatPhish browser extension. It keeps third-party API keys out of
the extension, shares cached lookups between users, and collects phishing reports.

```
Extension ── POST /check ───► API Gateway ─► Check Lambda ──► Safe Browsing v5, WhoAPI
                                                  │  ▲
                                                  ▼  └── keys from SSM Parameter Store
                                              DynamoDB (cache, daily quota, reports)
                                                  ▲  │
Extension ── POST /reports ─► API Gateway ─► Report Lambda
                                                     │
EventBridge Scheduler (00:15 UTC) ─► Export Lambda ◄─┘──► S3 (JSON Lines, one partition per day)
```

## Design decisions

- **Secrets:** API keys are SSM `SecureString` parameters. They are not in the code, the template or
  the extension, and only the Check function can read them.
- **DynamoDB:** one on-demand table, with every access by key. TTL removes old items, and reads also
  check expiry because TTL deletion can lag by days.
- **Cost and abuse:** the API is public, so routes are throttled and an atomic DynamoDB counter caps
  WhoAPI calls per day.
- **Privacy:** scanned URLs are cached only as SHA-256 hashes, alongside the plain domain name used for
  the age lookup. Reports are sent only when a user clicks the button, and drop the query string.
  Function logs record error names, not URLs. Scanned URLs are sent to Google and domains to WhoAPI.
- **Least privilege:** each function has its own role, limited to the actions and resources it uses.
- **S3:** the bucket is private, encrypted and TLS-only. Date partitions let Athena query it directly.

## API

| Route | Body | Success |
| --- | --- | --- |
| `POST /check` | `{ "url": "https://..." }` | `200 { "safeBrowsing": {...}, "domainAge": {...} }` |
| `POST /reports` | `{ "url": "https://...", "level": "High", "score": 80 }` | `201 { "id": "..." }` |

Each `/check` result has `checked: false` and a `reason` if that provider could not answer.

## Test

```
npm install
npm test
```

## Deploy

The simplest place to deploy from is AWS CloudShell, which needs no local tools or credentials: clone the
repository there and `cd CatPhish/backend`. To deploy from your own machine, install the
[AWS CLI](https://aws.amazon.com/cli/) and the
[SAM CLI](https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/install-sam-cli.html).
Use `us-east-1`, or change the region in the extension's `manifest.json` to match.

1. Store the keys. In the AWS console, open **Systems Manager > Parameter Store** in `us-east-1` and create
   two parameters of type **SecureString**. Using the console keeps the keys out of your shell history.

   | Name | Value |
   | --- | --- |
   | `/catphish/safe-browsing-key` | Google key, with its API restriction set to Safe Browsing API only |
   | `/catphish/whoapi-key` | WhoAPI key |

2. Deploy from this directory. Answer yes when SAM warns that the functions have no authentication.

   ```
   sam deploy --guided --stack-name catphish --region us-east-1 --capabilities CAPABILITY_IAM
   ```

3. In the extension's `config.js`, set `CATPHISH_API_URL` to the `ApiUrl` output and both keys to `''`.
   Reload the extension.

4. Check it. Google's test page should return `"isThreat": true`:

   ```
   curl -X POST API_URL/check -H "content-type: application/json" -d '{"url":"https://testsafebrowsing.appspot.com/s/phishing.html"}'
   ```

Running costs should be small at personal scale, since every service here bills by use. Set an AWS Budgets alert anyway.

To remove it, run `sam delete --stack-name catphish --region us-east-1`. The reports bucket is kept on
purpose, so empty and delete it separately.
