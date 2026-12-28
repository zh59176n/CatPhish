# CatPhish

A Chrome extension that scores how risky the current page looks and explains why, with a pixel cat for
company. An optional serverless AWS backend keeps API keys off users' machines.

| Known threat | Dark mode |
| --- | --- |
| <img src="docs/popup-threat.png" width="300" alt="CatPhish popup rating a page High, 100 out of 100, after a Safe Browsing match"> | <img src="docs/popup-dark.png" width="300" alt="CatPhish popup in dark mode, flagging a page that impersonates PayPal"> |

*Screenshots use made-up sites and simulated lookup results.*

## What it checks

- **URL patterns:** missing HTTPS, IP address hosts, suspicious keywords, many hyphens, digits or subdomains
- **Page content:** password fields on HTTP pages, and login pages that name a brand they don't belong to
- **Known threats:** Google Safe Browsing
- **Domain age:** WhoAPI registration data; domains under 30 days old are rated High

The toolbar badge warns you without opening the popup.

## Architecture

```
Chrome extension ──► API Gateway ──► Lambda ──► Safe Browsing, WhoAPI
                                       │
                                       ├── SSM Parameter Store   API keys
                                       ├── DynamoDB              cache, daily quota, reports
                                       └── S3                    daily report export
```

Anything shipped in an extension can be read by whoever installs it, so the keys live in AWS and the
extension only knows the API's URL. The backend is defined as code with AWS SAM. Its design decisions,
API and deployment steps are in [backend/README.md](backend/README.md).

## Setup

1. Clone this repository and copy `config.template.js` to `config.js`, which is gitignored.
2. Choose how lookups run:
   - **With the backend (recommended):** [deploy it](backend/README.md#deploy), set `CATPHISH_API_URL` to
     its URL, and set both keys to `''`.
   - **Local checks only:** set all three values to `''`.
   - **Direct, for personal use only:** put your own keys in `config.js`. Never share or publish that copy.
3. Open `chrome://extensions`, turn on **Developer mode**, click **Load unpacked** and select this folder.

## Tests

```
cd backend
npm install
npm test
```

## Privacy

With lookups configured, the URL of each page you open is sent to Google Safe Browsing and its domain to
WhoAPI, through the backend if you use it. The backend caches URLs only as hashes. Turning off
**Auto-scan** or **Enable scanning** stops automatic lookups. Reports are sent only when you click
**Report to CatPhish**, without the URL's query string.

## Limitations

CatPhish is an educational indicator, not a guarantee. A Low score does not prove that a site is safe.

## License

See [LICENSE](LICENSE).
