# ThreatLens

ThreatLens is a browser-based workspace for static file analysis. Select a local file to inspect its contents, review suspicious patterns and see which findings contributed to its risk score.

## Quick start

Use Node.js 24 and npm. From the project directory, run

```sh
npm ci
npm run dev -- --host 127.0.0.1
```

Open [ThreatLens](http://127.0.0.1:3000) and sign in with the demo account `analyst@threatlens.local` and password `analyst123`. The local analysis workflow requires no API key.

## Try an analysis

1. Open **Safe Synthetic Test Data Generator** to create a harmless sample.
2. Choose **Static Payload Analysis** and select the sample.
3. Compare the file header with its extension, inspect extracted strings and review the risk score breakdown.
4. Review the analysis history or export a report. Use **Sample Integrity Verification** to compare file hashes.

## Scope and privacy

ThreatLens reads files you select in the browser. It does not intercept downloads or scan remote links before download. A low score cannot establish that a file is safe. Use synthetic samples for demonstrations and never execute suspicious files.

The interface includes simulated records. Demo credentials and role checks are implemented in the client. Anyone with access to the browser can inspect local data. Use a dedicated browser profile, avoid sensitive files and clear site data after testing.

## Development

Built with React, TypeScript, Vite and Tailwind CSS.

| Command | Purpose |
| --- | --- |
| `npm run lint` | Check TypeScript types |
| `npm run build` | Build the static app in `dist/` |
| `npm run preview` | Preview the production build locally |

## Copyright

Copyright © 2026 Lejan Kozlić. All rights reserved.
