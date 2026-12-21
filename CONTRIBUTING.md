# Contributing to Digital Guardian

Digital Guardian is a cross-platform Electron desktop app: an Electron main
process, a React renderer in `client`, and a `shared` package.

## Setup

- Node.js >= 20.11 and npm
- `npm install` at the repo root (npm workspaces: `electron`, `client`, `shared`)
- Copy `.env.example` to `.env` and fill in what you need - never commit real keys

## Commands

- `npm run dev` - Electron shell plus renderer with reload
- `npm run typecheck` - type-check `shared`, `electron` and `client`
- `npm test` - run the Electron test suite (`npm run test -w electron`)
- `npm run test:watch` - the same suite in watch mode

## Style

- TypeScript everywhere; match the naming and formatting of the surrounding code
- Privileged work belongs in the Electron main process; the renderer only uses
  the fixed preload bridge (`contextIsolation` stays on, `sandbox` stays on)
- Treat fetched web content and model output as untrusted data
- Add a dependency only when the pull request explains why it is needed

## Proposing changes

1. Open an issue describing the bug or the feature.
2. Branch from `main` and keep the change focused.
3. Add or update tests and make sure `npm run typecheck` and `npm test` pass.
4. Open a pull request using the template and link the issue.

## Sign-off

Sign off your commits (`git commit -s`) to certify you wrote the change or have
the right to submit it, per the Developer Certificate of Origin 1.1.
Contributions are accepted under the repository's LICENSE.
