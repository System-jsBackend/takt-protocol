# Security Policy

## Supported versions
| Version | Supported |
|---|---|
| `1.3.x` (main) | ✅ |
| older | ❌ |

## Reporting a vulnerability
Please **do not open a public issue**. Use GitHub's private vulnerability reporting:
`Security` → `Advisories` → `Report a vulnerability`
(https://github.com/System-jsBackend/takt-protocol/security/advisories/new)

Include:
- affected component (`takt-core`, `takt-node`, contracts, packages, labs endpoint)
- version/commit
- reproduction steps or proof-of-concept
- impact assessment (funds at risk? consensus? DoS?)

## Scope
- `core/takt-core` (state machine, consensus, crypto, wire)
- `core/takt-node` (miner, P2P, RPC)
- `contracts/*.sol` (WrappedTakt, TaktHashchainChannel)
- `packages/*` (hashchain, takt402, takt-mcp, settlement-adapter)
- Public endpoints under `labs.aifast.com.tr` that touch keys or funds

## Out of scope
- Third-party dependencies (report upstream)
- Testnets and demo data
- Social engineering, phishing, physical attacks

## Our process
- Acknowledgement target: **72 hours**
- Critical (funds/consensus) fix target: **7 days**
- We will credit reporters unless you prefer to stay anonymous.
- No bug bounty program is active yet.
