# `specverify-check` — Shift-Left Compliance & Building Code Linter

Zero-dependency Node.js (>= 18) CLI and composite GitHub Action that lints your SaaS/Cloud stack against primary-source **FedRAMP**, **NIST CMVP FIPS 140-3** (post-Sept 21, 2026 FIPS 140-2 sunset), **GovRAMP**, and **HIPAA BAA** gates — or resolves adopted US municipal building codes for any street address — and outputs a **cryptographically signed Ed25519 audit verification receipt URL** (`https://specverify.dev/verify/<token>`).

## Quick Start

```bash
# Check explicit vendor list against FIPS 140-3 + HIPAA BAA gates
npx specverify-check fips --vendors aws,datadog,figma --require-fips --require-hipaa

# Auto-scan package.json and Terraform (*.tf) files in your repo
npx specverify-check fips --scan . --require-fedramp moderate --format markdown

# Read from a vendor manifest (YAML, JSON, or plain lines)
npx specverify-check fips --file vendors.yml --require-fips strict --require-hipaa

# Resolve adopted building codes + SolarAPP+ + local traps for any US street address
npx specverify-check codes --address "111 NW 1st St, Miami, FL 33128" --project residential_solar
```

## GitHub Actions Integration

```yaml
name: Compliance Gate
on: [pull_request]

jobs:
  vendor-compliance:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: specverify/specverify-oracles/cli@main
        with:
          mode: fips
          scan: "."
          require-fips: "validated"
          require-hipaa: "true"
          format: "markdown"
```

Every run writes a Markdown summary table to `$GITHUB_STEP_SUMMARY` with pass/fail status, primary-source compliance traps, and a clickable Ed25519 verification receipt verifiable independently via `https://specverify.dev/.well-known/specverify-jwks.json`.

## Exit Codes

- `0`: All specified/detected vendors or code gates passed.
- `1`: One or more vendors were disqualified (or unknown), or a building-code gate failed.
- `2`: Invalid CLI invocation or network/API error.
