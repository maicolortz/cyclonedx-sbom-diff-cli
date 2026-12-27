# cyclonedx-sbom-diff-cli

![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Node.js >=18](https://img.shields.io/badge/node-%3E%3D18-brightgreen.svg)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0-informational.svg)
![Network: Offline](https://img.shields.io/badge/network-offline%20local-black.svg)

Zero-dependency Node.js (ESM) CLI for diffing CycloneDX and SPDX JSON Software Bills of Materials (SBOMs) strictly offline. Evaluates compound SPDX expressions (`AND`/`OR` precedence), classifies risk tiers (`permissive`, `weak-copyleft`, `unknown`, `strong-copyleft`, `network-copyleft`), and flags license drift regressions.

- **Interactive Browser Tool (`$0.00 USD`):** [SBOM Diff & Copyleft License Auditor](https://tools.universomaoai.com/tools/sbom-license-auditor/)

## Quickstart

```bash
git clone https://github.com/maicolortz/cyclonedx-sbom-diff-cli.git
cd cyclonedx-sbom-diff-cli
node --test

# Diff bundled CycloneDX baseline vs candidate SBOMs
node bin/cli.mjs --demo

# JSON diff export
node bin/cli.mjs --demo --json

# Diff included fixture files
node bin/cli.mjs --base examples/sbom-baseline.cdx.json --cand examples/sbom-candidate.cdx.json
```

## Worked Output (`node bin/cli.mjs --demo`)

| Metric | Result | Details |
| :--- | ---: | :--- |
| Verdict | `FAIL` | Strong and network copyleft introduced |
| Component delta | `4 -> 5` | `+2` added, `-1` removed, `~2` changed |
| Risk regressions | `3` | `http-core` (`LICENSE_DRIFT`), `pdf-engine` (`AGPL-3.0-only`), `mystery-pkg` (`NOASSERTION`) |

## Browser Tool & Offline Pack (Explicit USD)

| Edition | Pricing (One-Time USD) | Included Capabilities |
| :--- | :--- | :--- |
| **MIT Open-Source CLI (`this repo`)** | `$0.00 USD` | CycloneDX/SPDX diff, compound SPDX evaluator, copyleft drift gate |
| **Local Browser Tool** | `$0.00 USD` | Drag-and-drop SBOM diff matrix directly in browser |
| **SBOM Auditor Offline Pack** | `$39.00 USD` | Standalone HTML license auditor, policy profiles, and procurement review guide |

- Open the browser tool or review the Offline Pack: [https://tools.universomaoai.com/tools/sbom-license-auditor/](https://tools.universomaoai.com/tools/sbom-license-auditor/)

## License

MIT License. See [LICENSE](./LICENSE).
