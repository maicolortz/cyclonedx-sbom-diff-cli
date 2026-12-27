#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import {
  DEMO_SBOM_BASELINE,
  DEMO_SBOM_CANDIDATE,
  diffSboms,
  formatSbomDiffReport,
} from "../src/index.mjs";

const args = process.argv.slice(2);

function printHelp() {
  console.log(`cyclonedx-sbom-diff-cli — Offline CycloneDX / SPDX SBOM diff & copyleft auditor

Usage:
  node bin/cli.mjs --demo
  node bin/cli.mjs --demo --json
  node bin/cli.mjs --base examples/sbom-baseline.cdx.json --cand examples/sbom-candidate.cdx.json

Options:
  --demo                 Diff bundled CycloneDX baseline vs candidate SBOMs
  --base <file>          Baseline CycloneDX or SPDX JSON file
  --cand <file>          Candidate CycloneDX or SPDX JSON file
  --json                 Emit structured JSON diff output
  --help                 Show this help text
`);
}

function readVal(flag) {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

if (args.includes("--help") || args.includes("-h")) {
  printHelp();
  process.exit(0);
}

let baseDoc;
let candDoc;
if (args.includes("--demo")) {
  baseDoc = DEMO_SBOM_BASELINE;
  candDoc = DEMO_SBOM_CANDIDATE;
} else {
  const baseFile = readVal("--base");
  const candFile = readVal("--cand");
  if (!baseFile || !candFile) {
    printHelp();
    process.exit(1);
  }
  baseDoc = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), baseFile), "utf8"));
  candDoc = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), candFile), "utf8"));
}

const result = diffSboms(baseDoc, candDoc);
if (args.includes("--json")) {
  console.log(JSON.stringify(result, null, 2));
} else {
  console.log(formatSbomDiffReport(result));
}
