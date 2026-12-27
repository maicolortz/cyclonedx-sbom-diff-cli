import test from "node:test";
import assert from "node:assert/strict";
import {
  DEMO_SBOM_BASELINE,
  DEMO_SBOM_CANDIDATE,
  classifySpdxExpression,
  diffSboms,
} from "../src/index.mjs";

test("classifies compound SPDX AND/OR expressions accurately", () => {
  assert.equal(classifySpdxExpression("MIT OR LGPL-2.1-only"), "permissive");
  assert.equal(classifySpdxExpression("Apache-2.0 AND GPL-3.0-only"), "strong-copyleft");
  assert.equal(classifySpdxExpression("AGPL-3.0-only"), "network-copyleft");
  assert.equal(classifySpdxExpression("MIT AND (BSD-3-Clause OR MPL-2.0)"), "permissive");
});

test("detects added, removed, and updated components in CycloneDX diff", () => {
  const res = diffSboms(DEMO_SBOM_BASELINE, DEMO_SBOM_CANDIDATE);
  assert.equal(res.summary.addedCount, 2);
  assert.equal(res.summary.removedCount, 1);
  assert.equal(res.summary.updatedCount, 2);
});

test("flags license drift and newly introduced AGPL/unknown packages", () => {
  const res = diffSboms(DEMO_SBOM_BASELINE, DEMO_SBOM_CANDIDATE);
  assert.equal(res.verdict, "FAIL");
  assert.equal(res.summary.regressionCount, 3);
  assert.ok(res.licenseRegressions.some((r) => r.name === "http-core" && r.reason === "LICENSE_DRIFT"));
  assert.ok(res.licenseRegressions.some((r) => r.name === "pdf-engine" && r.tier === "network-copyleft"));
});

test("supports SPDX JSON packages format alongside CycloneDX", () => {
  const spdxBase = { packages: [{ name: "alpha", versionInfo: "1.0.0", licenseDeclared: "MIT" }] };
  const spdxCand = { packages: [{ name: "alpha", versionInfo: "1.2.0", licenseDeclared: "MIT" }] };
  const res = diffSboms(spdxBase, spdxCand);
  assert.equal(res.verdict, "PASS");
  assert.equal(res.summary.regressionCount, 0);
  assert.equal(res.summary.updatedCount, 1);
});

test("passes cleanly when no new copyleft or unknown licenses are introduced", () => {
  const res = diffSboms(DEMO_SBOM_BASELINE, DEMO_SBOM_BASELINE);
  assert.equal(res.verdict, "PASS");
  assert.equal(res.summary.addedCount, 0);
  assert.equal(res.summary.removedCount, 0);
});
