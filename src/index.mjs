const TIER_RANK = {
  permissive: 0,
  "weak-copyleft": 1,
  unknown: 2,
  "strong-copyleft": 3,
  "network-copyleft": 4,
};

const PERMISSIVE_IDS = new Set([
  "MIT",
  "ISC",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "Apache-2.0",
  "Unlicense",
  "0BSD",
  "CC0-1.0",
  "BlueOak-1.0.0",
]);

const WEAK_COPYLEFT_IDS = new Set(["MPL-2.0", "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later", "EPL-2.0"]);
const STRONG_COPYLEFT_IDS = new Set(["GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later"]);
const NETWORK_COPYLEFT_IDS = new Set(["AGPL-3.0-only", "AGPL-3.0-or-later", "SSPL-1.0"]);

export const DEMO_SBOM_BASELINE = {
  bomFormat: "CycloneDX",
  specVersion: "1.5",
  components: [
    { name: "fast-json", version: "1.2.0", licenses: [{ license: { id: "MIT" } }] },
    { name: "http-core", version: "2.4.1", licenses: [{ license: { id: "Apache-2.0" } }] },
    { name: "legacy-csv", version: "0.9.3", licenses: [{ license: { id: "BSD-3-Clause" } }] },
    { name: "codec-util", version: "3.1.0", licenses: [{ expression: "MIT OR LGPL-2.1-only" }] },
  ],
};

export const DEMO_SBOM_CANDIDATE = {
  bomFormat: "CycloneDX",
  specVersion: "1.5",
  components: [
    { name: "fast-json", version: "1.3.0", licenses: [{ license: { id: "MIT" } }] },
    { name: "http-core", version: "2.4.1", licenses: [{ expression: "Apache-2.0 AND GPL-3.0-only" }] },
    { name: "codec-util", version: "3.1.0", licenses: [{ expression: "MIT OR LGPL-2.1-only" }] },
    { name: "pdf-engine", version: "4.0.0", licenses: [{ license: { id: "AGPL-3.0-only" } }] },
    { name: "mystery-pkg", version: "0.1.0", licenses: [] },
  ],
};

function classifyAtom(id) {
  const clean = String(id || "").trim();
  if (!clean || clean === "NOASSERTION" || clean === "NONE") return "unknown";
  if (PERMISSIVE_IDS.has(clean)) return "permissive";
  if (WEAK_COPYLEFT_IDS.has(clean)) return "weak-copyleft";
  if (STRONG_COPYLEFT_IDS.has(clean)) return "strong-copyleft";
  if (NETWORK_COPYLEFT_IDS.has(clean)) return "network-copyleft";
  return "unknown";
}

export function classifySpdxExpression(expr) {
  if (!expr || !String(expr).trim()) return "unknown";
  const tokens = String(expr)
    .replace(/\(/g, " ( ")
    .replace(/\)/g, " ) ")
    .trim()
    .split(/\s+/);
  let pos = 0;

  function parseOr() {
    let left = parseAnd();
    while (tokens[pos]?.toUpperCase() === "OR") {
      pos += 1;
      const right = parseAnd();
      left = TIER_RANK[left] <= TIER_RANK[right] ? left : right;
    }
    return left;
  }

  function parseAnd() {
    let left = parsePrimary();
    while (tokens[pos]?.toUpperCase() === "AND") {
      pos += 1;
      const right = parsePrimary();
      left = TIER_RANK[left] >= TIER_RANK[right] ? left : right;
    }
    return left;
  }

  function parsePrimary() {
    const tok = tokens[pos];
    if (!tok) return "unknown";
    if (tok === "(") {
      pos += 1;
      const val = parseOr();
      if (tokens[pos] === ")") pos += 1;
      return val;
    }
    pos += 1;
    return classifyAtom(tok);
  }

  return parseOr();
}

export function normalizeSbom(sbomDoc) {
  const list = [];
  if (sbomDoc?.bomFormat === "CycloneDX" || Array.isArray(sbomDoc?.components)) {
    for (const c of sbomDoc.components || []) {
      const licEntries = Array.isArray(c.licenses) ? c.licenses : [];
      const expr = licEntries
        .map((l) => l.expression || l.license?.id || l.license?.name || "")
        .filter(Boolean)
        .join(" AND ");
      const license = expr || "NOASSERTION";
      list.push({
        name: c.name,
        version: c.version || "0.0.0",
        license,
        tier: classifySpdxExpression(license),
      });
    }
  } else if (Array.isArray(sbomDoc?.packages)) {
    for (const p of sbomDoc.packages) {
      const license = p.licenseDeclared || p.licenseConcluded || "NOASSERTION";
      list.push({
        name: p.name,
        version: p.versionInfo || "0.0.0",
        license,
        tier: classifySpdxExpression(license),
      });
    }
  }
  return list;
}

export function diffSboms(baselineDoc, candidateDoc) {
  const baseMap = new Map(normalizeSbom(baselineDoc).map((c) => [c.name, c]));
  const candMap = new Map(normalizeSbom(candidateDoc).map((c) => [c.name, c]));

  const added = [];
  const removed = [];
  const updated = [];
  const licenseRegressions = [];

  for (const [name, cand] of candMap.entries()) {
    if (!baseMap.has(name)) {
      added.push(cand);
      if (TIER_RANK[cand.tier] >= TIER_RANK.unknown) {
        licenseRegressions.push({
          reason: "NEW_COMPONENT_RISK",
          name,
          from: null,
          to: cand.license,
          tier: cand.tier,
        });
      }
      continue;
    }
    const base = baseMap.get(name);
    if (base.version !== cand.version || base.license !== cand.license) {
      updated.push({
        name,
        fromVersion: base.version,
        toVersion: cand.version,
        fromLicense: base.license,
        toLicense: cand.license,
        fromTier: base.tier,
        toTier: cand.tier,
      });
    }
    if (TIER_RANK[cand.tier] > TIER_RANK[base.tier]) {
      licenseRegressions.push({
        reason: "LICENSE_DRIFT",
        name,
        from: base.license,
        to: cand.license,
        tier: cand.tier,
      });
    }
  }

  for (const [name, base] of baseMap.entries()) {
    if (!candMap.has(name)) removed.push(base);
  }

  const verdict = licenseRegressions.some((r) => TIER_RANK[r.tier] >= TIER_RANK["strong-copyleft"])
    ? "FAIL"
    : licenseRegressions.length > 0
      ? "WARN"
      : "PASS";

  return {
    verdict,
    summary: {
      baselineCount: baseMap.size,
      candidateCount: candMap.size,
      addedCount: added.length,
      removedCount: removed.length,
      updatedCount: updated.length,
      regressionCount: licenseRegressions.length,
    },
    added,
    removed,
    updated,
    licenseRegressions,
  };
}

export function formatSbomDiffReport(res) {
  const s = res.summary;
  return [
    `SBOM Diff & Copyleft License Audit (${res.verdict})`,
    "================================================",
    `Components      : ${s.baselineCount} -> ${s.candidateCount} (+${s.addedCount} added, -${s.removedCount} removed, ~${s.updatedCount} changed)`,
    `Risk regressions: ${s.regressionCount}`,
    "",
    ...res.licenseRegressions.map(
      (r) => `  [${r.tier.toUpperCase()}] ${r.reason} ${r.name}: ${r.from || "none"} -> ${r.to}`
    ),
  ].join("\n");
}
