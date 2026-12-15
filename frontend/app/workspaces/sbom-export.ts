export type SbomFormat = "cyclonedx" | "spdx";
type Component = { name: string; version: string | null; purl: string | null; freshness: string };

export function inventoryDocument(format: SbomFormat, components: Component[]) {
  const id = crypto.randomUUID();
  const timestamp = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const sorted = [...components].sort((a, b) => {
    for (const key of ["name", "version", "purl", "freshness"] as const) {
      const left = a[key] ?? "", right = b[key] ?? "";
      if (left !== right) return left < right ? -1 : 1;
    }
    return 0;
  });
  if (format === "cyclonedx") {
    return {
      bomFormat: "CycloneDX", specVersion: "1.6", version: 1, serialNumber: "urn:uuid:" + id,
      metadata: { timestamp },
      components: sorted.map((row, i) => ({
        type: "library", "bom-ref": "component-" + (i + 1), name: row.name,
        version: row.version ?? undefined, purl: row.purl ?? undefined,
        properties: [{ name: "openassetwatch:freshness", value: row.freshness }],
      })),
    };
  }
  if (format !== "spdx") throw new Error("Unsupported SBOM format");
  const packages = sorted.map((row, i) => ({
    SPDXID: "SPDXRef-Package-" + (i + 1), name: row.name, versionInfo: row.version ?? undefined,
    filesAnalyzed: false, downloadLocation: "NOASSERTION", copyrightText: "NOASSERTION",
    licenseConcluded: "NOASSERTION", licenseDeclared: "NOASSERTION",
    comment: "Inventory freshness: " + row.freshness,
    externalRefs: row.purl ? [{ referenceCategory: "PACKAGE-MANAGER", referenceType: "purl",
      referenceLocator: row.purl }] : undefined,
  }));
  return {
    SPDXID: "SPDXRef-DOCUMENT", spdxVersion: "SPDX-2.3", dataLicense: "CC0-1.0",
    name: "Asset component inventory", documentNamespace: "urn:uuid:" + id,
    creationInfo: { created: timestamp, creators: ["Tool: OpenAssetWatch"] },
    packages, relationships: packages.map(pkg => ({ spdxElementId: "SPDXRef-DOCUMENT",
      relationshipType: "DESCRIBES", relatedSpdxElement: pkg.SPDXID })),
  };
}

export function downloadInventory(format: SbomFormat, components: Component[], siteReport = false) {
  const data = JSON.stringify(inventoryDocument(format, components), null, 2);
  const type = format === "cyclonedx" ? "application/vnd.cyclonedx+json" : "application/spdx+json";
  const link = document.createElement("a");
  link.download = (siteReport ? "site-" : "") + (format === "cyclonedx" ? "inventory.cdx.json" : "inventory.spdx.json");
  const url = URL.createObjectURL(new Blob([data], { type }));
  try {
    link.href = url;
    link.click();
  } finally {
    setTimeout(() => URL.revokeObjectURL(url), 30000);
  }
}
