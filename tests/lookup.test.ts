import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execute, resetDbForTests } from "../src/lib/db.ts";
import { isSafeAdvisoryUrl } from "../src/lib/feeds/advisoryExcerpt.ts";
import { parseNvdCvePayload, parseOsvPayload } from "../src/lib/feeds/enrich.ts";
import { parsePatchTuesdayHeadlineStats } from "../src/lib/feeds/patchTuesdayBlogs.ts";
import { extractPatchTuesdaySummary, parseMsrcCvrfDocument } from "../src/lib/feeds/msrc.ts";
import { lookupBatch, lookupRemediation, parseLookupQuery } from "../src/lib/remediate.ts";

const tmpDb = path.join(os.tmpdir(), `patch-lookup-test-${Date.now()}.db`);

describe("Patch Lookup core engine", () => {
  before(() => {
    process.env.SQLITE_DB_PATH = tmpDb;
    delete process.env.DATABASE_URL;
    delete process.env.GEMINI_API_KEY;
    resetDbForTests();
  });

  after(() => {
    resetDbForTests();
    for (const suffix of ["", "-wal", "-shm"]) {
      if (fs.existsSync(tmpDb + suffix)) fs.unlinkSync(tmpDb + suffix);
    }
  });

  it("normalizes CVE, KB, Linux advisory, and Network advisory queries strictly", () => {
    assert.deepEqual(parseLookupQuery("kb5041585"), { type: "kb", id: "KB5041585" });
    assert.deepEqual(parseLookupQuery(" 5041585 "), { type: "kb", id: "KB5041585" });
    assert.deepEqual(parseLookupQuery("cve-2024-38063"), { type: "cve", id: "CVE-2024-38063" });
    assert.deepEqual(parseLookupQuery("usn-6949-1"), { type: "advisory", id: "USN-6949-1" });
    assert.deepEqual(parseLookupQuery("RHSA-2024:1234"), { type: "advisory", id: "RHSA-2024:1234" });
    assert.deepEqual(parseLookupQuery("cisco-sa-iosxe-webui-priv-esc-j22SaA4z"), {
      type: "advisory",
      id: "cisco-sa-iosxe-webui-priv-esc-j22SaA4z",
    });
    assert.deepEqual(parseLookupQuery("pan-sa-2024-0001"), { type: "advisory", id: "PAN-SA-2024-0001" });
    assert.equal(parseLookupQuery("drop table cves;"), null);
  });

  it("parses MSRC CVRF v3.0 document bi-directionally and resolves supersedence", async () => {
    const sampleDoc = {
      ProductTree: {
        FullProductName: [
          { ProductID: "P1", Value: "Windows 11 Version 23H2 for x64-based Systems" },
          { ProductID: "P2", Value: "Windows Server 2022" },
        ],
      },
      Vulnerability: [
        {
          CVE: "CVE-2024-38063",
          Title: { Value: "Windows TCP/IP Remote Code Execution Vulnerability" },
          Notes: [{ Type: 1, Value: "<p>Integer underflow in tcpip.sys.</p>" }],
          CVSSScoreSets: [{ BaseScore: 9.8 }],
          Remediations: [
            {
              Description: { Value: "5041585" },
              URL: "https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB5041585",
              Supercedence: "5043076",
              ProductID: ["P1", "P2"],
              RestartRequired: { Value: "Yes" },
            },
          ],
        },
      ],
    };

    const parsed = parseMsrcCvrfDocument(sampleDoc, "2024-08-13T07:00:00Z");
    for (const c of parsed.cves) {
      await execute(
        `INSERT INTO cves (cve_id, title, description, cvss_score, severity, is_kev, source, updated_at)
         VALUES (?, ?, ?, ?, ?, 1, 'msrc', '2024-08-13T00:00:00Z')`,
        [c.cveId, c.title, c.description, c.cvssScore, c.severity]
      );
    }
    for (const k of parsed.kbs) {
      await execute(
        `INSERT INTO kbs (kb_id, title, catalog_url, release_date, reboot_required, is_superseded, superseded_by)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
        [k.kbId, k.title, k.catalogUrl, k.releaseDate, k.rebootRequired, k.supersededBy ? 1 : 0, k.supersededBy]
      );
    }
    for (const m of parsed.mappings) {
      await execute(
        `INSERT INTO cve_kb_map (cve_id, kb_id, product_name, os_family) VALUES (?, ?, ?, ?)`,
        [m.cveId, m.kbId, m.productName, m.osFamily]
      );
    }

    const kbCard = await lookupRemediation("KB5041585");
    assert.ok(kbCard);
    assert.equal(kbCard.platformType, "windows");
    assert.equal(kbCard.impactStats.totalCvesResolved, 1);
    assert.equal(kbCard.primaryCatalogUrl, "https://www.catalog.update.microsoft.com/Search.aspx?q=KB5043076");

    const kbCardCached = await lookupRemediation("KB5041585");
    assert.equal(kbCardCached?.cacheStatus, "HIT");
  });

  it("extracts Linux OSV packages/fixed versions and Network device NVD CPEs, and sorts batch triage", async () => {
    const osvParsed = parseOsvPayload(
      {
        id: "USN-6949-1",
        aliases: ["CVE-2024-6387"],
        summary: "OpenSSH vulnerability",
        affected: [
          {
            package: { ecosystem: "Ubuntu:22.04:LTS", name: "openssh" },
            ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "1:8.9p1-3ubuntu0.10" }] }],
          },
        ],
        references: [{ type: "ADVISORY", url: "https://ubuntu.com/security/notices/USN-6949-1" }],
      },
      "USN-6949-1"
    );
    assert.equal(osvParsed.platform_type, "linux");
    assert.equal(osvParsed.affected[0]?.packageName, "openssh");
    assert.equal(osvParsed.affected[0]?.fixedVersion, "1:8.9p1-3ubuntu0.10");

    const nvdNetwork = parseNvdCvePayload(
      {
        id: "CVE-2024-3400",
        descriptions: [{ lang: "en", value: "Command injection in Palo Alto Networks PAN-OS GlobalProtect." }],
        metrics: { cvssMetricV31: [{ cvssData: { baseScore: 10.0, baseSeverity: "CRITICAL" } }] },
        references: [{ url: "https://security.paloaltonetworks.com/CVE-2024-3400", tags: ["Vendor Advisory"] }],
        configurations: [
          {
            nodes: [
              {
                cpeMatch: [
                  {
                    vulnerable: true,
                    criteria: "cpe:2.3:o:paloaltonetworks:pan-os:11.1.0:*:*:*:*:*:*:*",
                    versionEndExcluding: "11.1.2-h3",
                  },
                ],
              },
            ],
          },
        ],
      },
      "CVE-2024-3400"
    );
    assert.equal(nvdNetwork.platform_type, "network");
    assert.equal(nvdNetwork.vendor, "paloaltonetworks");
    assert.equal(nvdNetwork.product, "pan-os");

    // Seed both into DB and verify platform cards + batch sorting (KEV first)
    await execute(
      `INSERT INTO cves (cve_id, title, description, cvss_score, severity, is_kev, advisory_url, vendor, product, platform_type, source, updated_at)
       VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, 'nvd', '2024-04-12T00:00:00Z')`,
      [
        nvdNetwork.cve_id,
        nvdNetwork.title,
        nvdNetwork.description,
        nvdNetwork.cvss_score,
        nvdNetwork.severity,
        nvdNetwork.advisory_url,
        nvdNetwork.vendor,
        nvdNetwork.product,
        nvdNetwork.platform_type,
      ]
    );
    await execute(
      `INSERT INTO cves (cve_id, title, description, cvss_score, severity, is_kev, advisory_url, platform_type, source, updated_at)
       VALUES ('CVE-2024-6387', 'OpenSSH regreSSHion', 'Race condition in sshd.', 8.1, 'HIGH', 0, 'https://ubuntu.com/security/notices/USN-6949-1', 'linux', 'osv', '2024-07-01T00:00:00Z')`
    );
    await execute(
      `INSERT INTO cve_advisory_map (cve_id, advisory_id, ecosystem, package_name, fixed_version)
       VALUES ('CVE-2024-6387', 'USN-6949-1', 'Ubuntu:22.04:LTS', 'openssh', '1:8.9p1-3ubuntu0.10')`
    );

    const linuxCard = await lookupRemediation("CVE-2024-6387");
    assert.equal(linuxCard?.platformType, "linux");
    assert.match(linuxCard?.sysadmin.installCommand ?? "", /apt-get install --only-upgrade -y openssh/);

    const netCard = await lookupRemediation("CVE-2024-3400");
    assert.equal(netCard?.platformType, "network");
    assert.match(netCard?.sysadmin.powershellCheck ?? "", /show system info/);

    const batch = await lookupBatch(["CVE-2024-6387", "CVE-2024-3400"]);
    assert.equal(batch.length, 2);
    assert.equal(batch[0]?.query, "CVE-2024-3400"); // KEV + CVSS 10.0 sorted first
  });

  it("extracts Patch Tuesday monthly summary with zero-days and top KB", () => {
    const doc = {
      Vulnerability: [
        {
          CVE: "CVE-2026-1001",
          CVSSScoreSets: [{ BaseScore: 9.8 }],
          Threats: [{ Type: 1, Description: { Value: "Publicly Disclosed:Yes;Exploited:Yes" } }],
          Remediations: [{ Description: { Value: "5125484" } }],
        },
        {
          CVE: "CVE-2026-1002",
          CVSSScoreSets: [{ BaseScore: 7.5 }],
          Threats: [{ Type: 1, Description: { Value: "Publicly Disclosed:No;Exploited:No" } }],
          Remediations: [{ Description: { Value: "5125484" } }],
        },
      ],
    };

    const summary = extractPatchTuesdaySummary(doc, "2026-Nov", "2026-11-10T08:00:00Z");
    assert.equal(summary.label, "November 2026");
    assert.equal(summary.totalFlaws, 2);
    assert.equal(summary.zeroDays, 1);
    assert.equal(summary.criticalCount, 1);
    assert.equal(summary.topKbId, "KB5125484");
    assert.deepEqual(summary.zeroDayCves, ["CVE-2026-1001"]);
  });

  it("enforces SSRF guards on advisory URLs and populates Step 1 summary", async () => {
    assert.equal(isSafeAdvisoryUrl("https://ubuntu.com/security/notices/USN-6949-1"), true);
    assert.equal(isSafeAdvisoryUrl("http://ubuntu.com/security"), false);
    assert.equal(isSafeAdvisoryUrl("https://127.0.0.1/admin"), false);
    assert.equal(isSafeAdvisoryUrl("https://169.254.169.254/latest/meta-data"), false);
    assert.equal(isSafeAdvisoryUrl("https://localhost:3000"), false);

    const card = await lookupRemediation("KB5041585");
    assert.ok(card?.steps[0]?.advisorySummary);
    assert.ok((card?.steps[0]?.summaryPoints?.length ?? 0) >= 3);
  });

  it("captures non-KB MSRC remediations (e.g., Microsoft 365 Apps) into Step 2 and Sysadmin mode", async () => {
    const m365Doc = {
      ProductTree: {
        FullProductName: [
          { ProductID: "O365", Value: "Microsoft 365 Apps for Enterprise for 32-bit Systems" },
        ],
      },
      Vulnerability: [
        {
          CVE: "CVE-2026-9999",
          Title: { Value: "Microsoft Office Remote Code Execution Vulnerability" },
          Notes: [{ Type: 1, Value: "Office RCE." }],
          CVSSScoreSets: [{ BaseScore: 8.4 }],
          Remediations: [
            {
              Description: { Value: "Download Security Update for Microsoft 365 Apps for Enterprise for 32-bit Systems" },
              URL: "https://aka.ms/OfficeSecurityReleases",
              ProductID: ["O365"],
            },
          ],
        },
      ],
    };

    const parsed = parseMsrcCvrfDocument(m365Doc, "2026-11-10T08:00:00Z");
    assert.equal(parsed.advisoryMappings.length, 1);

    await execute(
      `INSERT INTO cves (cve_id, title, description, cvss_score, severity, is_kev, advisory_url, platform_type, source, updated_at)
       VALUES ('CVE-2026-9999', 'Microsoft Office Remote Code Execution Vulnerability', 'Office RCE.', 8.4, 'HIGH', 0, 'https://aka.ms/OfficeSecurityReleases', 'windows', 'msrc', '2026-11-10T00:00:00Z')`
    );
    for (const a of parsed.advisoryMappings) {
      await execute(
        `INSERT INTO cve_advisory_map (cve_id, advisory_id, ecosystem, package_name, fixed_version)
         VALUES (?, ?, ?, ?, ?)`,
        [a.cveId, a.advisoryId, a.ecosystem, a.packageName, a.fixedVersion]
      );
    }

    const card = await lookupRemediation("CVE-2026-9999");
    assert.ok(card);
    assert.match(
      card.steps[1]?.instruction ?? "",
      /Microsoft 365 Apps for Enterprise for 32-bit Systems > Download Security Update.*aka\.ms\/OfficeSecurityReleases/
    );
    assert.match(card.sysadmin.installCommand, /OfficeC2RClient\.exe/);
  });

  it("parses Patch Tuesday vulnerability and critical counts from vendor blog headlines", () => {
    const parsed = parsePatchTuesdayHeadlineStats(
      "November 2026 Patch Tuesday: Microsoft fixes 1,252 vulnerabilities, including 68 critical vulnerabilities and 3 zero-days.",
      "Qualys"
    );
    assert.ok(parsed);
    assert.equal(parsed.label, "November 2026");
    assert.equal(parsed.totalVulnerabilities, 1252);
    assert.equal(parsed.criticalCount, 68);
    assert.equal(parsed.zeroDays, 3);
    assert.equal(parsed.sourceLabel, "Qualys");
  });
});
