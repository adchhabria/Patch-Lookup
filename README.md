<div align="center">
  <img src="public/logo.jpg" alt="Patch Lookup — Vulnerability & Remediation Search" width="100%" />

  <p>
    <strong>Search-first, zero-hallucination CVE, Microsoft KB, Linux & Network Device remediation lookup.</strong>
  </p>

  <p>
    <a href="https://patch-lookup.vercel.app"><strong>Live App (patch-lookup.vercel.app)</strong></a> 
    
  </p>
</div>

---

## Project Highlights

- **Zero-Hallucination Deterministic Lookup:** Every KB number, CVE count, Microsoft Update Catalog URL, fixed package version, and OS applicability list is grounded directly in authoritative vendor feeds (**MSRC CVRF v3.0**, **CISA KEV**, **NVD API 2.0**, **OSV.dev**, and **FIRST EPSS**).
- **Bi-Directional Microsoft Patch Index (`KB ↔ CVE`):**
  - Search a **KB** (e.g. `KB5041585`) to see the exact number of CVEs it resolves, actively exploited CISA KEV count, affected Windows/Server builds, and superseding KBs.
  - Search a **CVE** (e.g. `CVE-2024-38063`) to jump straight to the latest superseding cumulative update—or non-KB Microsoft remediations like Microsoft 365 Apps (`aka.ms/OfficeSecurityReleases`).
- **Multi-OS & Network Device Coverage:**
  - **Linux & OSS:** Extracts distro/package fixed versions from OSV.dev (`USN-*`, `DSA-*`, `RHSA-*`, `GHSA-*`, `CVE-*`) with `apt`, `dnf`, and `apk` upgrade commands.
  - **Network Appliances:** Classifies Cisco, Palo Alto (`PAN-SA-*`), Fortinet (`FG-IR-*`), Juniper (`JSA*`), F5, and Ivanti advisories via NVD CPEs & CISA KEV, generating vendor CLI checks (`show version`, `get system status`, `show system info`).
- **Scanner / Bulk Paste Triage:** Paste up to **25 CVEs or KBs** from Nessus, Qualys, OpenVAS, or Trivy to get a prioritized remediation table sorted by CISA KEV urgency and CVSS score.
- **Step 1 Vendor Advisory Summary:** Distills verified vendor data and an SSRF-safe advisory page excerpt into a self-contained summary right inside Step 1, using **Gemini (`gemini-2.5-flash`)** when `GEMINI_API_KEY` is configured (with deterministic template fallback).
- **Simple Steps vs. Sysadmin Mode:** Toggle between plain-English 3-step instructions and copyable PowerShell (`Get-HotFix`, `OfficeC2RClient.exe`), `wusa.exe`, Intune, Linux package-manager, and network CLI snippets.
- **12-Month Patch Tuesday History Sidebar:** Tracks monthly flaw counts, MSRC-confirmed zero-days (`Exploited:Yes`), critical counts, top rollup KBs, and clickable zero-day CVE chips, with a **Sync Now** button and daily Vercel Cron (`/api/sync`).
- **Serverless-Ready Dual Storage & Caching:** Uses **Postgres** (`DATABASE_URL`) on Vercel and automatically falls back to Node.js built-in **`node:sqlite`** for zero-config local development. Generated remediation cards are cached by `ID + OS_Filter` for instant repeat lookups at \$0 LLM cost.

---

## Architecture

```mermaid
flowchart LR
    U["User / Scanner Paste\n(CVE, KB, USN, RHSA, PAN-SA, cisco-sa)"] --> API["Next.js API\n/api/lookup & /api/lookup/batch"]
    API --> Cache{"Remediation Cache\n(Postgres / SQLite)"}
    Cache -- HIT --> Resp["Instant JSON Card ($0)"]
    Cache -- MISS --> Index{"Local Synced Index\n(MSRC CVRF v3.0 + CISA KEV)"}
    Index -- Found --> Enrich["Step 1 Advisory Summary\n(SSRF-Guarded Excerpt + Gemini)"]
    Index -- Not in Local DB --> Live["Live Enrichment\n(NVD 2.0 + OSV.dev + EPSS)"]
    Live --> Enrich
    Enrich --> Save["Persist & Cache Card"]
    Save --> Resp

    Cron["Vercel Daily Cron / Sync Now\n(400-row Batched Upserts)"] --> Index
```

---

## Supported Query Formats & API Endpoints

| Input Type | Examples |
| :--- | :--- |
| **CVE ID** | `CVE-2024-38063`, `CVE-2024-6387`, `CVE-2024-3400` |
| **Microsoft KB** | `KB5041585`, `5041585` |
| **Linux / OSS Advisory** | `USN-6949-1`, `DSA-5780-1`, `RHSA-2024:1234`, `GHSA-...` |
| **Network Device PSIRT** | `cisco-sa-...`, `PAN-SA-2024-0001`, `FG-IR-...`, `JSA...` |

| Endpoint | Method | Purpose |
| :--- | :--- | :--- |
| `/api/lookup?q=...&os=...` | `GET` | Single CVE, KB, or advisory remediation card |
| `/api/lookup/batch` | `POST` | Bulk scanner triage (`{ queries: string[], os?: string }`, max 25) |
| `/api/patch-tuesday` | `GET` | Last 12 months of Microsoft Patch Tuesday summaries |
| `/api/trending` | `GET` | Top indexed KBs and recent CISA KEV CVEs |
| `/api/sync` | `GET` / `POST` | Sync MSRC CVRF v3.0 + CISA KEV (protected by `CRON_SECRET`) |

---
