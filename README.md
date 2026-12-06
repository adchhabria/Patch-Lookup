<div align="center">
  <img src="public/logo.jpg" alt="Patch Lookup — Vulnerability & Remediation Search" width="100%" />

  <p>
    <strong>Search-first, zero-hallucination CVE, Microsoft KB, Linux & Network Device remediation lookup.</strong>
  </p>

  <p>
    <a href="https://patch-lookup.vercel.app"><strong>Live App (patch-lookup.vercel.app)</strong></a> •
    <a href="#architecture">Architecture</a> •
    <a href="#screenshots">Screenshots</a> •
    <a href="#api-endpoints">API</a> •
    <a href="#quick-start">Quick Start</a>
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

## Screenshots

### Search-First UI & 12-Month Patch Tuesday History
![Patch Lookup Homepage and 12-Month Patch Tuesday History](docs/screenshots/home-overview.png)

### Guardrailed 3-Step Quick Fix, Vendor Advisory Summary & Sysadmin Mode
![Remediation Card with Vendor Advisory Summary and Sysadmin Snippets](docs/screenshots/remediation-card.png)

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

## Quick Start

### 1. Local Development (Zero-Config SQLite)

```bash
git clone https://github.com/adchhabria/Patch-Lookup.git
cd Patch-Lookup
npm install
cp .env.example .env.local   # Optional: add GEMINI_API_KEY
npm run sync                 # Ingests CISA KEV + MSRC 12-month history into patch-lookup.db
npm test                     # Runs unit & integration tests (node --test)
npm run dev                  # Starts http://localhost:3000
```

### 2. Environment Variables (`.env.local` / Vercel)

| Variable | Required | Description |
| :--- | :--- | :--- |
| `DATABASE_URL` | Production (Vercel) | Postgres connection string (Neon, Supabase, or Vercel Postgres). Leave unset locally to use `node:sqlite`. |
| `GEMINI_API_KEY` | Optional | Google Gemini API key (`gemini-2.5-flash`) for plain-English summaries. Falls back to deterministic templates if unset. |
| `CRON_SECRET` | Production | Bearer token protecting `/api/sync` for Vercel Cron (`vercel.json` runs daily at `06:00 UTC`) and the UI **Sync Now** button. |

### 3. Tech Stack

- **Framework:** Next.js 16 (App Router, TypeScript, Tailwind CSS v4)
- **Database:** PostgreSQL (`pg`) in serverless production + Node.js `node:sqlite` locally
- **Data Feeds:** MSRC CVRF v3.0, CISA KEV, NVD API 2.0, OSV.dev, FIRST EPSS
- **AI Simplification:** Google Gemini API (`gemini-2.5-flash`) strictly guardrailed on verified JSON
