"use client";

import { useEffect, useState } from "react";
import {
  AlertTriangle,
  Calendar,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  ExternalLink,
  ListChecks,
  RefreshCw,
  Search,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import type { PatchTuesdaySummary, PlatformType, RemediationCard } from "@/lib/types";

const OS_OPTIONS = ["all", "Windows 11", "Windows 10", "Windows Server"];

const DEFAULT_EXAMPLES = [
  { id: "KB5041585", label: "KB5041585 (Windows)" },
  { id: "CVE-2024-6387", label: "CVE-2024-6387 (Linux OpenSSH)" },
  { id: "CVE-2024-3400", label: "CVE-2024-3400 (Palo Alto PAN-OS)" },
  { id: "CVE-2023-20198", label: "CVE-2023-20198 (Cisco IOS XE)" },
];

const PLATFORM_LABELS: Record<PlatformType, string> = {
  windows: "Windows",
  linux: "Linux / OSS",
  macos: "macOS / Apple",
  network: "Network Device",
  application: "Application",
  unknown: "Multi-Platform",
};

export default function HomePage() {
  const [mode, setMode] = useState<"single" | "scanner">("single");
  const [query, setQuery] = useState("");
  const [batchInput, setBatchInput] = useState("");
  const [osFilter, setOsFilter] = useState("all");
  const [sysadminMode, setSysadminMode] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [card, setCard] = useState<RemediationCard | null>(null);
  const [batchResults, setBatchResults] = useState<RemediationCard[]>([]);
  const [showBreakdown, setShowBreakdown] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [trending, setTrending] = useState<{
    topKbs: Array<{ id: string; cveCount: number }>;
    topKevs: Array<{ id: string; title: string }>;
  }>({ topKbs: [], topKevs: [] });
  const [ptHistory, setPtHistory] = useState<PatchTuesdaySummary[]>([]);
  const [expandedMonth, setExpandedMonth] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [syncStatus, setSyncStatus] = useState<string | null>(null);
  const [showSecretPrompt, setShowSecretPrompt] = useState(false);
  const [cronSecretInput, setCronSecretInput] = useState("");

  function loadSidebarAndTrending() {
    fetch("/api/trending")
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (data) setTrending(data);
      })
      .catch(() => {});

    fetch("/api/patch-tuesday")
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (data?.history) {
          setPtHistory(data.history);
          if (data.history[0]?.bulletinId) {
            setExpandedMonth((prev) => prev ?? data.history[0].bulletinId);
          }
        }
      })
      .catch(() => {});
  }

  useEffect(() => {
    loadSidebarAndTrending();
  }, []);

  async function runManualSync(providedSecret?: string) {
    const secret =
      providedSecret ??
      (typeof window !== "undefined" ? window.sessionStorage.getItem("patch_lookup_cron_secret") || "" : "");
    setSyncing(true);
    setSyncStatus(null);
    try {
      const headers: Record<string, string> = {};
      if (secret) headers.Authorization = `Bearer ${secret}`;
      const res = await fetch("/api/sync", { method: "POST", headers });
      const data = await res.json();
      if (res.status === 401) {
        setShowSecretPrompt(true);
        setSyncStatus("Enter your CRON_SECRET to authorize manual sync.");
        return;
      }
      if (!res.ok || !data.ok) {
        setSyncStatus(data.error || "Sync failed.");
        return;
      }
      if (secret && typeof window !== "undefined") {
        window.sessionStorage.setItem("patch_lookup_cron_secret", secret);
      }
      setShowSecretPrompt(false);
      setSyncStatus(
        `Synced ${data.msrc?.historyMonths ?? 12}M history, ${data.msrc?.cves ?? 0} CVEs & ${data.kev?.count ?? 0} KEVs.`
      );
      loadSidebarAndTrending();
    } catch {
      setSyncStatus("Network error while syncing.");
    } finally {
      setSyncing(false);
    }
  }

  async function runLookup(targetQuery: string, targetOs = osFilter) {
    const trimmed = targetQuery.trim();
    if (!trimmed) return;
    setMode("single");
    setQuery(trimmed);
    setLoading(true);
    setError(null);
    setShowBreakdown(false);
    try {
      const res = await fetch(
        `/api/lookup?q=${encodeURIComponent(trimmed)}&os=${encodeURIComponent(targetOs)}`
      );
      const data = await res.json();
      if (!res.ok) {
        setCard(null);
        setError(data.error || "Lookup failed.");
      } else {
        setCard(data as RemediationCard);
      }
    } catch {
      setCard(null);
      setError("Network error while looking up remediation steps.");
    } finally {
      setLoading(false);
    }
  }

  async function runBatchLookup() {
    const tokens = batchInput
      .split(/[\s,;]+/)
      .map((t) => t.trim())
      .filter(Boolean);
    if (tokens.length === 0) return;

    setLoading(true);
    setError(null);
    setCard(null);
    try {
      const res = await fetch("/api/lookup/batch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ queries: tokens, os: osFilter }),
      });
      const data = await res.json();
      if (!res.ok) {
        setBatchResults([]);
        setError(data.error || "Batch lookup failed.");
      } else {
        setBatchResults(data.items ?? []);
        if ((data.items ?? []).length === 0) {
          setError("No valid CVE, KB, or advisory IDs found in pasted scanner text.");
        }
      }
    } catch {
      setError("Network error during scanner batch triage.");
    } finally {
      setLoading(false);
    }
  }

  function handleCopy(text: string, key: string) {
    navigator.clipboard?.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1500);
  }

  function severityBadge(sev: string) {
    const map: Record<string, string> = {
      CRITICAL: "bg-red-500/20 text-red-300 border-red-500/40",
      HIGH: "bg-orange-500/20 text-orange-300 border-orange-500/40",
      MEDIUM: "bg-amber-500/20 text-amber-300 border-amber-500/40",
      LOW: "bg-sky-500/20 text-sky-300 border-sky-500/40",
    };
    return map[sev] || "bg-slate-700/40 text-slate-300 border-slate-600";
  }

  return (
    <main className="mx-auto max-w-6xl px-4 py-10 sm:py-14">
      <header className="mb-8 text-center">
        <div className="mb-3 inline-flex items-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-300">
          <ShieldCheck className="h-3.5 w-3.5" />
          Windows • Linux • macOS • Network Devices & Scanners
        </div>
        <h1 className="text-3xl font-bold tracking-tight text-white sm:text-4xl">
          Patch Lookup
        </h1>
        <p className="mt-2 text-sm text-slate-400 sm:text-base">
          Enter any CVE, Microsoft KB, Linux advisory (USN/DSA/RHSA), or network PSIRT—or paste scanner findings.
        </p>
      </header>

      <div className="grid grid-cols-1 items-start gap-6 lg:grid-cols-[1fr_320px]">
        <div className="min-w-0">

      {/* Search & Mode Bar */}
      <section className="rounded-2xl border border-slate-800 bg-[#121826] p-4 shadow-xl sm:p-6">
        <div className="mb-4 flex gap-2">
          <button
            type="button"
            onClick={() => setMode("single")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
              mode === "single"
                ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/40"
                : "text-slate-400 hover:bg-slate-800"
            }`}
          >
            <Search className="h-3.5 w-3.5" />
            Single CVE / Advisory
          </button>
          <button
            type="button"
            onClick={() => setMode("scanner")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
              mode === "scanner"
                ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/40"
                : "text-slate-400 hover:bg-slate-800"
            }`}
          >
            <ListChecks className="h-3.5 w-3.5" />
            Scanner / Bulk Paste (Nessus, Qualys, OpenVAS)
          </button>
        </div>

        {mode === "single" ? (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              runLookup(query);
            }}
            className="flex flex-col gap-3 sm:flex-row"
          >
            <div className="relative flex-1">
              <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="CVE-2024-6387, KB5041585, USN-6949-1, cisco-sa-..., PAN-SA-..."
                className="w-full rounded-xl border border-slate-700 bg-[#0b0f17] py-3 pl-10 pr-4 text-sm text-white placeholder-slate-500 focus:border-emerald-500 focus:outline-none"
              />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="rounded-xl bg-emerald-500 px-6 py-3 text-sm font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-60"
            >
              {loading ? "Checking..." : "Get Fix"}
            </button>
          </form>
        ) : (
          <div className="space-y-3">
            <textarea
              rows={3}
              value={batchInput}
              onChange={(e) => setBatchInput(e.target.value)}
              placeholder="Paste up to 25 CVEs or KBs from Nessus, Qualys, OpenVAS, or Trivy (e.g. CVE-2024-3400, CVE-2023-20198, CVE-2024-6387)..."
              className="w-full rounded-xl border border-slate-700 bg-[#0b0f17] p-3 font-mono text-xs text-white placeholder-slate-500 focus:border-emerald-500 focus:outline-none"
            />
            <button
              type="button"
              onClick={runBatchLookup}
              disabled={loading}
              className="rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-60"
            >
              {loading ? "Triaging Scanner List..." : "Prioritize & Get Fixes"}
            </button>
          </div>
        )}

        {/* OS Filters + Mode Toggle */}
        <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-slate-800/80 pt-4">
          <div className="flex flex-wrap items-center gap-1.5">
            {OS_OPTIONS.map((os) => (
              <button
                key={os}
                type="button"
                onClick={() => {
                  setOsFilter(os);
                  if (mode === "single" && query.trim()) runLookup(query, os);
                }}
                className={`rounded-lg px-2.5 py-1 text-xs font-medium transition ${
                  osFilter === os
                    ? "bg-slate-700 text-white"
                    : "text-slate-400 hover:bg-slate-800 hover:text-slate-200"
                }`}
              >
                {os === "all" ? "All Platforms" : os}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => setSysadminMode((v) => !v)}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1 text-xs font-medium transition ${
              sysadminMode
                ? "border-sky-500/50 bg-sky-500/15 text-sky-300"
                : "border-slate-700 bg-slate-800/60 text-slate-300 hover:bg-slate-800"
            }`}
          >
            <Terminal className="h-3.5 w-3.5" />
            {sysadminMode ? "Sysadmin Mode: ON" : "Simple Steps Mode"}
          </button>
        </div>

        {/* Trending / Example Chips */}
        <div className="mt-4 flex flex-wrap items-center gap-2 text-xs text-slate-400">
          <span>Quick lookup:</span>
          {trending.topKbs.slice(0, 2).map((k) => (
            <button
              key={k.id}
              type="button"
              onClick={() => runLookup(k.id)}
              className="rounded-md border border-slate-700/80 bg-slate-800/50 px-2 py-1 text-slate-200 hover:border-emerald-500/50 hover:text-emerald-300"
            >
              {k.id} ({k.cveCount} CVEs)
            </button>
          ))}
          {(trending.topKbs.length > 0 ? DEFAULT_EXAMPLES.slice(1) : DEFAULT_EXAMPLES).map((ex) => (
            <button
              key={ex.id}
              type="button"
              onClick={() => runLookup(ex.id)}
              className="rounded-md border border-slate-700/80 bg-slate-800/50 px-2 py-1 text-slate-200 hover:border-emerald-500/50 hover:text-emerald-300"
            >
              {ex.label}
            </button>
          ))}
          {trending.topKevs.slice(0, 2).map((kev) => (
            <button
              key={kev.id}
              type="button"
              onClick={() => runLookup(kev.id)}
              className="rounded-md border border-red-500/30 bg-red-500/10 px-2 py-1 text-red-300 hover:bg-red-500/20"
            >
              {kev.id} (KEV)
            </button>
          ))}
        </div>
      </section>

      {error && (
        <div className="mt-6 flex items-center gap-3 rounded-xl border border-red-500/40 bg-red-500/10 p-4 text-sm text-red-200">
          <AlertTriangle className="h-5 w-5 shrink-0 text-red-400" />
          <span>{error}</span>
        </div>
      )}

      {/* Batch Scanner Triage Table */}
      {mode === "scanner" && batchResults.length > 0 && !card && (
        <section className="mt-6 rounded-2xl border border-slate-800 bg-[#121826] p-5 shadow-xl">
          <h2 className="mb-3 text-lg font-bold text-white">
            Prioritized Scanner Triage ({batchResults.length} findings)
          </h2>
          <div className="overflow-x-auto rounded-xl border border-slate-800 bg-[#0b0f17]">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="p-3">ID</th>
                  <th className="p-3">Platform</th>
                  <th className="p-3">Severity</th>
                  <th className="p-3">Recommended Fix</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {batchResults.map((item) => (
                  <tr key={item.query} className="hover:bg-slate-800/40">
                    <td className="p-3 font-mono">
                      <button
                        type="button"
                        onClick={() => setCard(item)}
                        className="text-emerald-400 hover:underline"
                      >
                        {item.query}
                      </button>
                    </td>
                    <td className="p-3 text-slate-300">{PLATFORM_LABELS[item.platformType]}</td>
                    <td className="p-3">
                      <span
                        className={`rounded border px-1.5 py-0.5 text-[11px] font-semibold ${severityBadge(
                          item.impactStats.highestSeverity
                        )}`}
                      >
                        {item.impactStats.highestSeverity}
                        {item.impactStats.activelyExploitedCount > 0 ? " • KEV" : ""}
                      </span>
                    </td>
                    <td className="p-3 text-slate-200">{item.headline}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Remediation Card */}
      {card && (
        <article className="mt-6 space-y-5 rounded-2xl border border-slate-800 bg-[#121826] p-5 shadow-xl sm:p-7">
          {/* Header & Impact Badges */}
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="rounded-md bg-slate-800 px-2 py-0.5 font-mono text-xs text-slate-300">
                  {card.query}
                </span>
                <span className="rounded-md border border-indigo-500/40 bg-indigo-500/15 px-2 py-0.5 text-xs font-medium text-indigo-300">
                  {PLATFORM_LABELS[card.platformType]}
                </span>
                <span
                  className={`rounded-md border px-2 py-0.5 text-xs font-semibold ${severityBadge(
                    card.impactStats.highestSeverity
                  )}`}
                >
                  {card.impactStats.highestSeverity}
                  {card.impactStats.highestCvss !== null ? ` (${card.impactStats.highestCvss})` : ""}
                </span>
                {card.impactStats.activelyExploitedCount > 0 && (
                  <span className="rounded-md border border-red-500/40 bg-red-500/20 px-2 py-0.5 text-xs font-semibold text-red-300">
                    {card.impactStats.activelyExploitedCount} Actively Exploited (CISA KEV)
                  </span>
                )}
              </div>
              <h2 className="mt-2 text-xl font-bold text-white sm:text-2xl">{card.headline}</h2>
            </div>

            <div className="text-right text-[11px] text-slate-500">
              <div>Cache: {card.cacheStatus}</div>
              <div>Sources: {card.sources.join(", ")}</div>
            </div>
          </div>

          {/* Plain English Impact Summary */}
          <p className="rounded-xl border border-slate-800 bg-[#0b0f17] p-4 text-sm leading-relaxed text-slate-200">
            {card.plainEnglishSummary}
          </p>

          {/* Key Stats */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-xl border border-slate-800/90 bg-[#0b0f17] p-3">
              <div className="text-xs text-slate-400">CVEs Cleared</div>
              <div className="mt-1 text-lg font-bold text-emerald-400">
                {card.impactStats.totalCvesResolved}
              </div>
            </div>
            <div className="rounded-xl border border-slate-800/90 bg-[#0b0f17] p-3">
              <div className="text-xs text-slate-400">Actively Exploited</div>
              <div className="mt-1 text-lg font-bold text-red-400">
                {card.impactStats.activelyExploitedCount}
              </div>
            </div>
            <div className="rounded-xl border border-slate-800/90 bg-[#0b0f17] p-3">
              <div className="text-xs text-slate-400">Reboot / Window</div>
              <div className="mt-1 text-lg font-bold text-slate-200">
                {card.impactStats.rebootRequired ? "Yes" : "No / Check"}
              </div>
            </div>
            <div className="rounded-xl border border-slate-800/90 bg-[#0b0f17] p-3">
              <div className="text-xs text-slate-400">Affected Targets</div>
              <div className="mt-1 truncate text-sm font-semibold text-slate-200">
                {card.osList.length > 0 ? card.osList.join(", ") : "See Advisory"}
              </div>
            </div>
          </div>

          {/* 3-Step Quick Fix */}
          <div>
            <h3 className="mb-3 text-sm font-semibold uppercase tracking-wider text-slate-400">
              3-Step Quick Fix
            </h3>
            <ol className="space-y-3">
              {card.steps.map((s) => (
                <li
                  key={s.step}
                  className="flex gap-3 rounded-xl border border-slate-800/80 bg-[#0b0f17] p-4"
                >
                  <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-emerald-500/20 text-xs font-bold text-emerald-300">
                    {s.step}
                  </span>
                  <div className="flex-1">
                    <div className="font-medium text-white">{s.title}</div>
                    <p className="mt-1 text-sm text-slate-400">{s.instruction}</p>
                    {(s.advisorySummary || (s.summaryPoints && s.summaryPoints.length > 0)) && (
                      <div className="mt-3 rounded-lg border border-slate-800 bg-[#121826] p-3 text-xs">
                        <div className="mb-1.5 font-semibold uppercase tracking-wider text-emerald-400">
                          Vendor Advisory Summary
                        </div>
                        {s.advisorySummary && (
                          <p className="leading-relaxed text-slate-200">{s.advisorySummary}</p>
                        )}
                        {s.summaryPoints && s.summaryPoints.length > 0 && (
                          <ul className="mt-2 space-y-1 border-t border-slate-800/80 pt-2 text-slate-300">
                            {s.summaryPoints.map((pt, idx) => (
                              <li key={idx} className="flex items-start gap-1.5">
                                <span className="text-emerald-400">•</span>
                                <span>{pt}</span>
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    )}
                    {s.link && (
                      <a
                        href={s.link.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="mt-2.5 inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400"
                      >
                        {s.link.label}
                        <ExternalLink className="h-3.5 w-3.5" />
                      </a>
                    )}
                  </div>
                </li>
              ))}
            </ol>
          </div>

          {/* Affected Packages / Firmware Targets (Linux & Network Devices) */}
          {card.affectedTargets.length > 0 && (
            <div>
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                Affected Packages / Firmware & Fixed Versions
              </h3>
              <div className="overflow-x-auto rounded-xl border border-slate-800 bg-[#0b0f17]">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-slate-400">
                    <tr>
                      <th className="p-2.5">OS / Vendor</th>
                      <th className="p-2.5">Package / Product</th>
                      <th className="p-2.5">Fixed Version</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {card.affectedTargets.map((t, idx) => (
                      <tr key={idx}>
                        <td className="p-2.5 text-slate-300">{t.ecosystem || t.vendor || "—"}</td>
                        <td className="p-2.5 font-mono text-slate-200">{t.packageName || t.product || "—"}</td>
                        <td className="p-2.5 font-mono text-emerald-400">
                          {t.fixedVersion || "See Advisory"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Sysadmin Mode Snippets */}
          {sysadminMode && (
            <div className="space-y-3 rounded-xl border border-sky-500/30 bg-sky-950/20 p-4">
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-sky-300">
                <Terminal className="h-4 w-4" />
                Sysadmin CLI & Verification Snippets
              </div>
              {(
                [
                  ["Check Current Version", card.sysadmin.powershellCheck, "ps"],
                  ["Install / Upgrade Command", card.sysadmin.installCommand, "inst"],
                  ["Verify / Re-Scan", card.sysadmin.intuneDetection, "intune"],
                ] as const
              ).map(([label, cmd, key]) => (
                <div key={key} className="rounded-lg border border-slate-800 bg-[#0b0f17] p-3">
                  <div className="mb-1 flex items-center justify-between text-xs text-slate-400">
                    <span>{label}</span>
                    <button
                      type="button"
                      onClick={() => handleCopy(cmd, key)}
                      className="inline-flex items-center gap-1 text-sky-300 hover:text-sky-200"
                    >
                      {copiedKey === key ? (
                        <>
                          <Check className="h-3.5 w-3.5" /> Copied
                        </>
                      ) : (
                        <>
                          <Copy className="h-3.5 w-3.5" /> Copy
                        </>
                      )}
                    </button>
                  </div>
                  <pre className="overflow-x-auto font-mono text-xs text-slate-200">{cmd}</pre>
                </div>
              ))}
            </div>
          )}

          {/* Expandable Mapped CVEs / KBs */}
          {(card.mappedCves.length > 0 || card.mappedKbs.length > 0) && (
            <div className="border-t border-slate-800 pt-4">
              <button
                type="button"
                onClick={() => setShowBreakdown((v) => !v)}
                className="flex w-full items-center justify-between text-sm font-medium text-slate-300 hover:text-white"
              >
                <span>
                  {card.lookupType === "kb"
                    ? `View ${card.mappedCves.length} mapped CVEs resolved by ${card.query}`
                    : card.lookupType === "advisory"
                      ? `View ${card.mappedCves.length} CVEs covered by ${card.query}`
                      : `View ${card.mappedKbs.length} mapped Microsoft KB updates`}
                </span>
                {showBreakdown ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
              </button>

              {showBreakdown && (
                <div className="mt-3 max-h-72 overflow-y-auto rounded-xl border border-slate-800 bg-[#0b0f17]">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-800 text-slate-400">
                      <tr>
                        <th className="p-2.5">ID</th>
                        <th className="p-2.5">Details</th>
                        <th className="p-2.5">Severity / Scope</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {card.lookupType === "kb" || card.lookupType === "advisory"
                        ? card.mappedCves.map((c) => (
                            <tr key={c.cveId} className="hover:bg-slate-800/30">
                              <td className="p-2.5 font-mono">
                                <button
                                  type="button"
                                  onClick={() => runLookup(c.cveId)}
                                  className="text-emerald-400 hover:underline"
                                >
                                  {c.cveId}
                                </button>
                              </td>
                              <td className="p-2.5 text-slate-300">{c.title}</td>
                              <td className="p-2.5">
                                {c.severity}
                                {c.isKev ? " • KEV" : ""}
                              </td>
                            </tr>
                          ))
                        : card.mappedKbs.map((k) => (
                            <tr key={k.kbId} className="hover:bg-slate-800/30">
                              <td className="p-2.5 font-mono">
                                <button
                                  type="button"
                                  onClick={() => runLookup(k.kbId)}
                                  className="text-emerald-400 hover:underline"
                                >
                                  {k.kbId}
                                </button>
                              </td>
                              <td className="p-2.5 text-slate-300">
                                {k.osList.join(", ")} ({k.totalCvesResolved} CVEs)
                              </td>
                              <td className="p-2.5">
                                <a
                                  href={k.catalogUrl}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className="text-sky-400 hover:underline"
                                >
                                  Catalog
                                </a>
                              </td>
                            </tr>
                          ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </article>
      )}
        </div>

        {/* 12-Month Patch Tuesday History Sidebar */}
        <aside className="rounded-2xl border border-slate-800 bg-[#121826] p-4 shadow-xl">
          <div className="mb-3 flex items-center justify-between border-b border-slate-800 pb-3">
            <div className="flex items-center gap-2 text-sm font-semibold text-white">
              <Calendar className="h-4 w-4 text-emerald-400" />
              Patch Tuesday History
            </div>
            <button
              type="button"
              onClick={() => runManualSync()}
              disabled={syncing}
              title="Sync MSRC & CISA KEV feeds now"
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800/70 px-2.5 py-1 text-[11px] font-medium text-slate-200 transition hover:border-emerald-500/50 hover:text-emerald-300 disabled:opacity-60"
            >
              <RefreshCw className={`h-3 w-3 ${syncing ? "animate-spin" : ""}`} />
              {syncing ? "Syncing..." : "Sync Now"}
            </button>
          </div>

          {showSecretPrompt && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (cronSecretInput.trim()) runManualSync(cronSecretInput.trim());
              }}
              className="mb-3 space-y-2 rounded-xl border border-amber-500/30 bg-amber-500/10 p-2.5"
            >
              <input
                type="password"
                value={cronSecretInput}
                onChange={(e) => setCronSecretInput(e.target.value)}
                placeholder="Paste CRON_SECRET..."
                className="w-full rounded-lg border border-slate-700 bg-[#0b0f17] px-2.5 py-1.5 text-xs text-white placeholder-slate-500 focus:border-emerald-500 focus:outline-none"
              />
              <button
                type="submit"
                disabled={syncing}
                className="w-full rounded-lg bg-emerald-500 py-1 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
              >
                Authorize & Sync
              </button>
            </form>
          )}

          {syncStatus && (
            <div className="mb-3 rounded-lg border border-slate-800 bg-[#0b0f17] px-2.5 py-2 text-[11px] text-slate-300">
              {syncStatus}
            </div>
          )}

          {ptHistory.length === 0 ? (
            <p className="text-xs text-slate-500">
              Run <code className="text-slate-300">/api/sync</code> to load the 12-month Microsoft Patch Tuesday history.
            </p>
          ) : (
            <div className="space-y-2">
              {ptHistory.map((m) => {
                const isOpen = expandedMonth === m.bulletinId;
                return (
                  <div
                    key={m.bulletinId}
                    className="rounded-xl border border-slate-800/90 bg-[#0b0f17] transition hover:border-slate-700"
                  >
                    <button
                      type="button"
                      onClick={() => setExpandedMonth(isOpen ? null : m.bulletinId)}
                      className="flex w-full items-center justify-between p-3 text-left"
                    >
                      <div>
                        <div className="text-xs font-semibold text-white">{m.label}</div>
                        <div className="mt-0.5 text-[11px] text-slate-400">
                          {m.totalFlaws.toLocaleString()} flaws
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        <span
                          className={`rounded-md px-2 py-0.5 text-[11px] font-semibold ${
                            m.zeroDays > 0
                              ? "border border-red-500/40 bg-red-500/15 text-red-300"
                              : "bg-slate-800 text-slate-400"
                          }`}
                        >
                          {m.zeroDays} {m.zeroDays === 1 ? "zero-day" : "zero-days"}
                        </span>
                        {isOpen ? (
                          <ChevronUp className="h-3.5 w-3.5 text-slate-400" />
                        ) : (
                          <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
                        )}
                      </div>
                    </button>

                    {isOpen && (
                      <div className="space-y-2 border-t border-slate-800/80 px-3 pb-3 pt-2 text-[11px]">
                        <div className="flex justify-between text-slate-400">
                          <span>Critical severity:</span>
                          <span className="font-semibold text-orange-300">{m.criticalCount}</span>
                        </div>
                        {m.topKbId && (
                          <div className="flex items-center justify-between text-slate-400">
                            <span>Top rollup:</span>
                            <button
                              type="button"
                              onClick={() => runLookup(m.topKbId!)}
                              className="font-mono text-emerald-400 hover:underline"
                            >
                              {m.topKbId}
                            </button>
                          </div>
                        )}
                        {m.zeroDayCves.length > 0 && (
                          <div>
                            <div className="mb-1 text-slate-400">Zero-day CVEs:</div>
                            <div className="flex flex-wrap gap-1">
                              {m.zeroDayCves.slice(0, 8).map((cve) => (
                                <button
                                  key={cve}
                                  type="button"
                                  onClick={() => runLookup(cve)}
                                  className="rounded border border-red-500/30 bg-red-500/10 px-1.5 py-0.5 font-mono text-[10px] text-red-300 hover:bg-red-500/20"
                                >
                                  {cve}
                                </button>
                              ))}
                            </div>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </aside>
      </div>
    </main>
  );
}
