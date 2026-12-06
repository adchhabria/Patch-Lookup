export type LookupType = "kb" | "cve" | "advisory";

export type PlatformType =
  | "windows"
  | "linux"
  | "macos"
  | "network"
  | "application"
  | "unknown";

export interface CveRecord {
  cve_id: string;
  title: string;
  description: string;
  cvss_score: number | null;
  severity: string;
  is_kev: number;
  kev_due_date: string | null;
  epss_score: number | null;
  advisory_url: string | null;
  vendor: string | null;
  product: string | null;
  platform_type: PlatformType | null;
  required_action: string | null;
  source: string;
  updated_at: string;
}

export interface KbRecord {
  kb_id: string;
  title: string;
  catalog_url: string;
  release_date: string | null;
  reboot_required: number;
  is_superseded: number;
  superseded_by: string | null;
}

export interface AdvisoryRecord {
  advisory_id: string;
  platform: PlatformType;
  title: string;
  url: string;
  fixed_summary: string | null;
  source: string;
  updated_at: string;
}

export interface AffectedTarget {
  vendor: string | null;
  product: string | null;
  ecosystem: string | null;
  packageName: string | null;
  fixedVersion: string | null;
  advisoryUrl: string | null;
}

export interface RemediationStep {
  step: number;
  title: string;
  instruction: string;
  advisorySummary?: string;
  summaryPoints?: string[];
  link?: { label: string; url: string };
}

export interface SysadminSnippets {
  powershellCheck: string;
  installCommand: string;
  intuneDetection: string;
}

export interface MappedCveSummary {
  cveId: string;
  title: string;
  severity: string;
  cvssScore: number | null;
  isKev: boolean;
  epssScore: number | null;
}

export interface MappedKbSummary {
  kbId: string;
  title: string;
  catalogUrl: string;
  osList: string[];
  rebootRequired: boolean;
  isSuperseded: boolean;
  supersededBy: string | null;
  totalCvesResolved: number;
}

export interface PatchTuesdaySummary {
  bulletinId: string;
  label: string;
  releaseDate: string | null;
  totalFlaws: number;
  zeroDays: number;
  criticalCount: number;
  topKbId: string | null;
  zeroDayCves: string[];
  sourceLabel?: string;
}

export interface RemediationCard {
  query: string;
  lookupType: LookupType;
  platformType: PlatformType;
  osFilter: string;
  cacheStatus: "HIT" | "MISS";
  generatedBy: "deterministic" | "gemini";
  headline: string;
  plainEnglishSummary: string;
  impactStats: {
    totalCvesResolved: number;
    activelyExploitedCount: number;
    highestSeverity: string;
    highestCvss: number | null;
    epssScore: number | null;
    rebootRequired: boolean;
  };
  osList: string[];
  primaryCatalogUrl: string | null;
  steps: RemediationStep[];
  sysadmin: SysadminSnippets;
  affectedTargets: AffectedTarget[];
  mappedCves: MappedCveSummary[];
  mappedKbs: MappedKbSummary[];
  sources: string[];
  updatedAt: string;
}
