import path from "node:path";
import type { Pool as PgPool } from "pg";

type SqlParam = string | number | null;

const SCHEMA_STATEMENTS = [
  `CREATE TABLE IF NOT EXISTS cves (
    cve_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    cvss_score REAL,
    severity TEXT NOT NULL DEFAULT 'UNKNOWN',
    is_kev INTEGER NOT NULL DEFAULT 0,
    kev_due_date TEXT,
    epss_score REAL,
    advisory_url TEXT,
    vendor TEXT,
    product TEXT,
    platform_type TEXT,
    required_action TEXT,
    source TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS advisories (
    advisory_id TEXT PRIMARY KEY,
    platform TEXT NOT NULL,
    title TEXT NOT NULL,
    url TEXT NOT NULL,
    fixed_summary TEXT,
    source TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS cve_advisory_map (
    cve_id TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    package_name TEXT NOT NULL,
    fixed_version TEXT,
    PRIMARY KEY (cve_id, advisory_id, ecosystem, package_name)
  )`,
  `CREATE TABLE IF NOT EXISTS kbs (
    kb_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    catalog_url TEXT NOT NULL,
    release_date TEXT,
    reboot_required INTEGER NOT NULL DEFAULT 1,
    is_superseded INTEGER NOT NULL DEFAULT 0,
    superseded_by TEXT
  )`,
  `CREATE TABLE IF NOT EXISTS cve_kb_map (
    cve_id TEXT NOT NULL,
    kb_id TEXT NOT NULL,
    product_name TEXT NOT NULL,
    os_family TEXT NOT NULL,
    PRIMARY KEY (cve_id, kb_id, product_name)
  )`,
  `CREATE TABLE IF NOT EXISTS remediation_cache (
    cache_key TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS patch_tuesday_history (
    bulletin_id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    release_date TEXT,
    total_flaws INTEGER NOT NULL DEFAULT 0,
    zero_days INTEGER NOT NULL DEFAULT 0,
    critical_count INTEGER NOT NULL DEFAULT 0,
    top_kb_id TEXT,
    zero_day_cves_json TEXT NOT NULL DEFAULT '[]',
    source_label TEXT DEFAULT 'MSRC',
    updated_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_cve_kb_map_kb ON cve_kb_map(kb_id)`,
  `CREATE INDEX IF NOT EXISTS idx_cve_kb_map_cve ON cve_kb_map(cve_id)`,
  `CREATE INDEX IF NOT EXISTS idx_cve_kb_map_os ON cve_kb_map(os_family)`,
  `CREATE INDEX IF NOT EXISTS idx_cves_kev ON cves(is_kev)`,
  `CREATE INDEX IF NOT EXISTS idx_cve_adv_map_cve ON cve_advisory_map(cve_id)`,
  `CREATE INDEX IF NOT EXISTS idx_cve_adv_map_adv ON cve_advisory_map(advisory_id)`,
];

const CVE_MIGRATION_COLUMNS = [
  { name: "vendor", type: "TEXT" },
  { name: "product", type: "TEXT" },
  { name: "platform_type", type: "TEXT" },
  { name: "required_action", type: "TEXT" },
];

let pgPool: PgPool | null = null;
let sqliteDb: import("node:sqlite").DatabaseSync | null = null;
let schemaReady: Promise<void> | null = null;

function toPgSql(sql: string): string {
  let idx = 0;
  return sql.replace(/\?/g, () => `$${++idx}`);
}

function getSqliteDb() {
  if (sqliteDb) return sqliteDb;
  const sqliteMod = process.getBuiltinModule("node:sqlite") as typeof import("node:sqlite") | undefined;
  if (!sqliteMod?.DatabaseSync) {
    throw new Error("Built-in node:sqlite module is unavailable in this Node.js runtime (requires Node 22.5+).");
  }
  const dbPath = process.env.SQLITE_DB_PATH || path.join(process.cwd(), "patch-lookup.db");
  sqliteDb = new sqliteMod.DatabaseSync(dbPath);
  sqliteDb.exec("PRAGMA journal_mode = WAL;");
  return sqliteDb;
}

async function getPgPool(): Promise<PgPool> {
  if (pgPool) return pgPool;
  const { Pool } = await import("pg");
  pgPool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.DATABASE_URL?.includes("localhost") ? false : { rejectUnauthorized: false },
  });
  return pgPool;
}

export async function ensureSchema(): Promise<void> {
  if (schemaReady) return schemaReady;
  schemaReady = (async () => {
    if (process.env.DATABASE_URL) {
      const pool = await getPgPool();
      for (const stmt of SCHEMA_STATEMENTS) {
        await pool.query(stmt);
      }
      for (const col of CVE_MIGRATION_COLUMNS) {
        await pool.query(`ALTER TABLE cves ADD COLUMN IF NOT EXISTS ${col.name} ${col.type}`);
      }
      await pool.query(`ALTER TABLE patch_tuesday_history ADD COLUMN IF NOT EXISTS source_label TEXT DEFAULT 'MSRC'`);
    } else {
      const db = getSqliteDb();
      for (const stmt of SCHEMA_STATEMENTS) {
        db.exec(stmt);
      }
      const existingCols = new Set(
        (db.prepare("PRAGMA table_info(cves)").all() as Array<{ name: string }>).map((c) => c.name)
      );
      for (const col of CVE_MIGRATION_COLUMNS) {
        if (!existingCols.has(col.name)) {
          db.exec(`ALTER TABLE cves ADD COLUMN ${col.name} ${col.type}`);
        }
      }
      const ptCols = new Set(
        (db.prepare("PRAGMA table_info(patch_tuesday_history)").all() as Array<{ name: string }>).map((c) => c.name)
      );
      if (!ptCols.has("source_label")) {
        db.exec(`ALTER TABLE patch_tuesday_history ADD COLUMN source_label TEXT DEFAULT 'MSRC'`);
      }
    }
  })();
  return schemaReady;
}

export async function queryAll<T = Record<string, unknown>>(
  sql: string,
  params: SqlParam[] = []
): Promise<T[]> {
  await ensureSchema();
  if (process.env.DATABASE_URL) {
    const pool = await getPgPool();
    const res = await pool.query(toPgSql(sql), params);
    return res.rows as T[];
  }
  const db = getSqliteDb();
  return db.prepare(sql).all(...params) as T[];
}

export async function queryOne<T = Record<string, unknown>>(
  sql: string,
  params: SqlParam[] = []
): Promise<T | null> {
  const rows = await queryAll<T>(sql, params);
  return rows[0] ?? null;
}

export async function execute(sql: string, params: SqlParam[] = []): Promise<void> {
  await ensureSchema();
  if (process.env.DATABASE_URL) {
    const pool = await getPgPool();
    await pool.query(toPgSql(sql), params);
    return;
  }
  const db = getSqliteDb();
  db.prepare(sql).run(...params);
}

/**
 * Executes a multi-row INSERT/UPSERT in chunks to avoid per-row round-trips on Postgres/SQLite.
 */
export async function executeBatch(
  sqlPrefix: string,
  rows: SqlParam[][],
  sqlSuffix = "",
  chunkSize = 400
): Promise<void> {
  if (rows.length === 0) return;
  await ensureSchema();
  const cols = rows[0].length;
  const rowPlaceholder = `(${Array(cols).fill("?").join(", ")})`;

  if (process.env.DATABASE_URL) {
    const pool = await getPgPool();
    for (let i = 0; i < rows.length; i += chunkSize) {
      const chunk = rows.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => rowPlaceholder).join(", ");
      const flatParams = chunk.flat();
      await pool.query(toPgSql(`${sqlPrefix} ${placeholders} ${sqlSuffix}`), flatParams);
    }
    return;
  }

  const db = getSqliteDb();
  db.exec("BEGIN");
  try {
    for (let i = 0; i < rows.length; i += chunkSize) {
      const chunk = rows.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => rowPlaceholder).join(", ");
      const flatParams = chunk.flat();
      db.prepare(`${sqlPrefix} ${placeholders} ${sqlSuffix}`).run(...flatParams);
    }
    db.exec("COMMIT");
  } catch (err) {
    db.exec("ROLLBACK");
    throw err;
  }
}

/** Reset cached connections/schema state (used by tests with custom SQLITE_DB_PATH). */
export function resetDbForTests(): void {
  if (sqliteDb) {
    sqliteDb.close();
    sqliteDb = null;
  }
  schemaReady = null;
}
