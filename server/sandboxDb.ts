import crypto from 'node:crypto';
import initSqlJs, { type Database, type SqlJsStatic } from 'sql.js';
import { hashPassword } from './security.ts';

let sqlModulePromise: Promise<SqlJsStatic> | null = null;

async function getSqlModule(): Promise<SqlJsStatic> {
  if (!sqlModulePromise) {
    sqlModulePromise = initSqlJs();
  }
  return sqlModulePromise;
}

export interface InvoiceRow {
  id: number;
  owner_id: number;
  invoice_number: string;
  client_name: string;
  amount_cents: number;
  status: string;
  private_notes: string;
}

export interface UserRow {
  id: number;
  email: string;
  display_name: string;
  department: string;
  role: 'owner' | 'member' | 'admin';
  plan_tier: string;
  password_hash: string;
  legacy_sha256_hash: string;
}

/**
 * Creates a fresh, completely isolated in-memory SQLite database seeded with
 * synthetic tenant records for deterministic, zero-risk security verification.
 */
export async function createEphemeralSandboxDb(): Promise<Database> {
  const SQL = await getSqlModule();
  const db = new SQL.Database();

  db.run(`
    CREATE TABLE users (
      id INTEGER PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      display_name TEXT NOT NULL,
      department TEXT NOT NULL,
      role TEXT NOT NULL,
      plan_tier TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      legacy_sha256_hash TEXT NOT NULL
    );

    CREATE TABLE invoices (
      id INTEGER PRIMARY KEY,
      owner_id INTEGER NOT NULL,
      invoice_number TEXT NOT NULL,
      client_name TEXT NOT NULL,
      amount_cents INTEGER NOT NULL,
      status TEXT NOT NULL,
      private_notes TEXT NOT NULL
    );
  `);

  const legacyHash = (sample: string) =>
    `sha256:${crypto.createHash('sha256').update(sample).digest('hex').slice(0, 32)}...`;

  const seedUsers = [
    [1, 'sarah@globex.test', 'Sarah Chen', 'Executive Finance', 'owner', 'enterprise', hashPassword('demo-sarah-vault'), legacyHash('sarah-demo')],
    [2, 'alex@acme.test', 'Alex Rivera', 'Operations', 'member', 'starter', hashPassword('demo-alex-vault'), legacyHash('alex-demo')],
    [3, 'admin@vanguard.test', 'Morgan Vance', 'Security Engineering', 'admin', 'internal', hashPassword('demo-admin-vault'), legacyHash('admin-demo')],
  ];

  const userStmt = db.prepare(`
    INSERT INTO users (id, email, display_name, department, role, plan_tier, password_hash, legacy_sha256_hash)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);
  for (const row of seedUsers) {
    userStmt.run(row);
  }
  userStmt.free();

  const seedInvoices = [
    [1001, 1, 'INV-1001', 'Globex Holdings Ltd.', 4850000, 'paid', 'CONFIDENTIAL WIRE: Routing 021000021 / Acct ****8841 - Executive Retainer Q4'],
    [1002, 1, 'INV-1002', 'Globex Infrastructure', 1920000, 'pending', 'M&A Advisory Holdback - Release pending board sign-off'],
    [1003, 2, 'INV-1003', 'Acme Consulting Group', 640000, 'paid', 'Standard Net-30 consulting milestone delivery'],
    [1004, 2, 'INV-1004', 'Acme Cloud Services', 315000, 'draft', 'Monthly retainer for infrastructure maintenance'],
  ];

  const invStmt = db.prepare(`
    INSERT INTO invoices (id, owner_id, invoice_number, client_name, amount_cents, status, private_notes)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `);
  for (const row of seedInvoices) {
    invStmt.run(row);
  }
  invStmt.free();

  return db;
}

/**
 * Helper to execute a parameterized SELECT query and return typed object rows.
 */
export function queryParameterized<T extends object>(
  db: Database,
  sql: string,
  params: (string | number | null)[] = [],
): T[] {
  const stmt = db.prepare(sql);
  stmt.bind(params);
  const rows: T[] = [];
  while (stmt.step()) {
    rows.push(stmt.getAsObject() as unknown as T);
  }
  stmt.free();
  return rows;
}
