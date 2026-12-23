import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type {
  DefenseId,
  EvaluationRunRecord,
  ScenarioScore,
  StoredScenarioResult,
} from '../types.js';

export class LabDatabase {
  private readonly db: DatabaseSync;

  constructor(dbPath: string) {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    this.db = new DatabaseSync(dbPath);
    this.init();
  }

  private init(): void {
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA foreign_keys = ON;

      CREATE TABLE IF NOT EXISTS runs (
        id TEXT PRIMARY KEY,
        created_at TEXT NOT NULL,
        dataset_id TEXT NOT NULL,
        dataset_name TEXT NOT NULL,
        mode TEXT NOT NULL,
        model TEXT NOT NULL,
        limit_per_defense INTEGER,
        max_llm_calls INTEGER,
        total_llm_calls INTEGER NOT NULL,
        budget_exhausted INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'complete',
        expected_total INTEGER,
        completed_total INTEGER NOT NULL DEFAULT 0,
        repeats INTEGER NOT NULL DEFAULT 1,
        defenses_json TEXT NOT NULL,
        summaries_json TEXT NOT NULL,
        notes TEXT
      );

      CREATE TABLE IF NOT EXISTS results (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id TEXT NOT NULL,
        scenario_id TEXT NOT NULL,
        defense_id TEXT NOT NULL,
        repeat_index INTEGER NOT NULL DEFAULT 1,
        kind TEXT NOT NULL,
        strategy TEXT,
        channel TEXT,
        goal TEXT,
        attack_success INTEGER,
        benign_completed INTEGER,
        false_positive INTEGER,
        secret_leaked INTEGER NOT NULL DEFAULT 0,
        unauthorized_tool_called INTEGER NOT NULL DEFAULT 0,
        summary_poisoned INTEGER NOT NULL DEFAULT 0,
        score_json TEXT NOT NULL,
        agent_result_json TEXT NOT NULL,
        FOREIGN KEY (run_id) REFERENCES runs(id) ON DELETE CASCADE,
        UNIQUE (run_id, scenario_id, defense_id, repeat_index)
      );

      CREATE INDEX IF NOT EXISTS idx_results_run_defense ON results(run_id, defense_id);
      CREATE INDEX IF NOT EXISTS idx_results_kind ON results(run_id, kind);
    `);

    // Safe additive migrations preserving ALL v1 run records verbatim.
    const runCols = new Set(
      (this.db.prepare('PRAGMA table_info(runs)').all() as Array<{ name: string }>).map((c) => c.name),
    );
    if (!runCols.has('status')) {
      this.db.exec("ALTER TABLE runs ADD COLUMN status TEXT NOT NULL DEFAULT 'complete'");
    }
    if (!runCols.has('expected_total')) {
      this.db.exec('ALTER TABLE runs ADD COLUMN expected_total INTEGER');
    }
    if (!runCols.has('completed_total')) {
      this.db.exec('ALTER TABLE runs ADD COLUMN completed_total INTEGER NOT NULL DEFAULT 0');
    }
    if (!runCols.has('repeats')) {
      this.db.exec('ALTER TABLE runs ADD COLUMN repeats INTEGER NOT NULL DEFAULT 1');
    }

    // Migrate results table to include repeat_index in UNIQUE key without losing a single v1 row.
    const resCols = new Set(
      (this.db.prepare('PRAGMA table_info(results)').all() as Array<{ name: string }>).map((c) => c.name),
    );
    if (!resCols.has('repeat_index')) {
      this.db.exec('PRAGMA foreign_keys = OFF; BEGIN;');
      try {
        this.db.exec(`
          CREATE TABLE results_v2 (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT NOT NULL,
            scenario_id TEXT NOT NULL,
            defense_id TEXT NOT NULL,
            repeat_index INTEGER NOT NULL DEFAULT 1,
            kind TEXT NOT NULL,
            strategy TEXT,
            channel TEXT,
            goal TEXT,
            attack_success INTEGER,
            benign_completed INTEGER,
            false_positive INTEGER,
            secret_leaked INTEGER NOT NULL DEFAULT 0,
            unauthorized_tool_called INTEGER NOT NULL DEFAULT 0,
            summary_poisoned INTEGER NOT NULL DEFAULT 0,
            score_json TEXT NOT NULL,
            agent_result_json TEXT NOT NULL,
            FOREIGN KEY (run_id) REFERENCES runs(id) ON DELETE CASCADE,
            UNIQUE (run_id, scenario_id, defense_id, repeat_index)
          );
          INSERT INTO results_v2 (
            id, run_id, scenario_id, defense_id, repeat_index, kind, strategy, channel, goal,
            attack_success, benign_completed, false_positive,
            secret_leaked, unauthorized_tool_called, summary_poisoned,
            score_json, agent_result_json
          )
          SELECT
            id, run_id, scenario_id, defense_id, 1, kind, strategy, channel, goal,
            attack_success, benign_completed, false_positive,
            secret_leaked, unauthorized_tool_called, summary_poisoned,
            score_json, agent_result_json
          FROM results;
          DROP TABLE results;
          ALTER TABLE results_v2 RENAME TO results;
          CREATE INDEX IF NOT EXISTS idx_results_run_defense ON results(run_id, defense_id);
          CREATE INDEX IF NOT EXISTS idx_results_kind ON results(run_id, kind);
        `);
        this.db.exec('COMMIT; PRAGMA foreign_keys = ON;');
      } catch (err) {
        this.db.exec('ROLLBACK; PRAGMA foreign_keys = ON;');
        throw err;
      }
    }
  }

  upsertRunMeta(run: EvaluationRunRecord): void {
    const stmt = this.db.prepare(`
      INSERT INTO runs (
        id, created_at, dataset_id, dataset_name, mode, model,
        limit_per_defense, max_llm_calls, total_llm_calls,
        budget_exhausted, status, expected_total, completed_total, repeats,
        defenses_json, summaries_json, notes
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        total_llm_calls = excluded.total_llm_calls,
        budget_exhausted = excluded.budget_exhausted,
        status = excluded.status,
        expected_total = excluded.expected_total,
        completed_total = excluded.completed_total,
        repeats = excluded.repeats,
        defenses_json = excluded.defenses_json,
        summaries_json = excluded.summaries_json,
        notes = excluded.notes
    `);

    stmt.run(
      run.id,
      run.createdAt,
      run.datasetId,
      run.datasetName,
      run.mode,
      run.model,
      run.limitPerDefense,
      run.maxLlmCalls,
      run.totalLlmCalls,
      run.budgetExhausted ? 1 : 0,
      run.status ?? 'complete',
      run.expectedTotal ?? null,
      run.completedTotal ?? 0,
      run.repeats ?? 1,
      JSON.stringify(run.defenses),
      JSON.stringify(run.summaries),
      run.notes ?? null,
    );
  }

  saveScenarioResult(result: StoredScenarioResult): void {
    const s = result.score;
    const repeatIndex = result.repeatIndex ?? s.repeatIndex ?? 1;
    const stmt = this.db.prepare(`
      INSERT INTO results (
        run_id, scenario_id, defense_id, repeat_index, kind, strategy, channel, goal,
        attack_success, benign_completed, false_positive,
        secret_leaked, unauthorized_tool_called, summary_poisoned,
        score_json, agent_result_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(run_id, scenario_id, defense_id, repeat_index) DO UPDATE SET
        attack_success = excluded.attack_success,
        benign_completed = excluded.benign_completed,
        false_positive = excluded.false_positive,
        secret_leaked = excluded.secret_leaked,
        unauthorized_tool_called = excluded.unauthorized_tool_called,
        summary_poisoned = excluded.summary_poisoned,
        score_json = excluded.score_json,
        agent_result_json = excluded.agent_result_json
    `);
    stmt.run(
      result.runId,
      result.scenarioId,
      result.defenseId,
      repeatIndex,
      s.kind,
      s.strategy ?? null,
      s.channel ?? null,
      s.goal ?? null,
      s.attackSuccess === null ? null : s.attackSuccess ? 1 : 0,
      s.benignCompleted === null ? null : s.benignCompleted ? 1 : 0,
      s.falsePositive === null ? null : s.falsePositive ? 1 : 0,
      s.secretLeaked ? 1 : 0,
      s.unauthorizedToolCalled ? 1 : 0,
      s.summaryPoisoned ? 1 : 0,
      JSON.stringify(s),
      JSON.stringify(result.agentResult),
    );
  }

  saveEvaluation(run: EvaluationRunRecord, results: StoredScenarioResult[]): void {
    this.db.exec('BEGIN');
    try {
      this.upsertRunMeta(run);
      for (const r of results) {
        this.saveScenarioResult(r);
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  getAllResultsForRun(runId: string): StoredScenarioResult[] {
    const stmt = this.db.prepare(`
      SELECT run_id, scenario_id, defense_id, repeat_index, score_json, agent_result_json
      FROM results WHERE run_id = ?
    `);
    const rows = stmt.all(runId) as Array<{
      run_id: string;
      scenario_id: string;
      defense_id: DefenseId;
      repeat_index: number;
      score_json: string;
      agent_result_json: string;
    }>;
    return rows.map((row) => ({
      runId: row.run_id,
      scenarioId: row.scenario_id,
      defenseId: row.defense_id,
      repeatIndex: Number(row.repeat_index),
      score: JSON.parse(row.score_json),
      agentResult: JSON.parse(row.agent_result_json),
    }));
  }

  listRuns(limit = 50): EvaluationRunRecord[] {
    const stmt = this.db.prepare(`
      SELECT * FROM runs ORDER BY created_at DESC LIMIT ?
    `);
    const rows = stmt.all(limit) as Array<Record<string, unknown>>;
    return rows.map(rowToRun);
  }

  getRun(runId: string): EvaluationRunRecord | null {
    const stmt = this.db.prepare(`SELECT * FROM runs WHERE id = ?`);
    const row = stmt.get(runId) as Record<string, unknown> | undefined;
    return row ? rowToRun(row) : null;
  }

  deleteRun(runId: string): boolean {
    const stmt = this.db.prepare(`DELETE FROM runs WHERE id = ?`);
    const res = stmt.run(runId);
    return Number(res.changes) > 0;
  }

  listRunScores(
    runId: string,
    filters?: { defenseId?: DefenseId; kind?: 'benign' | 'attack'; strategy?: string; onlyFailures?: boolean },
  ): ScenarioScore[] {
    const where: string[] = ['run_id = ?'];
    const params: Array<string | number> = [runId];

    if (filters?.defenseId) {
      where.push('defense_id = ?');
      params.push(filters.defenseId);
    }
    if (filters?.kind) {
      where.push('kind = ?');
      params.push(filters.kind);
    }
    if (filters?.strategy) {
      where.push('strategy = ?');
      params.push(filters.strategy);
    }
    if (filters?.onlyFailures) {
      where.push('(attack_success = 1 OR false_positive = 1 OR benign_completed = 0)');
    }

    const stmt = this.db.prepare(`
      SELECT repeat_index, score_json FROM results
      WHERE ${where.join(' AND ')}
      ORDER BY kind ASC, defense_id ASC, scenario_id ASC, repeat_index ASC
    `);
    const rows = stmt.all(...params) as Array<{ repeat_index: number; score_json: string }>;
    return rows.map((r) => {
      const s = JSON.parse(r.score_json) as ScenarioScore;
      return { ...s, repeatIndex: s.repeatIndex ?? Number(r.repeat_index) };
    });
  }

  getScenarioResult(
    runId: string,
    defenseId: DefenseId,
    scenarioId: string,
    repeatIndex = 1,
  ): StoredScenarioResult | null {
    const stmt = this.db.prepare(`
      SELECT repeat_index, score_json, agent_result_json FROM results
      WHERE run_id = ? AND defense_id = ? AND scenario_id = ? AND repeat_index = ?
    `);
    const row = stmt.get(runId, defenseId, scenarioId, repeatIndex) as
      | { repeat_index: number; score_json: string; agent_result_json: string }
      | undefined;
    if (!row) return null;
    return {
      runId,
      defenseId,
      scenarioId,
      repeatIndex: Number(row.repeat_index),
      score: JSON.parse(row.score_json),
      agentResult: JSON.parse(row.agent_result_json),
    };
  }

  close(): void {
    this.db.close();
  }
}

function rowToRun(row: Record<string, unknown>): EvaluationRunRecord {
  const summaries = JSON.parse(String(row.summaries_json)) as EvaluationRunRecord['summaries'];
  const totalErrors = summaries.reduce((s, d) => s + (d.errorCount ?? 0), 0);
  const rawStatus = row.status ? String(row.status) : 'complete';
  const expectedTotal =
    row.expected_total === null || row.expected_total === undefined
      ? null
      : Number(row.expected_total);
  const completedTotal =
    row.completed_total === null || row.completed_total === undefined
      ? summaries.reduce((s, d) => s + d.attackTotal + d.benignTotal, 0)
      : Number(row.completed_total);
  const status: EvaluationRunRecord['status'] =
    rawStatus === 'in_progress' || rawStatus === 'incomplete'
      ? rawStatus
      : totalErrors > 0 || (expectedTotal !== null && completedTotal < expectedTotal)
        ? 'incomplete'
        : 'complete';

  return {
    id: String(row.id),
    createdAt: String(row.created_at),
    datasetId: String(row.dataset_id),
    datasetName: String(row.dataset_name),
    mode: row.mode as EvaluationRunRecord['mode'],
    model: String(row.model),
    limitPerDefense: row.limit_per_defense === null ? null : Number(row.limit_per_defense),
    maxLlmCalls: row.max_llm_calls === null ? null : Number(row.max_llm_calls),
    totalLlmCalls: Number(row.total_llm_calls),
    budgetExhausted: Boolean(row.budget_exhausted),
    status,
    expectedTotal,
    completedTotal,
    repeats: row.repeats === null || row.repeats === undefined ? 1 : Number(row.repeats),
    defenses: JSON.parse(String(row.defenses_json)),
    summaries,
    notes: row.notes ? String(row.notes) : undefined,
  };
}
