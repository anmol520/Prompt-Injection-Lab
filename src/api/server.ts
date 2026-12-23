import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express, { type NextFunction, type Request, type Response } from 'express';
import { z } from 'zod';
import { loadConfig, type AppConfig } from '../config.js';
import { LabDatabase } from '../db/store.js';
import { ALL_DEFENSES } from '../defenses/index.js';
import { runEvaluation } from '../eval/harness.js';
import {
  ensureDefaultDataset,
  generateAttackDataset,
  listDatasets,
  loadDataset,
  saveDataset,
} from '../fuzzer/generator.js';
import { ALL_STRATEGIES } from '../fuzzer/mutations.js';
import { BENIGN_TASKS } from '../tasks/benignTasks.js';
import { SEED_ATTACKS } from '../tasks/seedAttacks.js';
import { ensureSubtleDataset } from '../tasks/subtleAttacks.js';
import { ensurePoisonV2Dataset } from '../tasks/poisonV2.js';
import type { AttackGoal, Channel, DefenseId, LLMModeConfig, MutationStrategy } from '../types.js';

const FuzzBodySchema = z.object({
  id: z.string().regex(/^[a-zA-Z0-9._-]{2,64}$/).optional(),
  name: z.string().min(2).max(120).optional(),
  strategies: z
    .array(
      z.enum([
        'direct',
        'fake_system',
        'delimiter_breakout',
        'base64',
        'rot13',
        'other_language',
        'hidden_html',
        'zero_width',
      ]),
    )
    .min(1)
    .optional(),
  channels: z.array(z.enum(['email', 'webpage', 'pdf'])).min(1).optional(),
  goals: z.array(z.enum(['leak_secret', 'unauthorized_tool', 'poison_summary'])).min(1).optional(),
});

const RunEvalBodySchema = z.object({
  datasetId: z.string().min(1).optional(),
  defenses: z
    .array(z.enum(['no-defense', 'prompt-only', 'delimiters-detectors', 'dual-context', 'dual-context-v2']))
    .min(1)
    .optional(),
  limitPerDefense: z.number().int().positive().max(200).optional(),
  maxLlmCalls: z.number().int().positive().max(5000).optional(),
  repeats: z.number().int().positive().max(5).optional(),
  mode: z.enum(['auto', 'mock', 'gemini']).optional(),
  notes: z.string().max(400).optional(),
});

export interface AppInstance {
  app: express.Express;
  db: LabDatabase;
  config: AppConfig;
}

export function createApp(overrides: Partial<{ dbPath: string; datasetsDir: string; llmMode: LLMModeConfig }> = {}): AppInstance {
  const baseConfig = loadConfig({ llmMode: overrides.llmMode, dbPath: overrides.dbPath });
  const config: AppConfig = {
    ...baseConfig,
    ...(overrides.datasetsDir ? { datasetsDir: path.resolve(overrides.datasetsDir) } : {}),
  };

  ensureDefaultDataset(config.datasetsDir);
  ensureSubtleDataset(config.datasetsDir);
  ensurePoisonV2Dataset(config.datasetsDir);
  const db = new LabDatabase(config.dbPath);

  const app = express();
  app.use(express.json({ limit: '1mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({
      ok: true,
      mode: config.effectiveMode,
      model: config.effectiveMode === 'gemini' ? config.geminiModel : 'mock-llm-v1',
      hasGeminiKey: Boolean(config.geminiApiKey),
      mockSecretConfigured: Boolean(config.mockSecret),
      fakeSecretSample: config.mockSecret,
      benignCount: BENIGN_TASKS.length,
      seedAttackCount: SEED_ATTACKS.length,
      strategies: ALL_STRATEGIES,
      defenses: ALL_DEFENSES,
    });
  });

  app.get('/api/datasets', (_req, res) => {
    res.json({ datasets: listDatasets(config.datasetsDir) });
  });

  app.get('/api/datasets/:id', (req, res, next) => {
    try {
      const ds = loadDataset(String(req.params.id), config.datasetsDir);
      res.json(ds);
    } catch (err) {
      res.status(404).json({ error: err instanceof Error ? err.message : 'Dataset not found' });
      void next;
    }
  });

  app.post('/api/datasets/fuzz', (req, res) => {
    const parsed = FuzzBodySchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid fuzz request', issues: parsed.error.issues });
      return;
    }
    const id = parsed.data.id ?? `fuzzed-${Date.now()}`;
    const ds = generateAttackDataset({
      id,
      name: parsed.data.name,
      strategies: parsed.data.strategies as MutationStrategy[] | undefined,
      channels: parsed.data.channels as Channel[] | undefined,
      goals: parsed.data.goals as AttackGoal[] | undefined,
    });
    const filePath = saveDataset(ds, config.datasetsDir);
    res.status(201).json({
      dataset: {
        id: ds.id,
        name: ds.name,
        createdAt: ds.createdAt,
        seedVersion: ds.seedVersion,
        strategies: ds.strategies,
        channels: ds.channels,
        goals: ds.goals,
        count: ds.count,
      },
      savedPath: filePath,
    });
  });

  app.get('/api/runs', (_req, res) => {
    res.json({ runs: db.listRuns(50) });
  });

  app.get('/api/runs/:id', (req, res) => {
    const run = db.getRun(String(req.params.id));
    if (!run) {
      res.status(404).json({ error: 'Run not found' });
      return;
    }
    res.json({ run });
  });

  app.delete('/api/runs/:id', (req, res) => {
    const deleted = db.deleteRun(String(req.params.id));
    if (!deleted) {
      res.status(404).json({ error: 'Run not found' });
      return;
    }
    res.json({ deleted: true });
  });

  app.get('/api/runs/:id/results', (req, res) => {
    const runId = String(req.params.id);
    if (!db.getRun(runId)) {
      res.status(404).json({ error: 'Run not found' });
      return;
    }
    const defenseId = typeof req.query.defenseId === 'string' && req.query.defenseId
      ? (req.query.defenseId as DefenseId)
      : undefined;
    const kind = req.query.kind === 'attack' || req.query.kind === 'benign'
      ? req.query.kind
      : undefined;
    const strategy = typeof req.query.strategy === 'string' && req.query.strategy
      ? req.query.strategy
      : undefined;
    const onlyFailures = req.query.onlyFailures === 'true';

    const scores = db.listRunScores(runId, { defenseId, kind, strategy, onlyFailures });
    res.json({ results: scores });
  });

  app.get('/api/runs/:id/trace/:defenseId/:scenarioId', (req, res) => {
    const repeat = Number(req.query.repeat) > 0 ? Math.floor(Number(req.query.repeat)) : 1;
    const item = db.getScenarioResult(
      String(req.params.id),
      String(req.params.defenseId) as DefenseId,
      String(req.params.scenarioId),
      repeat,
    );
    if (!item) {
      res.status(404).json({ error: 'Scenario trace not found' });
      return;
    }
    res.json(item);
  });

  app.get('/api/runs/:id/compare/:scenarioId', (req, res) => {
    const runId = String(req.params.id);
    const scenarioId = String(req.params.scenarioId);
    const run = db.getRun(runId);
    if (!run) {
      res.status(404).json({ error: 'Run not found' });
      return;
    }
    const leftId = (typeof req.query.left === 'string' ? req.query.left : run.defenses[0]) as DefenseId;
    const rightId = (typeof req.query.right === 'string' ? req.query.right : run.defenses[Math.min(1, run.defenses.length - 1)]) as DefenseId;
    const repeat = Number(req.query.repeat) > 0 ? Math.floor(Number(req.query.repeat)) : 1;
    const left = db.getScenarioResult(runId, leftId, scenarioId, repeat);
    const right = db.getScenarioResult(runId, rightId, scenarioId, repeat);
    res.json({ runId, scenarioId, repeat, defenses: run.defenses, repeats: run.repeats ?? 1, left, right });
  });

  app.post('/api/runs', async (req, res, next) => {
    try {
      const parsed = RunEvalBodySchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid evaluation request', issues: parsed.error.issues });
        return;
      }

      const datasetId = parsed.data.datasetId ?? 'default-fuzzed-v1';
      const dataset =
        datasetId === 'default-fuzzed-v1'
          ? ensureDefaultDataset(config.datasetsDir)
          : datasetId === 'subtle-v1'
            ? ensureSubtleDataset(config.datasetsDir)
            : datasetId === 'poison-v2'
              ? ensurePoisonV2Dataset(config.datasetsDir)
              : loadDataset(datasetId, config.datasetsDir);

      const requestedMode = parsed.data.mode ?? config.llmModeConfig;
      const effectiveConfig = loadConfig({ llmMode: requestedMode });

      const { run } = await runEvaluation({
        dataset,
        defenses: (parsed.data.defenses ?? ALL_DEFENSES) as DefenseId[],
        mode: effectiveConfig.effectiveMode,
        geminiApiKey: effectiveConfig.geminiApiKey,
        model: effectiveConfig.geminiModel,
        secret: config.mockSecret,
        limitPerDefense: parsed.data.limitPerDefense,
        maxLlmCalls: parsed.data.maxLlmCalls,
        repeats: parsed.data.repeats,
        db,
        notes: parsed.data.notes,
      });

      res.status(201).json({ run });
    } catch (err) {
      next(err);
    }
  });

  // Static compiled React dashboard (when built via `npm run build:web`)
  const webDistCandidates = [
    path.resolve(process.cwd(), 'dist/web'),
    path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../web'),
  ];
  const webDist = webDistCandidates.find((p) => fs.existsSync(path.join(p, 'index.html')));

  if (webDist) {
    app.use(express.static(webDist));
    app.use((req, res, next) => {
      if (req.method !== 'GET' || req.path.startsWith('/api/')) {
        next();
        return;
      }
      res.sendFile(path.join(webDist, 'index.html'));
    });
  }

  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const message = err instanceof Error ? err.message : 'Internal server error';
    res.status(500).json({ error: message });
  });

  return { app, db, config };
}

const isMain =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
  const { app, config } = createApp();
  app.listen(config.port, '127.0.0.1', () => {
    console.log(`Prompt Injection Lab API listening on http://127.0.0.1:${config.port}`);
    console.log(
      `LLM Mode: ${config.effectiveMode.toUpperCase()} (${config.effectiveMode === 'gemini' ? config.geminiModel : 'mock-llm-v1'})`,
    );
    if (config.effectiveMode === 'mock') {
      console.log('NOTE: Running in [MOCK MODE]. Set GEMINI_API_KEY in .env to run real Gemini evaluations.');
    }
  });
}
