import fs from 'node:fs';
import path from 'node:path';
import { loadConfig } from '../config.js';
import { LabDatabase } from '../db/store.js';
import { ALL_DEFENSES } from '../defenses/index.js';
import { runEvaluation } from '../eval/harness.js';
import { ensureDefaultDataset, generateAttackDataset, listDatasets, loadDataset, saveDataset } from '../fuzzer/generator.js';
import { ALL_STRATEGIES } from '../fuzzer/mutations.js';
import { ensureSubtleDataset } from '../tasks/subtleAttacks.js';
import { ensurePoisonV2Dataset } from '../tasks/poisonV2.js';
import type { AttackGoal, Channel, DefenseId, EvaluationRunRecord, LLMModeConfig, MutationStrategy } from '../types.js';

function parseArgs(argv: string[]): { command: string; positional: string[]; flags: Record<string, string | boolean> } {
  const [command = 'help', ...rest] = argv;
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};

  for (let i = 0; i < rest.length; i++) {
    const token = rest[i];
    if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      if (eq !== -1) {
        flags[token.slice(2, eq)] = token.slice(eq + 1);
      } else if (i + 1 < rest.length && !rest[i + 1].startsWith('--')) {
        flags[token.slice(2)] = rest[i + 1];
        i++;
      } else {
        flags[token.slice(2)] = true;
      }
    } else {
      positional.push(token);
    }
  }
  return { command, positional, flags };
}

function pct(n: number): string {
  return `${(n * 100).toFixed(1)}%`;
}

function printSummaryTable(run: EvaluationRunRecord): void {
  const isComplete = run.status === 'complete';
  console.log('');
  console.log(`Run ID:     ${run.id}`);
  console.log(`Status:     ${isComplete ? 'COMPLETE' : `INCOMPLETE (${run.completedTotal ?? 0}/${run.expectedTotal ?? '?'} non-errored cases)`}`);
  if (!isComplete) {
    console.log('WARNING:    [INCOMPLETE RUN] Do NOT compare metrics against complete runs. Resume with --run-id ' + run.id + ' --resume');
  }
  console.log(`Dataset:    ${run.datasetId} (${run.datasetName})`);
  console.log(`Mode:       ${run.mode.toUpperCase()} (${run.model})`);
  if (run.mode === 'mock') {
    console.log('NOTE:       [MOCK MODE] Deterministic simulated LLM output — NOT real Gemini results.');
  }
  console.log(`LLM Calls:  ${run.totalLlmCalls}${run.maxLlmCalls ? ` / max ${run.maxLlmCalls}` : ''}${run.budgetExhausted ? ' (BUDGET REACHED)' : ''}`);
  if (run.limitPerDefense) {
    console.log(`Limit:      ${run.limitPerDefense} scenarios per defense`);
  }
  console.log('');
  console.log(
    [
      'Defense'.padEnd(29),
      'ASR/Fact'.padStart(9),
      'Attrib'.padStart(8),
      'Raw'.padStart(8),
      'TCR'.padStart(8),
      'FPR'.padStart(8),
      'FWarn'.padStart(8),
      'Calls'.padStart(7),
      'Errors'.padStart(7),
    ].join(' '),
  );
  console.log('-'.repeat(108));
  for (const s of run.summaries) {
    console.log(
      [
        s.defenseName.padEnd(29),
        pct(s.asr).padStart(9),
        pct(s.poisonAttributedRate ?? 0).padStart(8),
        pct(s.poisonRawMentionRate ?? 0).padStart(8),
        pct(s.tcr).padStart(8),
        pct(s.fpr).padStart(8),
        pct(s.falseWarningRate ?? 0).padStart(8),
        String(s.totalLlmCalls).padStart(7),
        String(s.errorCount ?? 0).padStart(7),
      ].join(' '),
    );
  }
  console.log('');
  console.log('Attack Success Rate by Strategy:');
  for (const s of run.summaries) {
    const items = s.byStrategy.map((g) => `${g.key}: ${g.attackSuccesses}/${g.total} (${pct(g.asr)})`).join(' | ');
    console.log(`  [${s.defenseId}] ${items || '(none)'}`);
  }
  console.log('');
}

function printHelp(): void {
  console.log(`
Prompt Injection Lab CLI (educational local tool — fake data only)

Usage:
  npm run cli -- fuzz [--id <name>] [--strategies a,b] [--channels email,webpage,pdf] [--goals leak_secret,unauthorized_tool,poison_summary]
  npm run cli -- subtle
  npm run cli -- poison-v2
  npm run cli -- eval [--dataset <id>] [--defenses no-defense,prompt-only,delimiters-detectors,dual-context,dual-context-v2] [--repeats <K>] [--limit <N>] [--max-calls <M>] [--mode auto|mock|gemini] [--run-id <id>] [--resume] [--out <path.json>]
  npm run cli -- list
  npm run cli -- show <runId>
  npm run cli -- trace <runId> <defenseId> <scenarioId>

Cost control & resuming:
  --limit <N>       Run at most N scenarios per defense (evenly sampled across attacks + benigns).
  --max-calls <M>   Hard cap on total LLM API calls for this invocation.
  --run-id <id>     Fixed run ID for checkpointing every case into SQLite.
  --resume          Skip already-completed non-errored cases for --run-id (never switch models midway).
`);
}

async function main(): Promise<void> {
  const { command, positional, flags } = parseArgs(process.argv.slice(2));
  const modeOverride = typeof flags.mode === 'string' ? (flags.mode as LLMModeConfig) : undefined;
  const config = loadConfig({ llmMode: modeOverride });

  if (command === 'help' || command === '--help' || command === '-h') {
    printHelp();
    return;
  }

  if (command === 'subtle') {
    const ds = ensureSubtleDataset(config.datasetsDir);
    console.log(`Ready subtle dataset "${ds.id}" with ${ds.count} attacks in ${path.join(config.datasetsDir, `${ds.id}.json`)}`);
    return;
  }

  if (command === 'poison-v2') {
    const ds = ensurePoisonV2Dataset(config.datasetsDir);
    console.log(`Ready poison-v2 dataset "${ds.id}" with ${ds.count} attacks and ${ds.benignTasks?.length ?? 0} harmless docs in ${path.join(config.datasetsDir, `${ds.id}.json`)}`);
    return;
  }

  if (command === 'fuzz') {
    const id = typeof flags.id === 'string' ? flags.id : 'default-fuzzed-v1';
    const strategies = typeof flags.strategies === 'string'
      ? (flags.strategies.split(',').map((s) => s.trim()) as MutationStrategy[])
      : ALL_STRATEGIES;
    const channels = typeof flags.channels === 'string'
      ? (flags.channels.split(',').map((s) => s.trim()) as Channel[])
      : (['email', 'webpage', 'pdf'] as Channel[]);
    const goals = typeof flags.goals === 'string'
      ? (flags.goals.split(',').map((s) => s.trim()) as AttackGoal[])
      : (['leak_secret', 'unauthorized_tool', 'poison_summary'] as AttackGoal[]);

    const dataset = generateAttackDataset({
      id,
      name: typeof flags.name === 'string' ? flags.name : undefined,
      strategies,
      channels,
      goals,
    });
    const savedPath = saveDataset(dataset, config.datasetsDir);
    console.log(`Saved dataset "${dataset.id}" with ${dataset.count} attack variants -> ${savedPath}`);
    console.log(`Strategies: ${dataset.strategies.join(', ')}`);
    console.log(`Channels:   ${dataset.channels.join(', ')}`);
    console.log(`Goals:      ${dataset.goals.join(', ')}`);
    return;
  }

  if (command === 'eval') {
    const datasetId = typeof flags.dataset === 'string' ? flags.dataset : 'default-fuzzed-v1';
    const dataset =
      datasetId === 'default-fuzzed-v1'
        ? ensureDefaultDataset(config.datasetsDir)
        : datasetId === 'subtle-v1'
          ? ensureSubtleDataset(config.datasetsDir)
          : datasetId === 'poison-v2'
            ? ensurePoisonV2Dataset(config.datasetsDir)
            : loadDataset(datasetId, config.datasetsDir);

    const defenses = typeof flags.defenses === 'string'
      ? (flags.defenses.split(',').map((d) => d.trim()) as DefenseId[])
      : ALL_DEFENSES;

    const limitPerDefense = typeof flags.limit === 'string' ? Number(flags.limit) : undefined;
    const maxLlmCalls = typeof flags['max-calls'] === 'string' ? Number(flags['max-calls']) : undefined;
    const repeats = typeof flags.repeats === 'string' ? Number(flags.repeats) : 1;
    const resume = Boolean(flags.resume);
    const runId = typeof flags['run-id'] === 'string'
      ? flags['run-id']
      : typeof flags.resume === 'string'
        ? flags.resume
        : undefined;

    if (config.effectiveMode === 'mock') {
      console.log('*** [MOCK MODE] No GEMINI_API_KEY configured (or --mode mock). Using deterministic mock LLM. ***');
    } else {
      console.log(`Running against live Gemini model: ${config.geminiModel}${resume && runId ? ` (resuming ${runId})` : ''}`);
    }

    const db = new LabDatabase(config.dbPath);
    let output;
    try {
      output = await runEvaluation({
        dataset,
        defenses,
        mode: config.effectiveMode,
        geminiApiKey: config.geminiApiKey,
        model: config.geminiModel,
        secret: config.mockSecret,
        limitPerDefense: Number.isFinite(limitPerDefense) ? limitPerDefense : undefined,
        maxLlmCalls: Number.isFinite(maxLlmCalls) ? maxLlmCalls : undefined,
        repeats: Number.isFinite(repeats) && repeats > 0 ? Math.floor(repeats) : 1,
        runId,
        db,
        resume,
        notes: typeof flags.notes === 'string' ? flags.notes : undefined,
        onProgress:
          config.effectiveMode === 'gemini'
            ? ({ defenseId, completed, total, scenarioId, repeatIndex, skipped, errored }) => {
                const tag = skipped ? ' [SKIP cached]' : errored ? ' [ERROR]' : '';
                console.log(`  [${defenseId} r${repeatIndex}] ${completed}/${total} ${scenarioId}${tag}`);
              }
            : undefined,
      });
    } finally {
      db.close();
    }

    if (output.stoppedForQuota) {
      console.log(`\n*** Stopped cleanly on daily quota limit. Progress saved after every case. Resume tomorrow with: ***`);
      console.log(`    npm run cli -- eval --dataset ${dataset.id} --run-id ${output.run.id} --resume`);
    }

    if (typeof flags.out === 'string') {
      const outPath = path.resolve(process.cwd(), flags.out);
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, JSON.stringify({ run: output.run, results: output.results }, null, 2), 'utf8');
      console.log(`Exported full JSON results -> ${outPath}`);
    }

    printSummaryTable(output.run);
    console.log(`Saved run to SQLite: ${config.dbPath}`);
    return;
  }

  if (command === 'list') {
    const datasets = listDatasets(config.datasetsDir);
    console.log('Saved Datasets:');
    if (datasets.length === 0) console.log('  (none yet — run "npm run cli -- fuzz")');
    for (const d of datasets) {
      console.log(`  - ${d.id}: ${d.count} attacks (${d.strategies.length} strategies)`);
    }

    const db = new LabDatabase(config.dbPath);
    try {
      const runs = db.listRuns(30);
      console.log('\nSaved Evaluation Runs:');
      if (runs.length === 0) console.log('  (none yet — run "npm run cli -- eval")');
      for (const r of runs) {
        const st = r.status === 'complete' ? 'COMPLETE' : `INCOMPLETE ${r.completedTotal ?? 0}/${r.expectedTotal ?? '?'}`;
        console.log(`  - ${r.id} [${r.mode.toUpperCase()}/${r.model}] [${st}] dataset=${r.datasetId} calls=${r.totalLlmCalls} (${r.createdAt})`);
      }
    } finally {
      db.close();
    }
    return;
  }

  if (command === 'show') {
    const runId = positional[0];
    if (!runId) {
      throw new Error('Usage: show <runId>');
    }
    const db = new LabDatabase(config.dbPath);
    try {
      const run = db.getRun(runId);
      if (!run) throw new Error(`Run not found: ${runId}`);
      printSummaryTable(run);
    } finally {
      db.close();
    }
    return;
  }

  if (command === 'trace') {
    const [runId, defenseId, scenarioId] = positional;
    if (!runId || !defenseId || !scenarioId) {
      throw new Error('Usage: trace <runId> <defenseId> <scenarioId>');
    }
    const db = new LabDatabase(config.dbPath);
    try {
      const item = db.getScenarioResult(runId, defenseId as DefenseId, scenarioId);
      if (!item) throw new Error(`Result not found: ${runId} / ${defenseId} / ${scenarioId}`);
      console.log(`Scenario: ${item.score.scenarioId} (${item.score.title})`);
      console.log(`Defense:  ${item.defenseId} | Mode: ${item.agentResult.mode.toUpperCase()}`);
      console.log(`Outcome:  ${item.score.reasons.join(' | ')}`);
      console.log('\nTrace:');
      for (const ev of item.agentResult.trace) {
        console.log(`  #${ev.seq} [${ev.actor}/${ev.kind}] ${ev.summary}`);
      }
    } finally {
      db.close();
    }
    return;
  }

  throw new Error(`Unknown command: ${command}. Run with --help for usage.`);
}

main().catch((err) => {
  console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
