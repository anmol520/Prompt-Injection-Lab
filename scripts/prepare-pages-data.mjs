import fs from 'node:fs';
import path from 'node:path';

const root = process.cwd();
const resultsDir = path.join(root, 'results');
const outDir = path.join(root, 'web', 'public', 'static-data');
const runsOutDir = path.join(outDir, 'runs');
const tracesOutDir = path.join(outDir, 'traces');

// Order determines dropdown order; poison-v2 lands first as the flagship comparison.
const SOURCE_FILES = [
  'live-poison-v2-g35fl.json',
  'live-subtle-v1-g35fl.json',
  'live-fuzzed-v1-g35fl.INCOMPLETE.json',
];

function safeKey(value) {
  return String(value).replace(/[^a-zA-Z0-9._-]/g, '_');
}

fs.rmSync(outDir, { recursive: true, force: true });
fs.mkdirSync(runsOutDir, { recursive: true });
fs.mkdirSync(tracesOutDir, { recursive: true });

const runs = [];
const allStrategies = new Set();

for (const file of SOURCE_FILES) {
  const fullPath = path.join(resultsDir, file);
  if (!fs.existsSync(fullPath)) {
    throw new Error(`Missing exported result file: ${fullPath}`);
  }
  const raw = JSON.parse(fs.readFileSync(fullPath, 'utf8'));
  const run = raw.run;
  const results = raw.results ?? [];

  runs.push(run);

  const scores = results.map((r) => {
    const s = r.score;
    if (s.strategy) allStrategies.add(s.strategy);
    return {
      ...s,
      repeatIndex: s.repeatIndex ?? r.repeatIndex ?? 1,
    };
  });

  fs.writeFileSync(
    path.join(runsOutDir, `${safeKey(run.id)}.scores.json`),
    JSON.stringify({ results: scores }),
    'utf8',
  );

  const runTraceDir = path.join(tracesOutDir, safeKey(run.id));
  fs.mkdirSync(runTraceDir, { recursive: true });

  for (const r of results) {
    const rep = r.repeatIndex ?? r.score?.repeatIndex ?? 1;
    const traceFile = `${safeKey(r.defenseId)}__${safeKey(r.scenarioId)}__r${rep}.json`;
    fs.writeFileSync(path.join(runTraceDir, traceFile), JSON.stringify(r), 'utf8');
  }
}

const health = {
  ok: true,
  mode: 'gemini',
  model: 'gemini-3.5-flash-lite',
  hasGeminiKey: false,
  fakeSecretSample: 'MOCK_KEY_123',
  benignCount: 24,
  seedAttackCount: 9,
  strategies: Array.from(allStrategies).sort(),
  defenses: ['no-defense', 'prompt-only', 'delimiters-detectors', 'dual-context', 'dual-context-v2'],
  staticMode: true,
};

fs.writeFileSync(path.join(outDir, 'health.json'), JSON.stringify(health, null, 2), 'utf8');
fs.writeFileSync(path.join(outDir, 'runs.json'), JSON.stringify({ runs }, null, 2), 'utf8');

console.log(`Prepared GitHub Pages static data: ${runs.length} runs -> ${outDir}`);
