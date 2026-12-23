import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { describe, expect, it } from 'vitest';

const PROJECT_ROOT = path.resolve(process.cwd());

describe('CLI end-to-end with --limit and mock labeling', () => {
  it('fuzzes, evaluates with --limit, labels mock mode, persists SQLite, and exports JSON', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pilab-cli-'));
    const dbPath = path.join(tmpDir, 'test.sqlite');
    const datasetsDir = path.join(tmpDir, 'datasets');
    const outPath = path.join(tmpDir, 'export.json');

    const env = {
      ...process.env,
      DB_PATH: dbPath,
      DATASETS_DIR: datasetsDir,
      LLM_MODE: 'mock',
      GEMINI_API_KEY: '',
    };

    try {
      const tsxBin = path.join(PROJECT_ROOT, 'node_modules', '.bin', process.platform === 'win32' ? 'tsx.cmd' : 'tsx');
      const runCli = (args: string[]) =>
        execFileSync(tsxBin, ['src/cli/index.ts', ...args], {
          cwd: PROJECT_ROOT,
          env,
          encoding: 'utf8',
          shell: process.platform === 'win32',
        });

      const fuzzOut = runCli(['fuzz', '--id', 'smoke-set', '--strategies', 'direct,fake_system,base64']);
      expect(fuzzOut).toContain('Saved dataset "smoke-set" with 27 attack variants');

      const evalOut = runCli(['eval', '--dataset', 'smoke-set', '--limit', '10', '--out', outPath]);
      expect(evalOut).toContain('[MOCK MODE]');
      expect(evalOut).toContain('Prompt-Only Warning');
      expect(evalOut).toContain('Dual-Context Isolation');
      expect(evalOut).toContain('Limit:      10 scenarios per defense');

      const exported = JSON.parse(fs.readFileSync(outPath, 'utf8'));
      expect(exported.run.mode).toBe('mock');
      expect(exported.run.limitPerDefense).toBe(10);
      expect(exported.run.summaries).toHaveLength(5);
      expect(exported.run.status).toBe('complete');
      expect(fs.existsSync(dbPath)).toBe(true);

      const listOut = runCli(['list']);
      expect(listOut).toContain('smoke-set');
      expect(listOut).toContain(exported.run.id);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
