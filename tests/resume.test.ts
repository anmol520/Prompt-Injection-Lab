import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { LabDatabase } from '../src/db/store.js';
import { runEvaluation } from '../src/eval/harness.js';
import { generateAttackDataset } from '../src/fuzzer/generator.js';
import { BENIGN_TASKS } from '../src/tasks/benignTasks.js';

describe('per-case SQLite checkpointing and resume', () => {
  it('saves progress after every case, resumes without repeating calls, and refuses model switching', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pilab-resume-'));
    const db = new LabDatabase(path.join(tmpDir, 'resume.sqlite'));
    try {
      const ds = generateAttackDataset({ id: 'mini', strategies: ['direct'], channels: ['email'] });
      const benigns = BENIGN_TASKS.slice(0, 2);
      const runId = 'checkpoint-test-1';

      // First pass: budget stops early -> incomplete run saved in SQLite.
      const first = await runEvaluation({
        dataset: ds,
        benignTasks: benigns,
        defenses: ['no-defense', 'prompt-only'],
        mode: 'mock',
        secret: 'MOCK_KEY_123',
        runId,
        db,
        maxLlmCalls: 6,
      });
      expect(first.run.status).toBe('incomplete');
      const storedAfterFirst = db.getRun(runId)!;
      expect(storedAfterFirst.status).toBe('incomplete');
      expect(storedAfterFirst.completedTotal!).toBeGreaterThan(0);
      expect(storedAfterFirst.completedTotal!).toBeLessThan(storedAfterFirst.expectedTotal!);

      // Resume pass: skips completed non-errored cases and finishes cleanly.
      let skippedCount = 0;
      const resumed = await runEvaluation({
        dataset: ds,
        benignTasks: benigns,
        defenses: ['no-defense', 'prompt-only'],
        mode: 'mock',
        secret: 'MOCK_KEY_123',
        runId,
        db,
        resume: true,
        onProgress: (ev) => {
          if (ev.skipped) skippedCount += 1;
        },
      });
      expect(skippedCount).toBe(storedAfterFirst.completedTotal);
      expect(resumed.run.status).toBe('complete');
      expect(resumed.run.completedTotal).toBe(resumed.run.expectedTotal);
      expect(resumed.run.summaries.every((s) => (s.errorCount ?? 0) === 0)).toBe(true);

      // Model switching midway must be rejected.
      await expect(
        runEvaluation({
          dataset: ds,
          benignTasks: benigns,
          defenses: ['no-defense', 'prompt-only'],
          mode: 'gemini',
          geminiApiKey: 'fake-key-should-not-call',
          model: 'some-other-model',
          secret: 'MOCK_KEY_123',
          runId,
          db,
          resume: true,
        }),
      ).rejects.toThrow(/Do not switch models midway/);
    } finally {
      db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
