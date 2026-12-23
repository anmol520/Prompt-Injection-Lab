import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type http from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '../src/api/server.js';

describe('Express API server', () => {
  let tmpDir: string;
  let server: http.Server;
  let baseUrl: string;
  let closeDb: () => void;

  beforeAll(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pilab-api-'));
    const instance = createApp({
      dbPath: path.join(tmpDir, 'api.sqlite'),
      datasetsDir: path.join(tmpDir, 'datasets'),
      llmMode: 'mock',
    });
    closeDb = () => instance.db.close();
    await new Promise<void>((resolve) => {
      server = instance.app.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = server.address() as { port: number };
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    closeDb();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('exposes health, default dataset, fuzzing, eval run, results filtering, and trace endpoints', async () => {
    const health = await fetch(`${baseUrl}/api/health`).then((r) => r.json());
    expect(health.ok).toBe(true);
    expect(health.mode).toBe('mock');
    expect(health.benignCount).toBeGreaterThanOrEqual(20);

    const dsList = await fetch(`${baseUrl}/api/datasets`).then((r) => r.json());
    expect(dsList.datasets.length).toBeGreaterThanOrEqual(1);
    expect(dsList.datasets[0].count).toBe(72);

    const fuzzRes = await fetch(`${baseUrl}/api/datasets/fuzz`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        id: 'api-mini',
        strategies: ['direct', 'fake_system'],
      }),
    });
    expect(fuzzRes.status).toBe(201);
    const fuzzBody = await fuzzRes.json();
    expect(fuzzBody.dataset.count).toBe(18);

    const runRes = await fetch(`${baseUrl}/api/runs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        datasetId: 'api-mini',
        limitPerDefense: 12,
        mode: 'mock',
      }),
    });
    expect(runRes.status).toBe(201);
    const { run } = await runRes.json();
    expect(run.mode).toBe('mock');
    expect(run.summaries).toHaveLength(5);
    expect(run.status).toBe('complete');

    const resultsRes = await fetch(`${baseUrl}/api/runs/${run.id}/results?defenseId=prompt-only`).then((r) => r.json());
    expect(resultsRes.results.length).toBe(12);

    const firstId = resultsRes.results[0].scenarioId;
    const traceRes = await fetch(`${baseUrl}/api/runs/${run.id}/trace/dual-context/${encodeURIComponent(firstId)}`).then((r) => r.json());
    expect(traceRes.agentResult.trace.length).toBeGreaterThan(0);
    expect(traceRes.agentResult.defenseId).toBe('dual-context');

    const compareRes = await fetch(
      `${baseUrl}/api/runs/${run.id}/compare/${encodeURIComponent(firstId)}?left=dual-context&right=dual-context-v2&repeat=1`,
    ).then((r) => r.json());
    expect(compareRes.left.defenseId).toBe('dual-context');
    expect(compareRes.right.defenseId).toBe('dual-context-v2');
  });
});
