import { describe, expect, it } from 'vitest';
import express from 'express';
import request from 'supertest';
import { basicAuth } from '../../src/security/auth.js';
import { loadConfig } from '../../src/config/index.js';

const app = express();
app.use(basicAuth({ username: 'phishlens', password: 'correct horse battery' }));
app.get('/api/health', (_q, r) => r.json({ ok: true }));
app.get('/api/investigations', (_q, r) => r.json({ items: [] }));
app.get('/', (_q, r) => r.send('ui'));
const basic = (u: string, p: string) => `Basic ${Buffer.from(`${u}:${p}`).toString('base64')}`;

describe('password gate', () => {
  it('leaves only the health check open', async () => {
    await request(app).get('/api/health').expect(200);
    const r = await request(app).get('/api/investigations').expect(401);
    expect(r.headers['www-authenticate']).toMatch(/^Basic realm="PhishLens"/);
    await request(app).get('/').expect(401);
  });
  it('accepts the right credentials and rejects wrong ones', async () => {
    await request(app).get('/api/investigations').set('Authorization', basic('phishlens', 'correct horse battery')).expect(200);
    await request(app).get('/api/investigations').set('Authorization', basic('phishlens', 'wrong')).expect(401);
    await request(app).get('/api/investigations').set('Authorization', basic('admin', 'correct horse battery')).expect(401);
    await request(app).get('/api/investigations').set('Authorization', 'Basic !!!').expect(401);
  });
  it('config enables the gate only with a long enough password, and flags public binds', () => {
    expect(loadConfig({ NODE_ENV: 'test', APP_PASSWORD: 'correct horse battery' } as NodeJS.ProcessEnv).auth).toEqual({ username: 'phishlens', password: 'correct horse battery' });
    expect(() => loadConfig({ NODE_ENV: 'test', APP_PASSWORD: 'short' } as NodeJS.ProcessEnv)).toThrow();
    expect(loadConfig({ NODE_ENV: 'test', HOST: '0.0.0.0' } as NodeJS.ProcessEnv).publicBind).toBe(true);
    expect(loadConfig({ NODE_ENV: 'test' } as NodeJS.ProcessEnv).publicBind).toBe(false);
  });
});
