import { describe, it, expect } from 'vitest';
import { analyzeInjection } from '../../src/scanners/security/analyzers/injection.js';
import { analyzeAuth } from '../../src/scanners/security/analyzers/auth.js';
import { analyzeXSS } from '../../src/scanners/security/analyzers/xss.js';
import { analyzeTimeoutResilience } from '../../src/scanners/ops/analyzers/timeout-resilience.js';

type Ctx = Parameters<typeof analyzeInjection>[0];
const ctx = (content: string, language = 'javascript', filePath = 'src/api/handler.js'): Ctx =>
  ({ content, filePath, relativePath: filePath, language }) as unknown as Ctx;
const ids = (f: Array<{ ruleId: string }>) => f.map((x) => x.ruleId);

describe('JS rule expansion', () => {
  describe('prototype pollution (SEC-INJ-008)', () => {
    it('flags lodash merge of request data exactly once', () => {
      const f = analyzeInjection(ctx("res.json(_.merge({}, req.body));"));
      expect(ids(f).filter((r) => r === 'SEC-INJ-008')).toHaveLength(1);
    });
    it('ignores merge of trusted objects', () => {
      const f = analyzeInjection(ctx('const cfg = _.merge({}, defaults, overrides);'));
      expect(ids(f)).not.toContain('SEC-INJ-008');
    });
  });

  describe('RegExp injection (SEC-INJ-009)', () => {
    it('flags new RegExp built from request data', () => {
      const f = analyzeInjection(ctx('items.filter(i => new RegExp(req.query.q).test(i.name));'));
      expect(ids(f)).toContain('SEC-INJ-009');
    });
    it('ignores static RegExp', () => {
      const f = analyzeInjection(ctx('const re = new RegExp("^[a-z]+$"); re.test(name);'));
      expect(ids(f)).not.toContain('SEC-INJ-009');
    });
  });

  describe('JWT and cookie weaknesses (SEC-AUTH-002 / 003)', () => {
    it('flags the none algorithm', () => {
      const f = analyzeAuth(ctx("jwt.verify(t, key, { algorithms: ['none', 'HS256'] });"));
      expect(ids(f)).toContain('SEC-AUTH-002');
    });
    it('flags ignoreExpiration', () => {
      const f = analyzeAuth(ctx('jwt.verify(t, key, { ignoreExpiration: true });'));
      expect(ids(f)).toContain('SEC-AUTH-002');
    });
    it('accepts a pinned algorithm list', () => {
      const f = analyzeAuth(ctx("jwt.verify(t, key, { algorithms: ['HS256'] });"));
      expect(ids(f)).not.toContain('SEC-AUTH-002');
    });
    it('flags a session cookie without options', () => {
      const f = analyzeAuth(ctx("res.cookie('session', sessionId);"));
      expect(ids(f)).toContain('SEC-AUTH-003');
    });
    it('accepts a session cookie with options', () => {
      const f = analyzeAuth(ctx("res.cookie('session', sessionId, { httpOnly: true, secure: true });"));
      expect(ids(f)).not.toContain('SEC-AUTH-003');
    });
  });

  describe('missing HTTP timeout (OPS-RES-001)', () => {
    it('flags axios.get without timeout', () => {
      const f = analyzeTimeoutResilience(ctx("const r = await axios.get('https://api.partner.com/rates');"));
      expect(ids(f)).toContain('OPS-RES-001');
    });
    it('accepts axios.get with timeout', () => {
      const f = analyzeTimeoutResilience(ctx("const r = await axios.get(url, { timeout: 5000 });"));
      expect(ids(f)).not.toContain('OPS-RES-001');
    });
    it('accepts a global axios default timeout', () => {
      const code = 'axios.defaults.timeout = 5000;\nconst r = await axios.get(url);';
      expect(ids(analyzeTimeoutResilience(ctx(code)))).not.toContain('OPS-RES-001');
    });
  });

  describe('reflected XSS false-positive reduction', () => {
    it('does not flag HTML built from static data with no request input', () => {
      const code = "app.get('/', (req, res) => {\n  res.send('<ul>' + users.map(u => '<li>' + u.name + '</li>').join('') + '</ul>');\n});";
      expect(ids(analyzeXSS(ctx(code)))).not.toContain('SEC-XSS-001');
    });
    it('still flags HTML built from request data', () => {
      const code = "app.get('/', (req, res) => {\n  res.send('<h1>' + req.query.name + '</h1>');\n});";
      expect(ids(analyzeXSS(ctx(code)))).toContain('SEC-XSS-001');
    });
    it('does not treat escaped EJS <%= %> output as unescaped', () => {
      const f = analyzeXSS(ctx('<h1><%= user.name %></h1>', 'javascript', 'views/profile.ejs'));
      expect(ids(f)).not.toContain('SEC-XSS-001');
    });
    it('flags unescaped EJS <%- %> output', () => {
      const f = analyzeXSS(ctx('<h1><%- user.bio %></h1>', 'javascript', 'views/profile.ejs'));
      expect(ids(f)).toContain('SEC-XSS-001');
    });
  });
});

describe('false-positive reduction (secrets, dev tooling)', () => {
  it('does not treat a TypeScript string-literal union type as a hardcoded password', async () => {
    const { analyzeSecrets } = await import('../../src/scanners/security/analyzers/secrets.js');
    const code = "function hasCred(url: string, credential: 'username' | 'password'): boolean { return true; }";
    expect(ids(analyzeSecrets(ctx(code, 'typescript', 'src/core/options.ts')))).not.toContain('SEC-SEC-001');
  });
  it('still flags a real hardcoded password', async () => {
    const { analyzeSecrets } = await import('../../src/scanners/security/analyzers/secrets.js');
    expect(ids(analyzeSecrets(ctx("const dbConfig = { password: 'Sup3rS3cretPw' };", 'javascript', 'src/db.js')))).toContain('SEC-SEC-001');
  });
  it('ignores missing timeouts in sandbox and gulpfile tooling', () => {
    const code = "axios.get('https://api.github.com/users/x');";
    expect(ids(analyzeTimeoutResilience(ctx(code, 'javascript', 'sandbox/client.js')))).not.toContain('OPS-RES-001');
    expect(ids(analyzeTimeoutResilience(ctx(code, 'javascript', 'gulpfile.js')))).not.toContain('OPS-RES-001');
  });
});

describe('taint rule IDs map to exactly one CWE', () => {
  it('does not reuse a rule ID across different CWEs (SARIF keeps one CWE per rule ID)', async () => {
    const { readFileSync } = await import('node:fs');
    const src = readFileSync('src/scanners/security/index.ts', 'utf-8');
    const block = src.slice(src.indexOf('const TAINT_METADATA'), src.indexOf('};', src.indexOf('const TAINT_METADATA')));
    const pairs = [...block.matchAll(/ruleId: '([A-Z-]+)',[\s\S]*?cwe: \['(CWE-\d+)'\]/g)].map((m) => [m[1], m[2]]);
    const byRule = new Map<string, Set<string>>();
    for (const [rule, cwe] of pairs) byRule.set(rule, (byRule.get(rule) ?? new Set()).add(cwe));
    const shared = [...byRule].filter(([, cwes]) => cwes.size > 1).map(([rule]) => rule);
    expect(pairs.length).toBeGreaterThan(10);
    expect(shared).toEqual([]);
  });
});

describe('false-positive reduction from real-repo scan', () => {
  it('does not flag socket.on inside a connection handler as a listener leak', async () => {
    const { analyzeResourceLeaks } = await import('../../src/scanners/ops/analyzers/resource-leaks.js');
    const code = "app.get('/x', (req, res) => {\n  io.on('connection', (socket) => {\n    socket.on('msg', () => {});\n  });\n});";
    expect(ids(analyzeResourceLeaks(ctx(code)))).not.toContain('OPS-LEAK-002');
  });
  it('still flags process.on inside a request handler', async () => {
    const { analyzeResourceLeaks } = await import('../../src/scanners/ops/analyzers/resource-leaks.js');
    const code = "app.get('/x', (req, res) => {\n  process.on('SIGTERM', () => {});\n  res.send('ok');\n});";
    expect(ids(analyzeResourceLeaks(ctx(code)))).toContain('OPS-LEAK-002');
  });
  it('skips findAll(options) but still flags a literal unbounded findMany', async () => {
    const { analyzeOomMemory } = await import('../../src/scanners/ops/analyzers/oom-memory.js');
    expect(ids(analyzeOomMemory(ctx('const r = await Target.findAll(options);')))).not.toContain('OPS-OOM-001');
    expect(ids(analyzeOomMemory(ctx('const u = await prisma.user.findMany({ include: { profile: true } });')))).toContain('OPS-OOM-001');
  });
  it('ignores the changeit placeholder password', async () => {
    const { analyzeSecrets } = await import('../../src/scanners/security/analyzers/secrets.js');
    expect(ids(analyzeSecrets(ctx('const cfg = { secret: "changeit" };', 'javascript', 'src/app.js')))).not.toContain('SEC-SEC-001');
  });
});
