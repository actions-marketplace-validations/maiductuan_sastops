---
title: "Your Code Passes Review and Still Gets OOM-Killed: Catching Production Outages in CI with SastOps"
published: false
description: "Unbounded queries, per-request DB clients, missing timeouts and Promise.all fan-out pass lint and unit tests, then take production down. Here is how to catch them in CI with one zero-build CLI."
tags: security, devops, node, opensource
canonical_url: https://maiductuan.github.io/sastops/
cover_image: https://maiductuan.github.io/sastops/og-image.png
---

Most code that takes production down does not contain a vulnerability. It contains a **missing limit**.

- `prisma.user.findMany()` on a table that grew from 1,000 to 10 million rows.
- A `new PrismaClient()` created inside a request handler.
- An `axios.create()` with no timeout, pointed at a partner API that just started hanging.
- `Promise.all(items.map(async ...))` over an array a client controls.

All of these pass ESLint. All of them pass unit tests, because test tables are small. And since AI assistants happily generate this shape of code, they show up in pull requests more often than they used to.

Classic SAST tools look for injection and secrets. Nothing in a typical pipeline looks for "this will fall over under load". So I built that check into a scanner.

## What SastOps is

[SastOps](https://github.com/maiductuan/sastops) is an Apache-2.0 CLI that runs in one pass, with no build step and no server:

```bash
npx sastops scan .
```

It covers four things:

1. **SAST**: injection, XSS, crypto, auth issues.
2. **Secrets detection**.
3. **Lockfile-first CVE checks** against OSV.dev (`--cve`, opt-in).
4. **Operations / OOM-kill rules** (`--ops`, on by default), which are the subject of this post.

Output can be a terminal report, JSON, or SARIF v2.1.0 for GitHub Code Scanning.

## A realistic example

Here is a small Express service. Nothing about it looks wrong in review:

```js
const express = require('express');
const { PrismaClient } = require('@prisma/client');
const app = express();

app.get('/users', async (req, res) => {
  const prisma = new PrismaClient();
  const users = await prisma.user.findMany();
  res.json(users);
});
```

Running `npx sastops scan .` on it gives:

```text
HIGH  Database or Cache Client Created Per Request [OPS-LEAK-003]
      api.js:7:18
      Instantiating a new DB pool/client or Redis client inside a request
      handler leaks connections and exhausts database connection limits
      under load.

HIGH  Unbounded ORM Query Without Pagination [OPS-OOM-001]
      api.js:8:34
      ORM query loads all matching rows into memory without pagination
      (take/limit/cursor), risking an OOM kill on large tables.
```

Two findings, two different failure modes in four lines of code.

**Fix:**

```js
const prisma = new PrismaClient(); // module-level singleton

app.get('/users', async (req, res) => {
  const limit = Math.min(Number(req.query.limit) || 50, 100);
  const users = await prisma.user.findMany({ take: limit });
  res.json(users);
});
```

Reuse one client, and always bound the result set.

## More patterns it catches

These come from the `examples/` folder in the repo, which ships a vulnerable file and a fixed twin for each case.

### HTTP client with no timeout (`OPS-RES-001`)

```js
// Unsafe
axios.create({ baseURL: 'https://api.partner.com' });

// Safe
axios.create({ baseURL: 'https://api.partner.com', timeout: 5000 });
```

Without a timeout, one slow upstream holds a worker for as long as the upstream feels like it. Enough of those and your whole service stops answering.

### Unbounded concurrency (`OPS-PERF-003`)

```js
// Unsafe: N parallel DB writes, N controlled by the caller
Promise.all(items.map(async (item) => db.save(item)));

// Safe: bounded chunks
for (let i = 0; i < items.length; i += 10) {
  const chunk = items.slice(i, i + 10);
  await Promise.all(chunk.map((item) => db.save(item)));
}
```

### Pool with no limits (`OPS-DB-003`)

```js
// Unsafe
new Pool({ connectionString: process.env.DATABASE_URL });

// Safe
new Pool({
  connectionString: process.env.DATABASE_URL,
  max: 20,
  connectionTimeoutMillis: 5000,
});
```

### Timer leak in a handler (`OPS-LEAK-002`)

```js
// Unsafe: one new interval per request, never cleared
setInterval(() => refreshMetrics(), 10000);

// Safe
const timer = setInterval(() => refreshMetrics(), 10000);
res.on('close', () => clearInterval(timer));
```

Other rules cover catastrophic regex (ReDoS), N+1 queries in loops, unbounded upload buffering, blocking sync I/O, and transactions that hold locks across network calls. The full list lives in the [rule catalog](https://maiductuan.github.io/sastops/rules/).

## Put it in CI

GitHub Actions with Code Scanning:

```yaml
- name: SastOps scan
  run: npx sastops scan . --format sarif --output sastops.sarif

- name: Upload to Code Scanning
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: sastops.sarif
```

Findings then appear as annotations on the pull request.

## How accurate is it?

I ran it against the unmodified OWASP benchmarks with strict CWE matching:

| Benchmark | Cases | TPR | FPR | Score |
|---|---|---|---|---|
| OWASP BenchmarkJava v1.2 | 2,740 | 86.82% | 0.00% | +86.82% |
| OWASP BenchmarkPython v0.1 | 1,230 | 69.73% | 0.83% | +68.90% |

Methodology and the scorer are in the repo, so you can reproduce the numbers: [benchmarks/METHODOLOGY.md](https://github.com/maiductuan/sastops/blob/main/benchmarks/METHODOLOGY.md).

## Honest limitations

- **Engine split.** JavaScript, TypeScript, Python, Go and Java use Tree-sitter AST parsing with flow-sensitive taint analysis and constant folding. PHP, Ruby, Rust, C, C++, C#, Kotlin and Swift currently use pattern and context heuristics, not a full AST.
- **Ops rules are pattern-based.** For example, the timeout rule does not yet catch every HTTP client call style. Expect misses, and treat the ops rules as a safety net, not a proof.
- **CodeQL goes deeper.** If you can afford a build and a database, CodeQL beats a zero-build scanner on multi-hop inter-procedural flows in compiled languages. Semgrep has a much larger community rule library.

SastOps is for teams that want one fast command covering security and reliability, with no infrastructure to run.

## Try it

```bash
npx sastops scan .
```

- GitHub: https://github.com/maiductuan/sastops
- npm: https://www.npmjs.com/package/sastops
- Docs and rule catalog: https://maiductuan.github.io/sastops/

If you hit a false positive on a real repo, or a failure pattern you have seen in production that it does not catch, please open an issue. Those reports are the most useful feedback I can get.
