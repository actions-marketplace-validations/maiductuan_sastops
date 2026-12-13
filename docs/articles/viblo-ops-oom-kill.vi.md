# Code qua review vẫn bị OOM-kill trên production: bắt lỗi "thiếu giới hạn" ngay trong CI với SastOps

Phần lớn sự cố production không đến từ lỗ hổng bảo mật. Chúng đến từ một thứ đơn giản hơn: **thiếu giới hạn**.

- `prisma.user.findMany()` trên bảng đã tăng từ 1.000 lên 10 triệu dòng.
- `new PrismaClient()` được tạo bên trong request handler.
- `axios.create()` không có timeout, trỏ vào API đối tác vừa bắt đầu treo.
- `Promise.all(items.map(async ...))` trên mảng do client quyết định độ dài.

Tất cả đều qua được ESLint. Tất cả đều qua unit test, vì bảng test chỉ có vài dòng. Và vì các trợ lý AI rất hay sinh ra đúng kiểu code này, chúng xuất hiện trong pull request thường xuyên hơn trước.

Công cụ SAST truyền thống tìm injection và lộ secret. Pipeline thông thường không có bước nào kiểm tra "code này sẽ sập khi tải tăng". Vì vậy mình đưa kiểm tra đó vào một scanner.

## SastOps là gì

[SastOps](https://github.com/maiductuan/sastops) là CLI mã nguồn mở (Apache-2.0), chạy một lệnh, không cần build, không cần dựng server:

```bash
npx sastops scan .
```

Nó gồm bốn nhóm kiểm tra:

1. **SAST**: injection, XSS, mật mã, lỗi xác thực.
2. **Phát hiện secret**.
3. **CVE theo lockfile** qua OSV.dev (`--cve`, mặc định tắt).
4. **Rule vận hành / OOM-kill** (`--ops`, mặc định bật). Đây là chủ đề của bài này.

Đầu ra có thể là báo cáo terminal, JSON, hoặc SARIF v2.1.0 để đẩy lên GitHub Code Scanning.

## Ví dụ thực tế

Đây là một service Express nhỏ. Khi review, không có gì trông sai:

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

Chạy `npx sastops scan .` cho kết quả:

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

Hai phát hiện, hai kiểu sự cố khác nhau, chỉ trong bốn dòng code.

**Cách sửa:**

```js
const prisma = new PrismaClient(); // singleton ở mức module

app.get('/users', async (req, res) => {
  const limit = Math.min(Number(req.query.limit) || 50, 100);
  const users = await prisma.user.findMany({ take: limit });
  res.json(users);
});
```

Dùng lại một client, và luôn giới hạn số dòng trả về.

## Các mẫu lỗi khác nó bắt được

Các ví dụ dưới đây lấy từ thư mục `examples/` trong repo. Mỗi trường hợp có một file lỗi và một file đã sửa đi kèm.

### HTTP client không có timeout (`OPS-RES-001`)

```js
// Không an toàn
axios.create({ baseURL: 'https://api.partner.com' });

// An toàn
axios.create({ baseURL: 'https://api.partner.com', timeout: 5000 });
```

Không có timeout thì một upstream chậm sẽ giữ worker của bạn lâu bao nhiêu tùy nó. Đủ nhiều request như vậy thì cả service ngừng phản hồi.

### Chạy song song không giới hạn (`OPS-PERF-003`)

```js
// Không an toàn: N lần ghi DB song song, N do người gọi quyết định
Promise.all(items.map(async (item) => db.save(item)));

// An toàn: chia thành từng nhóm
for (let i = 0; i < items.length; i += 10) {
  const chunk = items.slice(i, i + 10);
  await Promise.all(chunk.map((item) => db.save(item)));
}
```

### Connection pool không có giới hạn (`OPS-DB-003`)

```js
// Không an toàn
new Pool({ connectionString: process.env.DATABASE_URL });

// An toàn
new Pool({
  connectionString: process.env.DATABASE_URL,
  max: 20,
  connectionTimeoutMillis: 5000,
});
```

### Rò rỉ timer trong handler (`OPS-LEAK-002`)

```js
// Không an toàn: mỗi request tạo một interval mới và không bao giờ xóa
setInterval(() => refreshMetrics(), 10000);

// An toàn
const timer = setInterval(() => refreshMetrics(), 10000);
res.on('close', () => clearInterval(timer));
```

Ngoài ra còn các rule cho regex thảm họa (ReDoS), N+1 query trong vòng lặp, buffer upload không giới hạn, I/O đồng bộ chặn luồng, và transaction giữ lock khi gọi mạng. Danh sách đầy đủ ở [catalog rule](https://maiductuan.github.io/sastops/rules/).

## Đưa vào CI

GitHub Actions kèm Code Scanning:

```yaml
- name: SastOps scan
  run: npx sastops scan . --format sarif --output sastops.sarif

- name: Upload to Code Scanning
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: sastops.sarif
```

Kết quả sẽ hiện thành annotation ngay trên pull request.

## Độ chính xác

Mình chạy trên các bộ OWASP Benchmark nguyên bản, so khớp CWE nghiêm ngặt:

| Benchmark | Số case | TPR | FPR | Điểm |
|---|---|---|---|---|
| OWASP BenchmarkJava v1.2 | 2.740 | 86,82% | 0,00% | +86,82% |
| OWASP BenchmarkPython v0.1 | 1.230 | 71,93% | 0,83% | +71,10% |

Phương pháp và bộ chấm điểm nằm trong repo để bạn tự chạy lại: [benchmarks/METHODOLOGY.md](https://github.com/maiductuan/sastops/blob/main/benchmarks/METHODOLOGY.md).

## Hạn chế (nói thẳng)

- **Hai loại engine.** JavaScript, TypeScript, Python, Go và Java dùng Tree-sitter AST với taint analysis theo luồng và constant folding. PHP, Ruby, Rust, C, C++, C#, Kotlin và Swift hiện dùng pattern và heuristic theo ngữ cảnh, chưa phải AST đầy đủ.
- **Rule ops dựa trên pattern.** Ví dụ, rule timeout chưa bắt hết mọi kiểu gọi HTTP client. Hãy xem rule ops như lưới an toàn, không phải bằng chứng tuyệt đối.
- **CodeQL đi sâu hơn.** Nếu bạn chấp nhận được bước build và cơ sở dữ liệu, CodeQL mạnh hơn scanner không cần build ở các luồng liên hàm nhiều bước trong ngôn ngữ biên dịch. Semgrep có thư viện rule cộng đồng lớn hơn nhiều.

SastOps dành cho đội muốn một lệnh nhanh bao phủ cả bảo mật lẫn độ tin cậy, không phải vận hành thêm hạ tầng.

## Dùng thử

```bash
npx sastops scan .
```

- GitHub: https://github.com/maiductuan/sastops
- npm: https://www.npmjs.com/package/sastops
- Tài liệu và catalog rule: https://maiductuan.github.io/sastops/

Nếu bạn gặp false positive trên repo thật, hoặc một mẫu lỗi production mà tool chưa bắt được, hãy mở issue giúp mình. Đó là phản hồi hữu ích nhất.
