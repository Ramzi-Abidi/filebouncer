<div align="center">

# filebouncer

catch suspicious uploads before they reach your app

<img width="700" height="400" alt="filebouncer-pic" src="https://github.com/user-attachments/assets/1c6ad73b-ddb0-4976-b97b-2ff320d54d40" />

</div>

**Detect files that aren't what they claim to be.**

filebouncer inspects untrusted files for structural and metadata-based threats before your application processes them — including MIME mismatches, unsafe archives, risky CSV/TSV cells, and polyglot files.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js](https://img.shields.io/badge/node-%3E%3D20-brightgreen)](package.json)
[![TypeScript](https://img.shields.io/badge/TypeScript-types%20included-blue)](src/index.ts)
[![CI](https://github.com/Ramzi-Abidi/fileBouncer/actions/workflows/ci.yml/badge.svg)](https://github.com/Ramzi-Abidi/fileBouncer/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@filebouncer/core.svg)](https://www.npmjs.com/package/@filebouncer/core)

> **filebouncer is not antivirus.**  
> It detects file structure and metadata risks. Pair it with ClamAV or another malware scanner when you need malware detection too.

---

## CLI

Scan any file on disk — no application code required:

```bash
npx @filebouncer/core ./your-file.jpg
```

Example output when the file is a JPEG that also contains a ZIP:

```text
filebouncer v0.6.8

File: polyglot.jpg
Size: 38137 bytes
Detected MIME: image/jpeg

Findings:
  high     POLYGLOT_DETECTED
           File appears to match more than one format (image/jpeg and application/zip @ 38115)

Verdict: malicious
Outcome: blocked
Result: BLOCK
```

Example output for a normal image:

```text
filebouncer v0.6.8

File: photo.jpg
Size: 37961 bytes
Detected MIME: image/jpeg

Findings: (none)

Verdict: clean
Outcome: pass
Result: OK
```

To reproduce the blocked example locally: `cat photo.jpg secret.zip > polyglot.jpg`, then scan `polyglot.jpg`.

`npx @filebouncer/core` runs the CLI via the `core` bin (required for scoped packages). After install, `filebouncer` works too. Use `--json` only when you need machine-readable output for scripts.

Exit codes: `0` = pass · `1` = blocked or incomplete · `2` = unexpected error · `3` = usage error.

---

## Quick start

```bash
npm install @filebouncer/core
```

```ts
import { FileSecurityEngine } from "@filebouncer/core";

const engine = new FileSecurityEngine();

const result = await engine.scan(uploadBuffer, {
  filename: "report.pdf",
  declaredMime: "application/pdf",
});

if (!result.ok) {
  console.log(result.threats);
}
```

Omitted `scanners` defaults to **`"all"`** (MIME, metadata, CSV, archive, polyglot). Pass `scanners: []` to disable built-ins. `maxFileSize` defaults to **50 MiB**.

Enable stricter MIME checks with `mime: { strict: true, allowList: [...] }` — see [Usage](#usage).

One-off scan without creating an engine:

```ts
import { scanBuffer } from "@filebouncer/core";

const result = await scanBuffer(uploadBuffer, { filename: "report.pdf" });
// same default: all built-in scanners
```

---

## Why does this matter?

Checking a filename or `Content-Type` isn't enough.

A file called `photo.jpg` can contain more than a JPEG.

For example, a valid JPEG and a valid ZIP archive can be concatenated into a single file:

```text
photo.jpg + secret.zip
        ↓
   polyglot.jpg
```

The resulting file can still open as an image while also containing a valid ZIP archive.

The same problem appears in other forms:

- A `.jpg` whose actual bytes are not JPEG
- A client claiming `image/jpeg` while uploading another format
- Archives containing `../` paths
- Archives with extreme compression ratios
- Spreadsheet cells that can be interpreted as formulas by office software
- Files containing multiple recognizable formats

filebouncer is designed to catch these structural problems before they reach the rest of your application.

| Approach                     | Problem                                             |
| ---------------------------- | --------------------------------------------------- |
| Extension / MIME header only | Easy to spoof                                       |
| Hand-rolled archive checks   | Easy to miss edge cases                             |
| Antivirus alone              | Great for malware, not for structural upload issues |
| Heavy security platforms     | Often overkill for a Node upload endpoint           |

filebouncer fills the gap: **lightweight, typed, Node-native structural checks** you drop into Express, Fastify, or any pipeline.

---

## Status

**v0.6.8**. The scan engine, CLI, and MIME / metadata / CSV / archive / polyglot scanners are available. Public API may still evolve.

---

## Overview

Results follow a clear model:

- **Findings** → `result.threats[]` (e.g. `MIME_MISMATCH`, `UNSAFE_ENTRY_PATH`)
- **Scan failures** → `result.errors[]` (scanner crash, timeout)
- **Programmer mistakes** → throw `FileBouncerError` (bad config, unsupported input)

`result.outcome` is `pass` when the scan completes without a blocking finding, `blocked` when a finding meets `blockThreshold`, and `incomplete` when any scanner errors or the scan times out. Scan failures take precedence, so a scan with both a blocking finding and an error is `incomplete`.

`result.ok` is `true` only when nothing met `blockThreshold` **and** the scan finished without errors or timeout. Detections and scan failures are **returned as data**, not thrown — your middleware can still inspect `threats` / `errors` for details.

The engine retains at most **100 findings** in `result.threats` by default. Configure this with `maxFindings` (a positive integer). When more findings are produced, `findingsTruncated` is `true` and `totalFindings` contains the exact count. Omitted findings still affect `ok`, `verdict`, and `failFast`.

This limit bounds the aggregated `ScanResult`, not memory allocated inside a custom scanner before it returns. Custom scanners that can produce many findings should enforce their own internal limits.

### Scan budgets and early stopping

`timeoutMs` is a soft budget checked before each scanner starts. It does not cancel a `scanner.scan()` already in progress, so one slow scanner can run past the budget. Once the budget has been exceeded, later scanners are skipped, `timedOut` is `true`, `errors` includes a `SCAN_TIMEOUT` entry, and `result.ok` is `false`.

`failFast: true` stops later scanners only after a `critical` finding. A `high` finding meets the default `blockThreshold` and makes `result.ok` false, but does not stop the remaining scanners by itself.

---

## What it checks

| Area                       | Description                                                                                                                        |
| -------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| **Unsafe archive paths**   | ZIP, TAR, and 7z entry names that leave the extract directory                                                                      |
| **Archive size limits**    | Too many entries, huge uncompressed size, extreme compression ratios                                                               |
| **Encrypted entries**      | Password-protected ZIP and 7z payloads that cannot be inspected                                                                    |
| **MIME mismatches**        | Extension or declared MIME disagrees with file signature                                                                           |
| **Disguised content**      | PHP, HTML, SVG or scripts uploaded under another name; no signature for a claimed binary type; PHP hidden in images; script in SVG |
| **Risky CSV/TSV cells**    | Cells that start with characters office apps may treat specially                                                                   |
| **Unsafe archive entries** | Absolute paths, link entries, and suspicious names in archives                                                                     |
| **Metadata anomalies**     | Executable and web-server extensions, `.htaccess`/`web.config`, trailing-dot and NTFS stream tricks, double extensions             |
| **Polyglot files**         | One buffer that looks like more than one format (e.g. image+ZIP)                                                                   |

### Polyglot PDF detection

The polyglot scanner treats a `%PDF-` header after the start of a non-PDF file as a possible PDF face. This is a heuristic: it does not validate the PDF structure or confirm that a particular reader can open the whole file as a PDF. The resulting `POLYGLOT_DETECTED` finding is `high` severity and blocks at the default threshold.

For container formats (ZIP and ZIP-based Office/OpenDocument files, TAR, gzip, 7z, RAR, and legacy Office/CFB files), only a `%PDF-` header within the **first 1024 bytes** is flagged. That is where PDF readers such as Acrobat and pdf.js look for the header, so a container that can be opened as a PDF is still blocked. A PDF stored deeper inside a container is ordinary content and is not flagged. For all other formats (e.g. a JPEG with a PDF appended), a `%PDF-` header anywhere in the file is flagged.

### Archive formats

ZIP-family containers are parsed with [`yauzl`](https://github.com/thejoshwolfe/yauzl), TAR containers with [`modern-tar`](https://github.com/ayuhito/modern-tar), and 7z metadata with [`7z-wasm`](https://github.com/use-strict/7z-wasm):

| Format                              | Entry inspection | Notes                                                              |
| ----------------------------------- | ---------------- | ------------------------------------------------------------------ |
| ZIP                                 | Yes              | Paths, size/ratio limits, encryption, symlinks                     |
| JAR, APK                            | Yes              | Treated as ZIP (`.jar` / `.apk` or ZIP MIME)                       |
| Office ZIP (`docx`, `xlsx`, `pptx`) | No               | Detected as office documents, not opened as ZIP                    |
| tar, tar.gz, tgz                    | Yes              | Paths, entry/size limits, links; aggregate ratio for gzip variants |
| 7z                                  | Yes              | Paths, links, encryption, entry/size limits, aggregate ratio       |
| RAR                                 | No               | RAR4/RAR5 are recognized and rejected with `UNSUPPORTED_ARCHIVE`   |
| Nested archives                     | No               | `archive.maxDepth` is accepted but recursion is not implemented    |

A non-ZIP file named `.zip`, non-TAR file named `.tar`, `.tar.gz`, or `.tgz`, and non-7z file named `.7z` are handed to the claimed parser and **fail closed** (`CORRUPT_ARCHIVE`). Files identified or declared as RAR fail closed with `UNSUPPORTED_ARCHIVE`; RAR entry metadata is not inspected. Generic gzip streams (`.gz`) are not treated as TAR. Office ZIP documents are not opened by the archive scanner.

7z inspection runs the metadata-only `7z l -slt` command in an isolated worker; file payloads are not extracted. Listing has a 30-second hard timeout and stops once entry, declared-size, or aggregate-ratio limits are reached. Worker V8 heaps are constrained, but those limits do not cover WebAssembly linear memory; the engine-level `maxFileSize` remains the primary input-memory bound.

### What it does **not** detect

- Viruses, trojans, or malware signatures
- Anything requiring a running antivirus daemon

Pair filebouncer with ClamAV (or similar) if you need both **structural checks** and **malware** coverage.

---

## Features

- **Scan engine** — single entry point via `FileSecurityEngine.scan()`
- **CLI** — `npx @filebouncer/core <file>` (or `filebouncer` after install)
- **Buffer-first, small files** — simple in-memory model; size limits enforced early
- **Multiple input shapes** — `Buffer`, `Uint8Array`, `Blob`, `File`, streams, disk paths
- **Pluggable scanners** — implement `Scanner` or pass `customScanners` in config
- **Structured results** — severity, machine-readable `code`, human `message`
- **ESM-only, Node ≥ 20** — modern `import` / `export`, TypeScript types included
- **Small dependency set** — signature detection via [`file-type`](https://github.com/sindresorhus/file-type)

---

## Usage

### Scan a file

```ts
import { FileSecurityEngine } from "@filebouncer/core";

const engine = new FileSecurityEngine({
  scanners: ["mime"],
  maxFileSize: 10 * 1024 * 1024,
  mime: {
    strict: true,
    allowList: ["image/jpeg", "image/png", "application/pdf"],
  },
});

// Buffer upload (multer, etc.)
const result = await engine.scan(req.file.buffer, {
  filename: req.file.originalname,
  declaredMime: req.file.mimetype,
});

// Path on disk
const result2 = await engine.scan({ path: "/tmp/upload.zip" });

if (!result.ok) {
  // reject upload — result.threats has structured findings
}
```

### Custom scanner

```ts
import { FileSecurityEngine, type Scanner, type Threat } from "@filebouncer/core";

const noEmptyScanner: Scanner = {
  name: "no-empty",
  appliesTo: () => true,
  scan: async (ctx) => {
    const buf = await ctx.read();
    return buf.length === 0
      ? [
          {
            scanner: "no-empty",
            code: "EMPTY_FILE",
            severity: "medium",
            message: "File is empty",
          } satisfies Threat,
        ]
      : [];
  },
};

const engine = new FileSecurityEngine({ customScanners: [noEmptyScanner] });
const result = await engine.scan(buffer, { filename: "file.txt" });
```

Omitted `scanners` still runs every built-in. Pass `scanners: []` to run only custom scanners.

### Advanced — low-level API

The engine uses these internally. You rarely need them directly unless building a custom pipeline.

**Normalize any upload shape:**

```ts
import { normalizeInput } from "@filebouncer/core";

const input = await normalizeInput(req.file.buffer, {
  filename: req.file.originalname,
  declaredMime: req.file.mimetype,
  maxBytes: 10 * 1024 * 1024,
});

const buffer = await input.read();
```

**Detect real file type from bytes** (used by the MIME scanner internally):

```ts
import { detectType } from "@filebouncer/core";

const detected = await detectType(buffer);
// { mime: "application/zip", ext: "zip" } or undefined
```

**Parse extension from filename:**

```ts
import { parseExtension } from "@filebouncer/core";

parseExtension("report.PDF"); // "pdf"
parseExtension("archive.tar.gz"); // "gz"
parseExtension(".bashrc"); // undefined
```

---

## Configuration

Pass options to `new FileSecurityEngine(config)`. All fields are optional.

### Engine

| Option           | Type                              | Default             | Description                                                                                                                 |
| :--------------- | :-------------------------------- | :------------------ | :-------------------------------------------------------------------------------------------------------------------------- |
| `scanners`       | `BuiltInScannerName[]` \| `"all"` | `"all"`             | Built-in scanners to enable. Omit or pass `"all"` to run every built-in. Pass `[]` to run only `customScanners`.            |
| `maxFileSize`    | `number`                          | `52428800` (50 MiB) | Hard upper bound on input size in bytes. Inputs larger than this are rejected before scanning.                              |
| `blockThreshold` | `Severity`                        | `"high"`            | Threats at or above this severity flip `result.ok` to `false`.                                                              |
| `failFast`       | `boolean`                         | `false`             | Stop the pipeline at the first `critical` finding. See [Scan budgets and early stopping](#scan-budgets-and-early-stopping). |
| `timeoutMs`      | `number`                          | none                | Overall scan budget in milliseconds. See [Scan budgets and early stopping](#scan-budgets-and-early-stopping).               |
| `customScanners` | `Scanner[]`                       | `[]`                | User-supplied scanners run alongside the built-ins. See [Custom scanner](#custom-scanner).                                  |

### `mime`

| Option      | Type       | Default | Description                                                              |
| :---------- | :--------- | :------ | :----------------------------------------------------------------------- |
| `allowList` | `string[]` | none    | If set, only these MIME types are accepted; all others produce a threat. |
| `denyList`  | `string[]` | none    | MIME types that always produce a threat.                                 |
| `strict`    | `boolean`  | `false` | Treat every MIME mismatch as `critical`.                                 |

**Files that claim to be something they are not are blocked by default.** An extension or declared-MIME mismatch is `high`. The exception is a mismatch where both sides are images (a PNG saved as `.jpg`) or both are audio/video (an `.mp4` that is really QuickTime): these are common and harmless, so they are reported as `medium` and do not block at the default threshold.

The scanner also inspects the content itself:

| Code                       | Severity | When                                                                                                                                                                                                                          |
| :------------------------- | :------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `CONTENT_NOT_RECOGNIZED`   | `high`   | The file claims a binary format with a signature (image, PDF, Office, archive, audio/video) but no signature is found, e.g. a PHP script named `avatar.jpg`. The extension decides when present; otherwise the declared MIME. |
| `DISGUISED_ACTIVE_CONTENT` | `high`   | The content is HTML, SVG, PHP or a `#!` script, but the extension/declared MIME claims something else.                                                                                                                        |
| `SVG_ACTIVE_CONTENT`       | `high`   | An SVG contains `<script>`, `on*=` event handlers, `javascript:` URLs or embedded `<foreignObject>`/`<iframe>`/`<embed>`/`<object>`.                                                                                          |
| `EMBEDDED_PHP`             | `high`   | A real image contains a `<?php` tag (a web shell that runs if a vulnerable server includes the image).                                                                                                                        |

MIME comparisons understand common browser aliases (for example `application/x-zip-compressed` for ZIP on Windows, `image/jpg` and `image/pjpeg` for JPEG). A declared `application/octet-stream` is treated as "unknown", not as a mismatch. Legacy Office files (`.doc`, `.xls`, `.ppt`, `.msg`, ...) are accepted for their Office MIME types; Windows Installer packages that share the same container are detected as `application/x-msi` and still flagged.

Text formats have no file signature. When `allowList` is set, a `.csv`, `.tsv`, `.txt`, `.json` or `.md` file is matched by its extension (`text/csv`, `text/tab-separated-values`, `text/plain`, `application/json`, `text/markdown`) only after confirming the content is genuine text (UTF-8, legacy 8-bit, or UTF-16 with a BOM) and not HTML, SVG, XML or PHP.

### `metadata`

| Option                 | Type       | Default   | Description                                                                                                                                          |
| :--------------------- | :--------- | :-------- | :--------------------------------------------------------------------------------------------------------------------------------------------------- |
| `denyExtensions`       | `string[]` | see below | Lowercased extensions (without dot) that always produce a threat. **Merged** with built-in defaults — you cannot remove the defaults via this field. |
| `allowExtensions`      | `string[]` | none      | Extensions to remove from the deny list, e.g. `["svg", "html"]` for a product that intentionally accepts them.                                       |
| `allowDoubleExtension` | `boolean`  | `false`   | Permit multiple dotted extensions such as `.tar.gz`.                                                                                                 |

Built-in denied extensions:

- Executables and scripts: `exe`, `scr`, `bat`, `cmd`, `com`, `pif`, `msi`, `vbs`, `js`, `jse`, `wsh`, `ps1`, `dll`, `reg`, `inf`, `hta`, `sh`
- Run by web servers: `php`, `php3`–`php8`, `phtml`, `pht`, `phps`, `phar`, `jsp`, `jspx`, `asp`, `aspx`, `ashx`, `asmx`, `cgi`, `shtml`
- Rendered by browsers: `html`, `htm`, `xhtml`

The final extension is checked against the full list. Extensions earlier in the name are only checked for those a web server may execute anywhere in a filename (the PHP family, `cgi`, `shtml`) and for your own `denyExtensions`, so `avatar.php.jpg` is blocked while `example.com.json` is not. Filenames are evaluated as Windows would store them: trailing dots and spaces and NTFS stream suffixes are removed (`shell.php.` and `shell.php::$DATA` are both treated as `shell.php`).

`.htaccess`, `.htpasswd`, `.user.ini` and `web.config` produce `SERVER_CONFIG_FILENAME` (`high`), because they can reconfigure the web server for the directory they are uploaded to.

### `csv`

| Option      | Type       | Default                   | Description                                                                                        |
| :---------- | :--------- | :------------------------ | :------------------------------------------------------------------------------------------------- |
| `prefixes`  | `string[]` | formula-aware (see below) | Cell value prefixes that trigger an unsafe-cell finding. Setting this disables the default policy. |
| `maxRows`   | `number`   | `10000`                   | Stop scanning after this many rows. `0` = unlimited.                                               |
| `delimiter` | `string`   | auto-detected             | Field delimiter. Auto-detected from the first line if omitted.                                     |

By default, cells starting with `=`, a tab, or a carriage return are always flagged. Cells starting with `+`, `-` or `@` are flagged only when they also contain formula syntax (`(`, `!` or `|`) and are not number-like, so phone numbers (`+49 30 1234567`), negative numbers (`-1.5`) and handles (`@anna`) pass, while `-2+3+cmd|' /C calc'!A0` and `@SUM(1+1)` are flagged. Pass `prefixes` to flag every cell starting with the given characters instead.

### `archive`

| Option                 | Type      | Default               | Description                                                            |
| :--------------------- | :-------- | :-------------------- | :--------------------------------------------------------------------- |
| `maxEntries`           | `number`  | `10000`               | Maximum number of entries before flagging a zip bomb.                  |
| `maxTotalUncompressed` | `number`  | `104857600` (100 MiB) | Maximum total uncompressed size across all entries in bytes.           |
| `maxRatio`             | `number`  | `100`                 | Maximum uncompressed:compressed ratio per entry and in aggregate.      |
| `allowSymlinks`        | `boolean` | `false`               | Permit symlink entries inside archives.                                |
| `maxDepth`             | —         | —                     | **Reserved / unused.** Nested archive scanning is not yet implemented. |

### `polyglot`

| Option               | Type     | Default     | Description                                                                                             |
| :------------------- | :------- | :---------- | :------------------------------------------------------------------------------------------------------ |
| `minSecondaryOffset` | `number` | `0`         | Ignore secondary format signatures whose byte offset is below this value.                               |
| `maxScanBytes`       | `number` | full buffer | Maximum leading bytes to inspect for secondary signatures.                                              |
| `trailingTolerance`  | `number` | `32`        | Allowed trailing bytes after a complete primary signature before flagging unexplained trailing content. |

### Example

```ts
const engine = new FileSecurityEngine({
  mime: { strict: true },
  csv: { maxRows: 1000 },
  archive: { maxRatio: 50, allowSymlinks: false },
  metadata: { denyExtensions: ["hta", "vba"] },
});
```

---

## Requirements

- **Node.js** ≥ 20
- **ESM** — `"type": "module"` in your project (or dynamic `import()`)

No ClamAV. No Docker sidecar. No native bindings.

---

## Installation

```bash
pnpm add @filebouncer/core
# or
npm install @filebouncer/core
```

Requires **Node.js ≥ 20** and an ESM project (`"type": "module"` or dynamic `import()`).

To develop from source:

```bash
git clone https://github.com/Ramzi-Abidi/fileBouncer.git
cd fileBouncer
pnpm install
pnpm build
```

---

## Development

```bash
git clone https://github.com/Ramzi-Abidi/fileBouncer.git
cd fileBouncer
pnpm install
pnpm build
pnpm typecheck
pnpm lint
pnpm test
```

---

## Contributing

Ways to help:

|     | What                                      | Start here                                                                                                                                                                                                    |
| --- | ----------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| ⭐  | Star the repo if filebouncer is useful    | [GitHub](https://github.com/Ramzi-Abidi/fileBouncer)                                                                                                                                                          |
| 🐛  | Report a detection miss or false positive | [Detection bypass](https://github.com/Ramzi-Abidi/fileBouncer/issues/new?template=detection-bypass.yml) · [False positive](https://github.com/Ramzi-Abidi/fileBouncer/issues/new?template=false-positive.yml) |
| 💡  | Propose a new format / structural check   | [New file format](https://github.com/Ramzi-Abidi/fileBouncer/issues/new?template=new-file-format.yml)                                                                                                         |
| 🔧  | Add or improve a detector                 | [CONTRIBUTING.md](CONTRIBUTING.md#writing-a-scanner)                                                                                                                                                          |
| 📖  | Improve documentation                     | PRs against `README.md` / `CONTRIBUTING.md` welcome                                                                                                                                                           |

Prefer a **minimal sample** or a short script that generates one. Do not upload malware.

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup and PR guidelines.

---

## Roadmap

- [x] Public types & `ScanResult` model
- [x] Input normalization
- [x] File signature detection (`detectType`)
- [x] Scan engine (`FileSecurityEngine`)
- [x] MIME scanner
- [x] Metadata scanner
- [x] CSV scanner
- [x] Archive scanner (ZIP / JAR / APK)
- [x] First npm release
- [x] Polyglot scanner
- [x] CLI (`filebouncer` / `npx @filebouncer/core`)
- [x] tar / tar.gz / tgz archive scanning
- [x] 7z archive scanning
- [x] RAR recognition / unsupported rejection
- [ ] Express & Fastify middleware
- [ ] Stable `v1.0.0` API

---

## License

[MIT](LICENSE) © filebouncer contributors
