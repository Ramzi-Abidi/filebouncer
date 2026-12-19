import { ScanFailureError } from "../engine/scan-failure-error";
import type { ArchiveConfig, Scanner, ScannerContext, Threat } from "../types";
import type { ArchivePolicyOptions } from "./archive-entry";
import { scanZipArchive } from "./archive-zip";

const ZIP_EXTENSIONS = ["zip", "jar", "apk"];
const ZIP_MIMES = ["application/zip", "application/x-zip-compressed", "application/java-archive"];

/**
 * Archive formats that are recognized but whose entries are not inspected.
 * They are reported as an incomplete scan (fail closed), so a product that
 * wants to accept them must do so deliberately.
 */
const UNSUPPORTED_EXTENSIONS = ["tar", "tgz", "7z", "rar"];
const UNSUPPORTED_MIMES = [
  "application/x-tar",
  "application/x-compressed-tar",
  "application/x-tgz",
  "application/x-7z-compressed",
  "application/x-rar-compressed",
  "application/vnd.rar",
];

const DEFAULT_MAX_ENTRIES = 10_000;
const DEFAULT_MAX_TOTAL_UNCOMPRESSED = 100 * 1024 * 1024;
const DEFAULT_MAX_RATIO = 100;

type ArchiveFormat = "zip" | "unsupported";

export class ArchiveScanner implements Scanner {
  readonly name = "archive";

  private readonly options: ArchivePolicyOptions;

  constructor(config: ArchiveConfig = {}) {
    this.options = {
      maxEntries: config.maxEntries ?? DEFAULT_MAX_ENTRIES,
      maxTotalUncompressed: config.maxTotalUncompressed ?? DEFAULT_MAX_TOTAL_UNCOMPRESSED,
      maxRatio: config.maxRatio ?? DEFAULT_MAX_RATIO,
      allowSymlinks: config.allowSymlinks ?? false,
    };
  }

  appliesTo(ctx: ScannerContext): boolean {
    return resolveArchiveFormat(ctx) !== undefined;
  }

  async scan(ctx: ScannerContext): Promise<Threat[]> {
    const format = resolveArchiveFormat(ctx);
    if (format === undefined) return [];

    if (format === "unsupported") {
      throw new ScanFailureError(
        "UNSUPPORTED_ARCHIVE",
        "Archive format is recognized but entry inspection is only supported for ZIP",
      );
    }

    const buffer = await ctx.read();
    if (buffer.length === 0) {
      throw new ScanFailureError("CORRUPT_ARCHIVE", "Archive is empty");
    }

    return scanZipArchive(buffer, this.options);
  }
}

function resolveArchiveFormat(ctx: ScannerContext): ArchiveFormat | undefined {
  const filename = ctx.filename?.split(/[/\\]/).pop()?.toLowerCase();
  if (filename?.endsWith(".tar.gz")) return "unsupported";

  return (
    formatFromExtension(ctx.extension) ??
    formatFromExtension(ctx.detectedExt) ??
    formatFromMime(ctx.detectedMime) ??
    formatFromMime(ctx.declaredMime)
  );
}

function formatFromExtension(extension: string | undefined): ArchiveFormat | undefined {
  if (extension === undefined) return undefined;
  const normalized = extension.toLowerCase();
  if (ZIP_EXTENSIONS.includes(normalized)) return "zip";
  if (UNSUPPORTED_EXTENSIONS.includes(normalized)) return "unsupported";
  return undefined;
}

function formatFromMime(mime: string | undefined): ArchiveFormat | undefined {
  if (mime === undefined) return undefined;
  const normalized = mime.split(";")[0]!.trim().toLowerCase();
  if (ZIP_MIMES.includes(normalized)) return "zip";
  if (UNSUPPORTED_MIMES.includes(normalized)) return "unsupported";
  return undefined;
}
