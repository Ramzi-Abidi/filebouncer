import { BUILT_IN_SCANNERS, resolveBuiltInScanners } from "./built-ins";
import { ScanFailureError } from "./scan-failure-error";
import { type RawInput, InputTooLargeError, normalizeInput } from "../input";
import { detectType } from "../util/detect-type";
import { FileBouncerError } from "../types";
import type {
  EngineConfig,
  ScanError,
  ScanOptions,
  ScanResult,
  Scanner,
  ScannerContext,
  SkippedScanner,
  Threat,
} from "../types";
import { meetsThreshold, SEVERITY_ORDER } from "./verdict";

export const DEFAULT_MAX_FILE_SIZE = 50 * 1024 * 1024; // 50 MB
/**
 * Findings kept in `ScanResult.threats`. A CSV can produce one finding per
 * cell, so without a cap a single upload could produce a huge result.
 */
const MAX_FINDINGS = 100;

export class FileSecurityEngine {
  private readonly config: EngineConfig;
  private readonly scanners: Scanner[];

  constructor(config: EngineConfig = {}) {
    const { maxFileSize, blockThreshold, scanners } = config;

    if (maxFileSize !== undefined && (!Number.isFinite(maxFileSize) || maxFileSize < 0)) {
      throw new FileBouncerError("maxFileSize must be a non-negative finite number");
    }
    if (
      blockThreshold !== undefined &&
      !(SEVERITY_ORDER as readonly string[]).includes(blockThreshold)
    ) {
      throw new FileBouncerError(`Invalid blockThreshold: ${String(blockThreshold)}`);
    }
    if (scanners !== undefined && scanners !== "all") {
      if (!Array.isArray(scanners)) {
        throw new FileBouncerError("scanners must be 'all' or an array of scanner names");
      }
      for (const name of scanners) {
        if (!(BUILT_IN_SCANNERS as readonly string[]).includes(name)) {
          throw new FileBouncerError(`Unknown built-in scanner name: ${String(name)}`);
        }
      }
    }

    if (
      config.csv?.maxRows !== undefined &&
      (!Number.isInteger(config.csv.maxRows) || config.csv.maxRows < 0)
    ) {
      throw new FileBouncerError("csv.maxRows must be a non-negative integer");
    }

    if (config.archive) {
      const { maxEntries, maxTotalUncompressed, maxRatio } = config.archive;
      if (maxEntries !== undefined && (!Number.isInteger(maxEntries) || maxEntries < 0)) {
        throw new FileBouncerError("archive.maxEntries must be a non-negative integer");
      }
      if (
        maxTotalUncompressed !== undefined &&
        (!Number.isFinite(maxTotalUncompressed) || maxTotalUncompressed < 0)
      ) {
        throw new FileBouncerError(
          "archive.maxTotalUncompressed must be a non-negative finite number",
        );
      }
      if (maxRatio !== undefined && (!Number.isFinite(maxRatio) || maxRatio < 0)) {
        throw new FileBouncerError("archive.maxRatio must be a non-negative finite number");
      }
    }

    this.config = Object.freeze({
      ...config,

      scanners: Array.isArray(config.scanners) ? [...config.scanners] : config.scanners,

      customScanners: config.customScanners ? [...config.customScanners] : undefined,

      csv: config.csv
        ? {
            ...config.csv,
            prefixes: config.csv.prefixes ? [...config.csv.prefixes] : undefined,
          }
        : undefined,

      mime: config.mime
        ? {
            ...config.mime,
            allowList: config.mime.allowList ? [...config.mime.allowList] : undefined,
            denyList: config.mime.denyList ? [...config.mime.denyList] : undefined,
          }
        : undefined,

      metadata: config.metadata
        ? {
            ...config.metadata,
            denyExtensions: config.metadata.denyExtensions
              ? [...config.metadata.denyExtensions]
              : undefined,
            allowExtensions: config.metadata.allowExtensions
              ? [...config.metadata.allowExtensions]
              : undefined,
          }
        : undefined,

      archive: config.archive ? { ...config.archive } : undefined,
    });

    this.scanners = [...resolveBuiltInScanners(this.config), ...(this.config.customScanners ?? [])];
  }

  use(scanner: Scanner) {
    this.scanners.push(scanner);
  }

  async scan(input: RawInput, opts?: ScanOptions): Promise<ScanResult> {
    const startTime = Date.now();
    const scanners = [...this.scanners];

    let normalized;
    try {
      normalized = await normalizeInput(input, {
        filename: opts?.filename,
        declaredMime: opts?.declaredMime,
        maxBytes: this.config.maxFileSize ?? DEFAULT_MAX_FILE_SIZE,
      });
    } catch (err) {
      if (err instanceof InputTooLargeError) {
        return {
          ok: false,
          outcome: "blocked",
          size: err.observedAtLeast,
          threats: [
            {
              scanner: "engine",
              code: "FILE_TOO_LARGE",
              severity: "critical",
              message: `File exceeds maximum allowed size of ${String(err.maxBytes)} bytes`,
            },
          ],
          errors: [],
          scannersRun: [],
          scannersSkipped: [],
          durationMs: Date.now() - startTime,
        };
      }
      throw err;
    }

    const buffer = await normalized.read();
    const detected = await detectType(buffer);

    const ctx: ScannerContext = {
      filename: normalized.filename,
      declaredMime: normalized.declaredMime,
      detectedMime: detected?.mime,
      detectedExt: detected?.ext,
      extension: normalized.extension,
      size: normalized.size,
      read: () => normalized.read(),
      config: this.config,
    };

    const threats: Threat[] = [];
    const errors: ScanError[] = [];
    const scannersRun: string[] = [];
    const scannersSkipped: SkippedScanner[] = [];
    const blockThreshold = this.config.blockThreshold ?? "high";
    let totalFindings = 0;
    let isBlocked = false;

    for (const scanner of scanners) {
      if (!scanner.appliesTo(ctx)) {
        scannersSkipped.push({ name: scanner.name, reason: "appliesTo returned false" });
        continue;
      }

      scannersRun.push(scanner.name);

      try {
        const findings = await scanner.scan(ctx);
        for (const finding of findings) {
          totalFindings += 1;
          isBlocked ||= meetsThreshold(finding.severity, blockThreshold);

          if (threats.length < MAX_FINDINGS) {
            threats.push(finding);
          }
        }
      } catch (err) {
        errors.push({
          scanner: scanner.name,
          code: err instanceof ScanFailureError ? err.code : "SCANNER_ERROR",
          message: err instanceof Error ? err.message : "Unknown scanner error",
          cause: err,
        });
      }
    }

    const hasScanFailure = errors.length > 0;
    const outcome = hasScanFailure ? "incomplete" : isBlocked ? "blocked" : "pass";
    const findingsTruncated = totalFindings > threats.length;

    return {
      ok: !isBlocked && !hasScanFailure,
      outcome,
      filename: normalized.filename,
      size: normalized.size,
      detectedMime: detected?.mime,
      declaredMime: normalized.declaredMime,
      extension: normalized.extension,
      threats,
      ...(findingsTruncated ? { findingsTruncated: true, totalFindings } : {}),
      errors,
      scannersRun,
      scannersSkipped,
      durationMs: Date.now() - startTime,
    };
  }
}
