import { describe, expect, it } from "vitest";

import { FileBouncerError, FileSecurityEngine, ScanFailureError, scanBuffer } from "../../src";
import type { EngineConfig, Scanner, ScanOutcome, Severity, Threat } from "../../src";
import { DEFAULT_MAX_FILE_SIZE } from "../../src/engine";

const BUILT_IN_SCANNERS = ["mime", "metadata", "csv", "archive", "polyglot"];

const consideredScanners = (result: {
  scannersRun: string[];
  scannersSkipped: { name: string }[];
}) => [...result.scannersRun, ...result.scannersSkipped.map((s) => s.name)].sort();

const EMPTY = Buffer.alloc(0);
const PASS_OUTCOME: ScanOutcome = "pass";

const makeThreat = (index: number, severity: Severity = "low"): Threat => ({
  scanner: "many",
  code: `FINDING_${String(index)}`,
  severity,
  message: `finding ${String(index)}`,
});

describe("FileSecurityEngine", () => {
  it("sets ok false when a scanner throws, even with no threats", async () => {
    const scannerThrows: Scanner = {
      name: "throw error",
      appliesTo: () => true,
      scan: async () => {
        throw new Error("throw error");
      },
    };

    const engine = new FileSecurityEngine({
      scanners: [],
      customScanners: [scannerThrows],
    });
    const result = await engine.scan(EMPTY, { filename: "report.pdf" });

    expect(result.ok).toBe(false);
    expect(result.outcome).toBe("incomplete");
    expect(result.threats).toEqual([]);
    expect(result.errors).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          scanner: "throw error",
          code: "SCANNER_ERROR",
          message: "throw error",
        }),
      ]),
    );
  });

  it("reports incomplete when a blocking finding and scanner error both occur", async () => {
    const blocking: Scanner = {
      name: "blocking",
      appliesTo: () => true,
      scan: async () => [makeThreat(0, "high")],
    };
    const failing: Scanner = {
      name: "failing",
      appliesTo: () => true,
      scan: async () => {
        throw new Error("failed");
      },
    };

    const result = await new FileSecurityEngine({
      scanners: [],
      customScanners: [blocking, failing],
    }).scan(EMPTY);

    expect(result.ok).toBe(false);
    expect(result.outcome).toBe("incomplete");
  });

  it("maps ScanFailureError to the provided error code", async () => {
    const scannerFails: Scanner = {
      name: "fail closed",
      appliesTo: () => true,
      scan: async () => {
        throw new ScanFailureError("CORRUPT_INPUT", "cannot parse");
      },
    };

    const engine = new FileSecurityEngine({
      scanners: [],
      customScanners: [scannerFails],
    });
    const result = await engine.scan(EMPTY, { filename: "report.pdf" });

    expect(result.ok).toBe(false);
    expect(result.threats).toEqual([]);
    expect(result.errors).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          scanner: "fail closed",
          code: "CORRUPT_INPUT",
          message: "cannot parse",
        }),
      ]),
    );
  });

  it("keeps ok true for a clean scan", async () => {
    const clean: Scanner = {
      name: "clean",
      appliesTo: () => true,
      scan: async () => [],
    };

    const engine = new FileSecurityEngine({
      scanners: [],
      customScanners: [clean],
    });
    const result = await engine.scan(EMPTY, { filename: "report.pdf" });

    expect(result.ok).toBe(true);
    expect(result.outcome).toBe(PASS_OUTCOME);
    expect(result.errors).toEqual([]);
    expect(result.findingsTruncated).toBeUndefined();
    expect(result.totalFindings).toBeUndefined();
  });

  it("rejects oversized input when maxFileSize is omitted (default 50 MiB)", async () => {
    const engine = new FileSecurityEngine({ scanners: [] });
    const result = await engine.scan(Buffer.alloc(DEFAULT_MAX_FILE_SIZE + 1), {
      filename: "huge.bin",
    });

    expect(result.ok).toBe(false);
    expect(result.outcome).toBe("blocked");
    expect(result.threats).toEqual([
      expect.objectContaining({
        scanner: "engine",
        code: "FILE_TOO_LARGE",
        severity: "critical",
      }),
    ]);
    expect(result.threats[0]?.message).toContain(String(DEFAULT_MAX_FILE_SIZE));
  });

  it("honors an explicit maxFileSize override", async () => {
    const engine = new FileSecurityEngine({
      scanners: [],
      maxFileSize: 100,
    });
    const blocked = await engine.scan(Buffer.alloc(101), { filename: "big.bin" });
    const allowed = await engine.scan(Buffer.alloc(100), { filename: "ok.bin" });

    expect(blocked.ok).toBe(false);
    expect(blocked.threats).toEqual(
      expect.arrayContaining([expect.objectContaining({ code: "FILE_TOO_LARGE" })]),
    );
    expect(allowed.ok).toBe(true);
    expect(allowed.threats).toEqual([]);
  });

  it("retains at most 100 findings by default", async () => {
    const many: Scanner = {
      name: "many",
      appliesTo: () => true,
      scan: async () => Array.from({ length: 101 }, (_, index) => makeThreat(index)),
    };

    const result = await new FileSecurityEngine({
      scanners: [],
      customScanners: [many],
    }).scan(EMPTY);

    expect(result.threats).toHaveLength(100);
    expect(result.threats[0]?.code).toBe("FINDING_0");
    expect(result.threats[99]?.code).toBe("FINDING_99");
    expect(result.findingsTruncated).toBe(true);
    expect(result.totalFindings).toBe(101);
  });

  it("blocks on a critical finding omitted by the findings cap", async () => {
    const mixed: Scanner = {
      name: "mixed",
      appliesTo: () => true,
      scan: async () => [
        ...Array.from({ length: 100 }, (_, index) => makeThreat(index)),
        makeThreat(100, "critical"),
      ],
    };

    const result = await new FileSecurityEngine({
      scanners: [],
      blockThreshold: "critical",
      customScanners: [mixed],
    }).scan(EMPTY);

    expect(result.threats).toHaveLength(100);
    expect(result.totalFindings).toBe(101);
    expect(result.findingsTruncated).toBe(true);
    expect(result.ok).toBe(false);
    expect(result.outcome).toBe("blocked");
  });

  it("uses high as the default blockThreshold", async () => {
    const medium: Scanner = {
      name: "medium",
      appliesTo: () => true,
      scan: async () => [
        {
          scanner: "medium",
          code: "MEDIUM_THREAT",
          severity: "medium",
          message: "medium threat",
        },
      ],
    };

    const high: Scanner = {
      name: "high",
      appliesTo: () => true,
      scan: async () => [
        {
          scanner: "high",
          code: "HIGH_THREAT",
          severity: "high",
          message: "high threat",
        },
      ],
    };

    const mediumResult = await new FileSecurityEngine({
      scanners: [],
      customScanners: [medium],
    }).scan(EMPTY, { filename: "report.pdf" });

    const highResult = await new FileSecurityEngine({
      scanners: [],
      customScanners: [high],
    }).scan(EMPTY, { filename: "report.pdf" });

    expect(mediumResult.ok).toBe(true);
    expect(mediumResult.outcome).toBe("pass");
    expect(mediumResult.threats).toEqual([
      expect.objectContaining({
        code: "MEDIUM_THREAT",
        severity: "medium",
      }),
    ]);

    expect(highResult.ok).toBe(false);
    expect(highResult.outcome).toBe("blocked");
  });

  it("honors a custom blockThreshold", async () => {
    const medium: Scanner = {
      name: "medium",
      appliesTo: () => true,
      scan: async () => [
        {
          scanner: "medium",
          code: "MEDIUM_THREAT",
          severity: "medium",
          message: "medium threat",
        },
      ],
    };

    const result = await new FileSecurityEngine({
      scanners: [],
      blockThreshold: "medium",
      customScanners: [medium],
    }).scan(EMPTY, { filename: "report.pdf" });

    expect(result.ok).toBe(false);
  });

  it("enables every built-in scanner when config is omitted", async () => {
    const result = await new FileSecurityEngine().scan(EMPTY, { filename: "report.pdf" });

    expect(consideredScanners(result)).toEqual([...BUILT_IN_SCANNERS].sort());
  });

  it("enables every built-in scanner from scanBuffer with no config", async () => {
    const result = await scanBuffer(EMPTY, { filename: "report.pdf" });

    expect(consideredScanners(result)).toEqual([...BUILT_IN_SCANNERS].sort());
  });

  it("still honors scanners: all", async () => {
    const result = await new FileSecurityEngine({ scanners: "all" }).scan(EMPTY, {
      filename: "report.pdf",
    });

    expect(consideredScanners(result)).toEqual([...BUILT_IN_SCANNERS].sort());
  });

  it("still honors an explicit scanner list", async () => {
    const result = await new FileSecurityEngine({ scanners: ["mime"] }).scan(EMPTY, {
      filename: "report.pdf",
    });

    expect(consideredScanners(result)).toEqual(["mime"]);
  });

  it("disables built-in scanners when scanners is an empty array", async () => {
    const result = await new FileSecurityEngine({ scanners: [] }).scan(EMPTY, {
      filename: "report.pdf",
    });

    expect(result.scannersRun).toEqual([]);
    expect(result.scannersSkipped).toEqual([]);
  });

  describe("configuration validation and state isolation", () => {
    it.each([Number.NaN, Number.POSITIVE_INFINITY, -1])(
      "rejects invalid maxFileSize value %s",
      (maxFileSize) => {
        expect(() => new FileSecurityEngine({ maxFileSize })).toThrow(FileBouncerError);
      },
    );

    it("rejects invalid blockThreshold", () => {
      expect(
        () =>
          new FileSecurityEngine({
            blockThreshold: "super-critical",
          } as unknown as EngineConfig),
      ).toThrow(FileBouncerError);
    });

    it("rejects invalid built-in scanner names", () => {
      expect(
        () =>
          new FileSecurityEngine({
            scanners: ["unknown-scanner"],
          } as unknown as EngineConfig),
      ).toThrow(FileBouncerError);
      expect(
        () =>
          new FileSecurityEngine({
            scanners: 123,
          } as unknown as EngineConfig),
      ).toThrow(FileBouncerError);
    });

    it("rejects invalid scanner limits with FileBouncerError", () => {
      expect(
        () =>
          new FileSecurityEngine({
            csv: { maxRows: Number.NaN },
          }),
      ).toThrow(FileBouncerError);
      expect(
        () =>
          new FileSecurityEngine({
            csv: { maxRows: -1 },
          }),
      ).toThrow(FileBouncerError);
      expect(
        () =>
          new FileSecurityEngine({
            csv: { maxRows: 1.5 },
          }),
      ).toThrow(FileBouncerError);

      expect(
        () =>
          new FileSecurityEngine({
            archive: { maxEntries: -1 },
          }),
      ).toThrow(FileBouncerError);
      expect(
        () =>
          new FileSecurityEngine({
            archive: { maxEntries: Number.NaN },
          }),
      ).toThrow(FileBouncerError);
      expect(
        () =>
          new FileSecurityEngine({
            archive: { maxTotalUncompressed: -1 },
          }),
      ).toThrow(FileBouncerError);
      expect(
        () =>
          new FileSecurityEngine({
            archive: { maxRatio: -1 },
          }),
      ).toThrow(FileBouncerError);
    });

    it("isolates config against external mutation", async () => {
      const config = {
        maxFileSize: 10,
        scanners: [] as ("mime" | "metadata" | "csv" | "archive" | "polyglot")[],
      };

      const engine = new FileSecurityEngine(config);
      config.maxFileSize = 1000;
      config.scanners.push("mime");

      const result = await engine.scan(Buffer.alloc(11));
      expect(result.ok).toBe(false);
      expect(result.threats).toEqual([expect.objectContaining({ code: "FILE_TOO_LARGE" })]);
      expect(result.scannersRun).toEqual([]);
    });

    it("keeps CSV protection after the caller clears prefixes in a shallow-frozen config", async () => {
      const prefixes = ["="];
      const config: EngineConfig = Object.freeze({
        scanners: ["csv"],
        csv: { prefixes },
      } satisfies EngineConfig);
      const engine = new FileSecurityEngine(config);
      const file = Buffer.from("=1+1");

      const before = await engine.scan(file, { filename: "upload.csv" });
      expect(before.outcome).toBe("blocked");
      expect(before.threats).toEqual(
        expect.arrayContaining([expect.objectContaining({ code: "CSV_UNSAFE_CELL" })]),
      );

      // Freezing config does not freeze this nested, caller-owned array.
      prefixes.length = 0;

      const after = await engine.scan(file, { filename: "upload.csv" });
      expect(after.errors).toEqual([]);
      expect(after.outcome).toBe("blocked");
      expect(after.threats).toEqual(
        expect.arrayContaining([expect.objectContaining({ code: "CSV_UNSAFE_CELL" })]),
      );
    });

    it("snapshots scanners so use() during an active scan does not affect the in-flight scan", async () => {
      const lateScanner: Scanner = {
        name: "late-scanner",
        appliesTo: () => true,
        scan: async () => [makeThreat(1, "low")],
      };

      const engineRef: { current?: FileSecurityEngine } = {};

      const slowScanner: Scanner = {
        name: "slow-scanner",
        appliesTo: () => true,
        scan: async () => {
          engineRef.current?.use(lateScanner);
          await new Promise((resolve) => setTimeout(resolve, 20));
          return [];
        },
      };

      const engine = new FileSecurityEngine({
        scanners: [],
        customScanners: [slowScanner],
      });
      engineRef.current = engine;

      const result = await engine.scan(EMPTY, { filename: "test.txt" });

      expect(result.scannersRun).toEqual(["slow-scanner"]);
      expect(result.threats).toEqual([]);

      const nextResult = await engine.scan(EMPTY, { filename: "test.txt" });
      expect(nextResult.scannersRun).toContain("late-scanner");
      expect(nextResult.threats.length).toBe(1);
    });
  });
});
