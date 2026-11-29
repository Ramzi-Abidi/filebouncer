import { describe, expect, it } from "vitest";

import { FileSecurityEngine } from "../../src/engine/file-security-engine";

const EMPTY = Buffer.alloc(0);

describe("metadata scanner", () => {
  it("returns no threats for a normal filename", async () => {
    const engine = new FileSecurityEngine({ scanners: ["metadata"] });
    const result = await engine.scan(EMPTY, { filename: "report.pdf" });

    expect(result.ok).toBe(true);
    expect(result.threats).toEqual([]);
    expect(result.scannersRun).toContain("metadata");
  });

  it("flags double extensions", async () => {
    const engine = new FileSecurityEngine({ scanners: ["metadata"] });
    const result = await engine.scan(EMPTY, { filename: "invoice.pdf.exe" });

    expect(result.threats).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ code: "DOUBLE_EXTENSION", scanner: "metadata" }),
      ]),
    );
  });

  it("flags suspicious extensions", async () => {
    const engine = new FileSecurityEngine({ scanners: ["metadata"] });
    const result = await engine.scan(EMPTY, { filename: "malware.exe" });

    expect(result.threats).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ code: "SUSPICIOUS_EXTENSION", scanner: "metadata" }),
      ]),
    );
  });

  it("flags executables disguised as documents", async () => {
    const engine = new FileSecurityEngine({ scanners: ["metadata"] });
    const result = await engine.scan(EMPTY, { filename: "report.pdf.exe" });

    expect(result.threats).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ code: "EXECUTABLE_DISGUISED", scanner: "metadata" }),
      ]),
    );
  });

  it("flags unsafe path characters in filename", async () => {
    const engine = new FileSecurityEngine({ scanners: ["metadata"] });
    const result = await engine.scan(EMPTY, { filename: "../../etc/passwd" });

    expect(result.threats).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ code: "UNSAFE_FILENAME", scanner: "metadata" }),
      ]),
    );
  });

  it("flags a parent-directory filename", async () => {
    const engine = new FileSecurityEngine({ scanners: ["metadata"] });
    const result = await engine.scan(EMPTY, { filename: ".." });

    expect(result.threats).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ code: "UNSAFE_FILENAME", scanner: "metadata" }),
      ]),
    );
  });

  it("allows repeated dots inside a filename", async () => {
    const engine = new FileSecurityEngine({ scanners: ["metadata"] });
    const result = await engine.scan(EMPTY, { filename: "report..final.pdf" });

    expect(result.threats.find((threat) => threat.code === "UNSAFE_FILENAME")).toBeUndefined();
  });

  it("flags null bytes in filename", async () => {
    const engine = new FileSecurityEngine({ scanners: ["metadata"] });
    const result = await engine.scan(EMPTY, { filename: "evil.pdf\u0000.jpg" });

    expect(result.threats).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ code: "NULL_BYTE_FILENAME", scanner: "metadata" }),
      ]),
    );
  });

  it("allows double extensions when configured", async () => {
    const engine = new FileSecurityEngine({
      scanners: ["metadata"],
      metadata: { allowDoubleExtension: true },
    });
    const result = await engine.scan(EMPTY, { filename: "archive.tar.gz" });

    expect(result.threats.find((t) => t.code === "DOUBLE_EXTENSION")).toBeUndefined();
  });

  it("skips when no filename is provided", async () => {
    const engine = new FileSecurityEngine({ scanners: ["metadata"] });
    const result = await engine.scan(EMPTY);

    expect(result.scannersSkipped).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ name: "metadata", reason: "appliesTo returned false" }),
      ]),
    );
    expect(result.threats).toEqual([]);
  });

  describe("web-executable extensions", () => {
    const scanName = (filename: string, config = {}) =>
      new FileSecurityEngine({ scanners: ["metadata"], metadata: config }).scan(EMPTY, {
        filename,
      });

    it.each(["shell.php", "x.phtml", "cmd.aspx", "page.jsp", "run.cgi", "index.html", "a.hta"])(
      "blocks %s",
      async (filename) => {
        const result = await scanName(filename);
        expect(result.threats.map((t) => t.code)).toContain("SUSPICIOUS_EXTENSION");
        expect(result.ok).toBe(false);
      },
    );

    it("blocks a PHP extension hidden before an image extension", async () => {
      const result = await scanName("avatar.php.jpg");
      expect(result.threats.map((t) => t.code)).toContain("SUSPICIOUS_EXTENSION");
      expect(result.ok).toBe(false);
    });

    it.each(["setup.icloud.com.json", "backup-mysite.com.zip", "app.js.map", "notes.exe.txt"])(
      "only judges %s by its final extension for non-server-handler entries",
      async (filename) => {
        const result = await scanName(filename);
        expect(result.threats.map((t) => t.code)).not.toContain("SUSPICIOUS_EXTENSION");
        expect(result.ok).toBe(true);
      },
    );

    it("still checks inner segments against custom denyExtensions", async () => {
      const result = await scanName("logo.svg.png", { denyExtensions: ["svg"] });
      expect(result.threats.map((t) => t.code)).toContain("SUSPICIOUS_EXTENSION");
    });

    it.each([
      ["a trailing dot", "shell.php."],
      ["trailing spaces", "shell.php  "],
      ["an NTFS alternate data stream", "shell.php::$DATA"],
    ])("sees through %s", async (_label, filename) => {
      const result = await scanName(filename);
      expect(result.threats.map((t) => t.code)).toContain("SUSPICIOUS_EXTENSION");
    });

    it.each([".htaccess", ".user.ini", "web.config", "WEB.CONFIG", "uploads/.htaccess."])(
      "blocks the server config filename %s",
      async (filename) => {
        const result = await scanName(filename);
        expect(result.threats.map((t) => t.code)).toContain("SERVER_CONFIG_FILENAME");
        expect(result.ok).toBe(false);
      },
    );

    it("lets products opt back in with allowExtensions", async () => {
      const result = await scanName("landing.html", { allowExtensions: ["HTML"] });
      expect(result.threats).toEqual([]);
    });

    it("does not let allowExtensions remove other defaults", async () => {
      const result = await scanName("shell.php", { allowExtensions: ["html"] });
      expect(result.threats.map((t) => t.code)).toContain("SUSPICIOUS_EXTENSION");
    });
  });
});
