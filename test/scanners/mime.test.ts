import { describe, expect, it } from "vitest";

import { FileSecurityEngine } from "../../src/engine/file-security-engine";
import { MimeScanner } from "../../src/scanners/mime";
import type { ScannerContext } from "../../src/types";

/** 1×1 PNG — enough for file-type signature detection. */
const PNG = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
  "base64",
);

/**
 * Minimal Compound File Binary container (the format of legacy .doc/.xls/.ppt
 * and of .msi installers): 512-byte header + one directory sector whose root
 * entry carries `rootClsid`.
 */
function createCfb(rootClsid: Buffer = Buffer.alloc(16)): Buffer {
  const file = Buffer.alloc(1024);
  Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]).copy(file, 0);
  file.writeUInt16LE(0x003e, 0x18); // minor version
  file.writeUInt16LE(0x0003, 0x1a); // major version 3
  file.writeUInt16LE(0xfffe, 0x1c); // little-endian byte order
  file.writeUInt16LE(9, 0x1e); // 512-byte sectors
  file.writeUInt32LE(0, 0x30); // directory starts at sector 0 (file offset 512)
  Buffer.from("Root Entry", "utf16le").copy(file, 512);
  rootClsid.copy(file, 512 + 0x50);
  return file;
}

/** {000C1084-0000-0000-C000-000000000046} — Windows Installer package. */
const MSI_CLSID = Buffer.from([
  0x84, 0x10, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
]);

/** Unit-test context: only the given fields, plus an empty file body. */
const fakeContext = (fields: Partial<ScannerContext>): ScannerContext =>
  ({ read: () => Promise.resolve(Buffer.alloc(0)), ...fields }) as ScannerContext;

const codes = (threats: { code: string }[]) => threats.map((threat) => threat.code);

describe("mime scanner", () => {
  it.each([
    ["jpeg", "jpg"],
    ["jpg", "jpeg"],
    ["tiff", "tif"],
    ["tif", "tiff"],
  ])(
    "accepts equivalent extensions %s and %s in default and strict modes",
    async (extension, detectedExt) => {
      const context = fakeContext({
        extension,
        detectedExt,
        detectedMime: `image/${detectedExt === "jpg" ? "jpeg" : detectedExt}`,
      });

      for (const config of [{}, { strict: true }]) {
        const threats = await new MimeScanner(config).scan(context);
        expect(threats).not.toEqual(
          expect.arrayContaining([expect.objectContaining({ code: "EXTENSION_MISMATCH" })]),
        );
      }
    },
  );

  it("returns no threats when extension and declared MIME match detected type", async () => {
    const engine = new FileSecurityEngine({ scanners: ["mime"] });
    const result = await engine.scan(PNG, {
      filename: "pixel.png",
      declaredMime: "image/png",
    });

    expect(result.ok).toBe(true);
    expect(result.threats).toEqual([]);
    expect(result.scannersRun).toContain("mime");
  });

  it("flags extension mismatch", async () => {
    const engine = new FileSecurityEngine({ scanners: ["mime"] });
    const result = await engine.scan(PNG, { filename: "photo.jpg" });

    expect(result.threats).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ code: "EXTENSION_MISMATCH", scanner: "mime" }),
      ]),
    );
  });

  it("flags declared MIME mismatch", async () => {
    const engine = new FileSecurityEngine({ scanners: ["mime"] });
    const result = await engine.scan(PNG, {
      filename: "pixel.png",
      declaredMime: "image/jpeg",
    });

    expect(result.threats).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ code: "DECLARED_MIME_MISMATCH", scanner: "mime" }),
      ]),
    );
  });

  it("flags MIME not on allow list", async () => {
    const engine = new FileSecurityEngine({
      scanners: ["mime"],
      mime: { allowList: ["image/jpeg"] },
    });
    const result = await engine.scan(PNG, { filename: "pixel.png" });

    expect(result.threats).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ code: "MIME_NOT_ALLOWED", scanner: "mime" }),
      ]),
    );
  });

  it("flags denied MIME types", async () => {
    const engine = new FileSecurityEngine({
      scanners: ["mime"],
      mime: { denyList: ["image/png"] },
    });
    const result = await engine.scan(PNG, { filename: "pixel.png" });

    expect(result.threats).toEqual(
      expect.arrayContaining([expect.objectContaining({ code: "MIME_DENIED", scanner: "mime" })]),
    );
  });

  it("uses critical severity for mismatches when strict is enabled", async () => {
    const engine = new FileSecurityEngine({
      scanners: ["mime"],
      mime: { strict: true },
    });
    const result = await engine.scan(PNG, { filename: "photo.jpg" });

    const mismatch = result.threats.find((t) => t.code === "EXTENSION_MISMATCH");
    expect(mismatch?.severity).toBe("critical");
  });

  it("skips when there is nothing to compare and no lists configured", async () => {
    const engine = new FileSecurityEngine({ scanners: ["mime"] });
    const result = await engine.scan(PNG);

    expect(result.scannersSkipped).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ name: "mime", reason: "appliesTo returned false" }),
      ]),
    );
    expect(result.threats).toEqual([]);
  });
  describe("browser MIME aliases", () => {
    it.each([
      ["application/x-zip-compressed", "application/zip"],
      ["image/jpg", "image/jpeg"],
      ["image/pjpeg", "image/jpeg"],
      ["video/x-msvideo", "video/vnd.avi"],
      ["audio/x-wav", "audio/wav"],
    ])(
      "treats declared %s as matching detected %s, even in strict mode",
      async (declared, detected) => {
        const context = fakeContext({ declaredMime: declared, detectedMime: detected });
        const threats = await new MimeScanner({ strict: true }).scan(context);
        expect(threats).toEqual([]);
      },
    );

    it("does not treat a generic application/octet-stream declaration as a claim", async () => {
      const engine = new FileSecurityEngine({ scanners: ["mime"], mime: { strict: true } });
      const result = await engine.scan(PNG, {
        filename: "pixel.png",
        declaredMime: "application/octet-stream",
      });
      expect(result.threats).toEqual([]);
    });

    it("still flags a real declared MIME mismatch", async () => {
      const context = fakeContext({
        declaredMime: "application/x-zip-compressed",
        detectedMime: "image/png",
      });
      const threats = await new MimeScanner().scan(context);
      expect(codes(threats)).toEqual(["DECLARED_MIME_MISMATCH"]);
    });

    it("matches allowList entries through aliases", async () => {
      const context = fakeContext({ detectedMime: "image/jpeg" });
      const threats = await new MimeScanner({ allowList: ["image/jpg"] }).scan(context);
      expect(threats).toEqual([]);
    });
  });

  describe("legacy Office (CFB) files", () => {
    it("accepts a .doc whose content is detected as a generic CFB container", async () => {
      const engine = new FileSecurityEngine({
        scanners: ["mime"],
        mime: { strict: true, allowList: ["application/msword"] },
      });
      const result = await engine.scan(createCfb(), {
        filename: "report.doc",
        declaredMime: "application/msword",
      });
      expect(result.detectedMime).toBe("application/x-cfb");
      expect(result.threats).toEqual([]);
    });

    it("identifies an MSI installer renamed to .doc and flags it", async () => {
      const engine = new FileSecurityEngine({
        scanners: ["mime"],
        mime: { allowList: ["application/msword"] },
      });
      const result = await engine.scan(createCfb(MSI_CLSID), {
        filename: "invoice.doc",
        declaredMime: "application/msword",
      });
      expect(result.detectedMime).toBe("application/x-msi");
      expect(codes(result.threats).sort()).toEqual([
        "DECLARED_MIME_MISMATCH",
        "EXTENSION_MISMATCH",
        "MIME_NOT_ALLOWED",
      ]);
    });
  });

  describe("text files on the allow list", () => {
    const allowCsv = () =>
      new FileSecurityEngine({ scanners: ["mime"], mime: { allowList: ["text/csv"] } });

    it.each([
      ["UTF-8", Buffer.from("name,city\nAnna,München\n", "utf8")],
      ["UTF-8 with BOM", Buffer.from("\uFEFFname,city\nAnna,Berlin\n", "utf8")],
      ["Windows-1252 (Excel on Windows)", Buffer.from("name,city\nRen\xe9,Paris\n", "latin1")],
      ["UTF-16LE with BOM", Buffer.from("\uFEFFname\tcity\r\nAnna\tBerlin\r\n", "utf16le")],
    ])("accepts a genuine %s CSV", async (_label, buffer) => {
      const result = await allowCsv().scan(buffer, {
        filename: "contacts.csv",
        declaredMime: "text/csv",
      });
      expect(result.threats).toEqual([]);
      expect(result.ok).toBe(true);
    });

    it.each([
      ["an HTML page", Buffer.from("<!DOCTYPE html><html><script>alert(1)</script></html>")],
      ["an SVG image", Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"></svg>')],
      ["a PHP script hidden after data", Buffer.from("a,b\n1,2\n<?php system($_GET['c']); ?>")],
      ["binary data", Buffer.from([0x00, 0x01, 0x02, 0x03, 0x61, 0x2c, 0x62])],
    ])("rejects %s named .csv", async (_label, buffer) => {
      const result = await allowCsv().scan(buffer, { filename: "data.csv" });
      expect(codes(result.threats)).toContain("MIME_NOT_ALLOWED");
      expect(result.ok).toBe(false);
    });

    it("does not let a text file satisfy a non-text allow list", async () => {
      const engine = new FileSecurityEngine({
        scanners: ["mime"],
        mime: { allowList: ["image/png"] },
      });
      const result = await engine.scan(Buffer.from("a,b\n1,2\n"), { filename: "data.csv" });
      expect(codes(result.threats)).toEqual(["MIME_NOT_ALLOWED"]);
    });
  });

  describe("files that lie about their type are blocked by default", () => {
    const scanMime = (buffer: Buffer, filename?: string, declaredMime?: string) =>
      new FileSecurityEngine({ scanners: ["mime"] }).scan(buffer, { filename, declaredMime });

    /** Minimal Windows PE executable that file-type detects as application/x-msdownload. */
    const EXE = Buffer.concat([
      Buffer.from("MZ"),
      Buffer.alloc(0x3a),
      Buffer.from([0x80, 0, 0, 0]),
      Buffer.alloc(0x40),
      Buffer.from("PE\0\0"),
      Buffer.alloc(200),
    ]);
    const ZIP = Buffer.from("UEsFBgAAAAAAAAAAAAAAAAAAAAAAAA==", "base64");
    const JPEG_HEAD = Buffer.from([
      0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00,
      0x01, 0x00, 0x01, 0x00, 0x00, 0xff, 0xd9,
    ]);

    it("blocks an executable renamed to photo.jpg", async () => {
      const result = await scanMime(EXE, "photo.jpg", "image/jpeg");
      expect(result.detectedMime).toBe("application/x-msdownload");
      expect(result.threats.map((t) => [t.code, t.severity])).toEqual([
        ["EXTENSION_MISMATCH", "high"],
        ["DECLARED_MIME_MISMATCH", "high"],
      ]);
      expect(result.ok).toBe(false);
    });

    it("blocks a ZIP renamed to invoice.pdf", async () => {
      const result = await scanMime(ZIP, "invoice.pdf", "application/pdf");
      expect(result.detectedMime).toBe("application/zip");
      expect(result.ok).toBe(false);
    });

    it("reports a PNG saved as .jpg as medium without blocking", async () => {
      const result = await scanMime(PNG, "photo.jpg", "image/jpeg");
      expect(result.threats.map((t) => [t.code, t.severity])).toEqual([
        ["EXTENSION_MISMATCH", "medium"],
        ["DECLARED_MIME_MISMATCH", "medium"],
      ]);
      expect(result.ok).toBe(true);
    });

    it.each([
      ["a PHP web shell named avatar.jpg", "<?php system($_GET['c']); ?>", "avatar.jpg"],
      ["plain text named report.pdf", "quarterly numbers", "report.pdf"],
      ["text named contract.docx", "not really a document", "contract.docx"],
    ])("blocks %s as CONTENT_NOT_RECOGNIZED", async (_label, content, filename) => {
      const result = await scanMime(Buffer.from(content), filename);
      expect(result.threats.map((t) => t.code)).toContain("CONTENT_NOT_RECOGNIZED");
      expect(result.ok).toBe(false);
    });

    it("uses the declared MIME as the claim when there is no filename", async () => {
      const result = await scanMime(Buffer.from("<html></html>"), undefined, "image/png");
      expect(result.threats.map((t) => t.code)).toEqual(
        expect.arrayContaining(["CONTENT_NOT_RECOGNIZED", "DISGUISED_ACTIVE_CONTENT"]),
      );
    });

    it.each([
      [
        "a CSV declared as application/vnd.ms-excel (Windows)",
        "a,b\n1,2\n",
        "data.csv",
        "application/vnd.ms-excel",
      ],
      ["a text file", "hello", "notes.txt", "text/plain"],
      [
        "an XML file without a declaration",
        "<invoice><total>3</total></invoice>",
        "invoice.xml",
        "application/xml",
      ],
      [
        "a PDF with bytes before its header",
        "\r\n%PDF-1.4\n%%EOF\n",
        "scan.pdf",
        "application/pdf",
      ],
      [
        "a plain SVG logo",
        '<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><rect/></svg>',
        "logo.svg",
        "image/svg+xml",
      ],
      ["an XMP packet in a JPEG", "", "photo.jpg", "image/jpeg"],
    ])("accepts %s", async (_label, content, filename, declaredMime) => {
      const buffer =
        content === ""
          ? Buffer.concat([JPEG_HEAD, Buffer.from('<?xpacket begin="">')])
          : Buffer.from(content);
      const result = await scanMime(buffer, filename, declaredMime);
      expect(result.threats).toEqual([]);
      expect(result.ok).toBe(true);
    });

    it.each([
      ["HTML", "<!DOCTYPE html><script>alert(1)</script>", "photo.png", "html"],
      ["HTML after a comment", "<!-- x --><html><body></body></html>", "notes.txt", "html"],
      ["SVG", '<svg xmlns="http://www.w3.org/2000/svg"></svg>', "logo.png", "svg"],
      ["PHP", "<?php echo 1; ?>", "readme.txt", "php"],
      ["a shell script", "#!/bin/sh\nrm -rf /\n", "data.csv", "script"],
    ])("blocks %s disguised under another name", async (_label, content, filename, kind) => {
      const result = await scanMime(Buffer.from(content), filename);
      const finding = result.threats.find((t) => t.code === "DISGUISED_ACTIVE_CONTENT");
      expect(finding?.severity).toBe("high");
      expect(finding?.meta?.contentKind).toBe(kind);
      expect(result.ok).toBe(false);
    });

    it("does not call HTML disguised when it is named .html", async () => {
      const result = await scanMime(Buffer.from("<html></html>"), "page.html", "text/html");
      expect(result.threats).toEqual([]);
    });

    it.each([
      [
        "a script element",
        '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
      ],
      ["an event handler", '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>'],
      ["a javascript: link", '<svg><a href="javascript:alert(1)"><text>x</text></a></svg>'],
      ["embedded HTML", "<svg><foreignObject><iframe src=x></iframe></foreignObject></svg>"],
    ])("blocks an SVG with %s", async (_label, content) => {
      const result = await scanMime(Buffer.from(content), "logo.svg", "image/svg+xml");
      expect(result.threats.map((t) => t.code)).toEqual(["SVG_ACTIVE_CONTENT"]);
      expect(result.ok).toBe(false);
    });

    it("detects an SVG with an XML declaration as SVG and still checks it for script", async () => {
      const svg =
        '<?xml version="1.0"?>\n<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>';
      const result = await scanMime(Buffer.from(svg), "logo.svg", "image/svg+xml");
      expect(result.detectedMime).toBe("image/svg+xml");
      expect(result.threats.map((t) => t.code)).toEqual(["SVG_ACTIVE_CONTENT"]);
    });

    it("blocks an SVG with an XML declaration disguised as .png", async () => {
      const svg = '<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"></svg>';
      const result = await scanMime(Buffer.from(svg), "logo.png");
      expect(result.threats.map((t) => t.code)).toContain("DISGUISED_ACTIVE_CONTENT");
      expect(result.ok).toBe(false);
    });

    it("blocks a real JPEG carrying a PHP tag", async () => {
      const buffer = Buffer.concat([JPEG_HEAD, Buffer.from("<?PHP system($_GET[1]); ?>")]);
      const result = await scanMime(buffer, "avatar.jpg", "image/jpeg");
      expect(result.detectedMime).toBe("image/jpeg");
      expect(result.threats.map((t) => t.code)).toEqual(["EMBEDDED_PHP"]);
      expect(result.ok).toBe(false);
    });

    it("escalates every mismatch to critical in strict mode", async () => {
      const engine = new FileSecurityEngine({ scanners: ["mime"], mime: { strict: true } });
      const result = await engine.scan(PNG, { filename: "photo.jpg", declaredMime: "image/jpeg" });
      expect(result.threats.map((t) => t.severity)).toEqual(["critical", "critical"]);
    });
  });
});
