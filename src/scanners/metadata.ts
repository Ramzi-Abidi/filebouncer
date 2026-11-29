import type { MetadataConfig, Scanner, ScannerContext, Severity, Threat } from "../types";

const DEFAULT_DENY_EXTENSIONS = [
  "exe",
  "scr",
  "bat",
  "cmd",
  "com",
  "pif",
  "msi",
  "vbs",
  "js",
  "jse",
  "wsh",
  "ps1",
  "dll",
  "reg",
  "inf",
  "hta",
  "sh",
  // Executed by web servers when placed in a public directory.
  "php",
  "php3",
  "php4",
  "php5",
  "php7",
  "php8",
  "phtml",
  "pht",
  "phps",
  "phar",
  "jsp",
  "jspx",
  "asp",
  "aspx",
  "ashx",
  "asmx",
  "cgi",
  "shtml",
  // Rendered by browsers with full script access to the serving origin.
  "html",
  "htm",
  "xhtml",
];

/**
 * Extensions that Apache-style servers execute wherever they appear in the
 * name (`AddHandler`), so `avatar.php.jpg` can run as PHP. Every other deny
 * list entry only matters as the final extension: `example.com.json` is JSON.
 */
const SERVER_HANDLER_EXTENSIONS = new Set([
  "php",
  "php3",
  "php4",
  "php5",
  "php7",
  "php8",
  "phtml",
  "pht",
  "phar",
  "cgi",
  "shtml",
]);

/** Files that reconfigure the web server for the directory they land in. */
const SERVER_CONFIG_FILENAMES = new Set([".htaccess", ".htpasswd", ".user.ini", "web.config"]);

const DOCUMENT_EXTENSIONS = new Set([
  "pdf",
  "doc",
  "docx",
  "xls",
  "xlsx",
  "ppt",
  "pptx",
  "txt",
  "csv",
  "jpg",
  "jpeg",
  "png",
  "gif",
]);

const EXECUTABLE_EXTENSIONS = new Set([
  "exe",
  "scr",
  "bat",
  "cmd",
  "com",
  "pif",
  "msi",
  "vbs",
  "js",
  "jse",
  "wsh",
  "ps1",
  "dll",
]);

export class MetadataScanner implements Scanner {
  readonly name = "metadata";

  private readonly denyExtensions: Set<string>;
  /** Deny entries that also count when they appear before the final extension. */
  private readonly innerDenyExtensions: Set<string>;

  constructor(private readonly config: MetadataConfig = {}) {
    const allowed = new Set((config.allowExtensions ?? []).map((ext) => ext.toLowerCase()));
    this.denyExtensions = new Set(
      [
        ...DEFAULT_DENY_EXTENSIONS,
        ...(config.denyExtensions ?? []).map((ext) => ext.toLowerCase()),
      ].filter((ext) => !allowed.has(ext)),
    );
    const custom = new Set((config.denyExtensions ?? []).map((ext) => ext.toLowerCase()));
    this.innerDenyExtensions = new Set(
      [...this.denyExtensions].filter(
        (ext) => SERVER_HANDLER_EXTENSIONS.has(ext) || custom.has(ext),
      ),
    );
  }

  appliesTo(ctx: ScannerContext): boolean {
    return ctx.filename !== undefined;
  }

  scan(ctx: ScannerContext): Promise<Threat[]> {
    const threats: Threat[] = [];
    const filename = ctx.filename;
    if (!filename) return Promise.resolve(threats);

    this.checkUnsafeFilename(filename, threats);
    this.checkNullByteFilename(filename, threats);
    this.checkServerConfigFilename(filename, threats);

    const segments = MetadataScanner.parseExtensionSegments(filename);
    if (segments.length === 0) return Promise.resolve(threats);

    this.checkDoubleExtension(segments, threats);
    this.checkSuspiciousExtension(segments, threats);
    this.checkExecutableDisguised(segments, threats);

    return Promise.resolve(threats);
  }

  private static basename(filename: string) {
    return filename.split(/[/\\]/).pop() ?? filename;
  }

  /**
   * The name the file will actually get on disk. Windows drops trailing dots
   * and spaces (`shell.php.` → `shell.php`) and treats `name::$DATA` as the
   * file `name` (NTFS alternate data stream), so both tricks bypass naive
   * extension checks.
   */
  private static effectiveBasename(filename: string) {
    let base = MetadataScanner.basename(filename);
    const streamSeparator = base.indexOf(":");
    if (streamSeparator > 0) base = base.slice(0, streamSeparator);
    return base.replace(/[. ]+$/, "");
  }

  private static parseExtensionSegments(filename: string) {
    const base = MetadataScanner.effectiveBasename(filename);
    const dot = base.indexOf(".");
    if (dot <= 0) return [];

    return base
      .slice(dot + 1)
      .split(".")
      .map((segment) => segment.toLowerCase())
      .filter((segment) => segment.length > 0);
  }

  private checkUnsafeFilename(filename: string, threats: Threat[]) {
    const hasPathSeparator = filename.includes("/") || filename.includes("\\");
    const isParentDirectory = filename === "..";
    if (!hasPathSeparator && !isParentDirectory) return;

    this.pushThreat(
      threats,
      "UNSAFE_FILENAME",
      "high",
      `Filename contains unsafe path components: ${filename}`,
      filename,
    );
  }

  private checkNullByteFilename(filename: string, threats: Threat[]) {
    if (!filename.includes("\0")) return;

    this.pushThreat(
      threats,
      "NULL_BYTE_FILENAME",
      "critical",
      "Filename contains a null byte",
      filename,
    );
  }

  private checkServerConfigFilename(filename: string, threats: Threat[]) {
    const base = MetadataScanner.effectiveBasename(filename).toLowerCase();
    if (!SERVER_CONFIG_FILENAMES.has(base)) return;

    this.pushThreat(
      threats,
      "SERVER_CONFIG_FILENAME",
      "high",
      `Filename "${base}" can reconfigure the web server for the upload directory`,
      filename,
    );
  }

  private checkDoubleExtension(segments: string[], threats: Threat[]) {
    if (this.config.allowDoubleExtension || segments.length <= 1) return;

    this.pushThreat(
      threats,
      "DOUBLE_EXTENSION",
      "medium",
      `Filename has multiple extensions: .${segments.join(".")}`,
      undefined,
      { extensions: segments },
    );
  }

  private checkSuspiciousExtension(segments: string[], threats: Threat[]) {
    const finalIndex = segments.length - 1;
    const flagged = segments.filter((segment, index) =>
      index === finalIndex
        ? this.denyExtensions.has(segment)
        : this.innerDenyExtensions.has(segment),
    );
    if (flagged.length === 0) return;

    this.pushThreat(
      threats,
      "SUSPICIOUS_EXTENSION",
      "high",
      `Filename uses suspicious extension(s): .${flagged.join(", .")}`,
      undefined,
      { extensions: flagged },
    );
  }

  private checkExecutableDisguised(segments: string[], threats: Threat[]) {
    if (segments.length < 2) return;

    const finalExt = segments[segments.length - 1]!;
    if (!EXECUTABLE_EXTENSIONS.has(finalExt)) return;

    const innerExtensions = segments.slice(0, -1);
    const disguised = innerExtensions.some((segment) => DOCUMENT_EXTENSIONS.has(segment));
    if (!disguised) return;

    this.pushThreat(
      threats,
      "EXECUTABLE_DISGUISED",
      "critical",
      `Executable extension ".${finalExt}" hidden behind document-like name ".${innerExtensions.join(".")}.${finalExt}"`,
      undefined,
      { extensions: segments },
    );
  }

  private pushThreat(
    threats: Threat[],
    code: string,
    severity: Severity,
    message: string,
    filename: string | undefined,
    meta?: Record<string, unknown>,
  ) {
    threats.push({
      scanner: this.name,
      code,
      severity,
      message,
      meta: filename === undefined ? meta : { filename, ...meta },
    });
  }
}
