import type { MimeConfig, Scanner, ScannerContext, Severity, Threat } from "../types";
import {
  CFB_EXT,
  LEGACY_OFFICE_EXTENSIONS,
  canonicalMime,
  isGenericMime,
  mimeSatisfies,
} from "../util/mime";
import {
  containsPhpTag,
  isExpectedActiveContent,
  sniffActiveContent,
  svgHasActiveContent,
} from "../util/active-content";
import {
  extensionImpliesSignature,
  familyOfExtension,
  familyOfMime,
  mimeImpliesSignature,
} from "../util/formats";
import { inferTextMime } from "../util/text-type";

/** PDF readers accept the `%PDF-` header anywhere in the first 1024 bytes. */
const PDF_HEADER_WINDOW = 1024;

const EXTENSION_ALIASES = [
  new Set(["jpg", "jpeg", "jpe", "jfif"]),
  new Set(["tif", "tiff"]),
  new Set(["heic", "heif"]),
  new Set(["mid", "midi"]),
  new Set(["gz", "tgz"]),
];

const extensionsMatch = (extension: string, detectedExt: string): boolean =>
  extension === detectedExt ||
  EXTENSION_ALIASES.some((aliases) => aliases.has(extension) && aliases.has(detectedExt)) ||
  (detectedExt === CFB_EXT && LEGACY_OFFICE_EXTENSIONS.has(extension));

/**
 * Signature detection recognises these text formats only by their `<?xml`
 * prolog. Their content still gets the text checks (disguised markup, SVG script).
 */
const TEXTUAL_DETECTED_MIMES = new Set(["application/xml", "image/svg+xml"]);

const ACTIVE_CONTENT_LABELS = {
  html: "HTML",
  svg: "SVG markup",
  php: "PHP code",
  script: "an executable script",
} as const;

/**
 * Some PDF producers emit bytes before the header, so signature detection
 * misses them even though every PDF reader opens them.
 */
const hasLatePdfHeader = (ctx: ScannerContext, buffer: Buffer): boolean =>
  (ctx.extension === "pdf" ||
    (ctx.extension === undefined &&
      ctx.declaredMime !== undefined &&
      canonicalMime(ctx.declaredMime) === "application/pdf")) &&
  buffer.subarray(0, PDF_HEADER_WINDOW + 5).includes("%PDF-");

export class MimeScanner implements Scanner {
  readonly name = "mime";

  constructor(private readonly config: MimeConfig = {}) {}

  appliesTo(ctx: ScannerContext) {
    if (this.config.allowList?.length || this.config.denyList?.length) return true;
    if (ctx.extension || ctx.declaredMime) return true;
    return false;
  }

  async scan(ctx: ScannerContext) {
    const threats: Threat[] = [];

    this.checkDenyList(ctx, threats);
    await this.checkAllowList(ctx, threats);
    this.checkExtensionMismatch(ctx, threats);
    this.checkDeclaredMimeMismatch(ctx, threats);
    await this.checkContent(ctx, threats);

    return threats;
  }

  /**
   * A file that lies about its type is high severity. The exception is a
   * mismatch inside a family of formats that are routinely mislabelled with
   * no security impact (a PNG saved as `.jpg`), which stays medium.
   */
  private mismatchSeverity(
    claimedFamily: string | undefined,
    detectedFamily: string | undefined,
  ): Severity {
    if (this.config.strict) return "critical";
    return claimedFamily !== undefined && claimedFamily === detectedFamily ? "medium" : "high";
  }

  private checkDenyList(ctx: ScannerContext, threats: Threat[]) {
    const { detectedMime } = ctx;
    if (!detectedMime) return;

    const denied = this.config.denyList?.some(
      (m) => canonicalMime(m) === canonicalMime(detectedMime),
    );
    if (!denied) return;

    this.pushThreat(
      threats,
      "MIME_DENIED",
      "high",
      `Detected MIME type ${detectedMime} is denied`,
      ctx,
    );
  }

  private async checkAllowList(ctx: ScannerContext, threats: Threat[]) {
    const { allowList } = this.config;
    if (!allowList?.length) return;

    // Text formats (CSV, TXT, JSON...) have no signature; fall back to
    // verifying the bytes are genuine text matching the filename extension.
    const effectiveMime = ctx.detectedMime ?? inferTextMime(await ctx.read(), ctx.extension);
    const allowed =
      effectiveMime !== undefined && allowList.some((m) => mimeSatisfies(m, effectiveMime));

    if (allowed) return;

    this.pushThreat(
      threats,
      "MIME_NOT_ALLOWED",
      "high",
      effectiveMime === undefined
        ? "File type could not be detected and is not on the allow list"
        : `Detected MIME type ${effectiveMime} is not on the allow list`,
      ctx,
    );
  }

  private checkExtensionMismatch(ctx: ScannerContext, threats: Threat[]) {
    const { extension, detectedExt } = ctx;
    if (!extension || !detectedExt || extensionsMatch(extension, detectedExt)) return;

    this.pushThreat(
      threats,
      "EXTENSION_MISMATCH",
      this.mismatchSeverity(
        familyOfExtension(extension),
        ctx.detectedMime === undefined ? undefined : familyOfMime(canonicalMime(ctx.detectedMime)),
      ),
      `Filename extension ".${extension}" does not match detected type ".${detectedExt}"`,
      ctx,
    );
  }

  private checkDeclaredMimeMismatch(ctx: ScannerContext, threats: Threat[]) {
    const { declaredMime, detectedMime } = ctx;
    if (!declaredMime || !detectedMime) return;
    if (isGenericMime(declaredMime) || mimeSatisfies(declaredMime, detectedMime)) return;

    this.pushThreat(
      threats,
      "DECLARED_MIME_MISMATCH",
      this.mismatchSeverity(
        familyOfMime(canonicalMime(declaredMime)),
        familyOfMime(canonicalMime(detectedMime)),
      ),
      `Declared MIME type ${declaredMime} does not match detected type ${detectedMime}`,
      ctx,
    );
  }

  /**
   * Inspect the bytes themselves for the classic disguised-upload payloads:
   * content with no signature claiming to be a binary format, HTML/SVG/PHP/
   * scripts under another name, PHP hidden in a real image, and SVG script.
   */
  private async checkContent(ctx: ScannerContext, threats: Threat[]) {
    const detected = ctx.detectedMime === undefined ? undefined : canonicalMime(ctx.detectedMime);

    if (detected !== undefined && !TEXTUAL_DETECTED_MIMES.has(detected)) {
      if (familyOfMime(detected) === "image" && containsPhpTag(await ctx.read())) {
        this.pushThreat(threats, "EMBEDDED_PHP", "high", `Image contains a PHP code tag`, ctx);
      }
      return;
    }

    const buffer = await ctx.read();
    const declared =
      ctx.declaredMime === undefined || isGenericMime(ctx.declaredMime)
        ? undefined
        : canonicalMime(ctx.declaredMime);

    if (
      detected === undefined &&
      this.claimsSignatureFormat(ctx.extension, declared) &&
      !hasLatePdfHeader(ctx, buffer)
    ) {
      const claim = ctx.extension === undefined ? declared! : `.${ctx.extension}`;
      this.pushThreat(
        threats,
        "CONTENT_NOT_RECOGNIZED",
        "high",
        `File claims to be ${claim} but its content does not match that format`,
        ctx,
      );
    }

    const kind = sniffActiveContent(buffer);
    if (kind === undefined) return;

    const hasClaim = ctx.extension !== undefined || declared !== undefined;
    if (hasClaim && !isExpectedActiveContent(kind, ctx.extension, declared)) {
      this.pushThreat(
        threats,
        "DISGUISED_ACTIVE_CONTENT",
        "high",
        `File contains ${ACTIVE_CONTENT_LABELS[kind]} but claims to be ${
          ctx.extension === undefined ? declared! : `.${ctx.extension}`
        }`,
        ctx,
        { contentKind: kind },
      );
    }

    if (kind === "svg" && svgHasActiveContent(buffer)) {
      this.pushThreat(
        threats,
        "SVG_ACTIVE_CONTENT",
        "high",
        "SVG contains script, event handlers or embedded content",
        ctx,
      );
    }
  }

  /** The extension decides when present; the declared MIME only when there is no extension. */
  private claimsSignatureFormat(extension: string | undefined, declared: string | undefined) {
    if (extension !== undefined) return extensionImpliesSignature(extension);
    return declared !== undefined && mimeImpliesSignature(declared);
  }

  private pushThreat(
    threats: Threat[],
    code: string,
    severity: Severity,
    message: string,
    ctx: ScannerContext,
    extraMeta?: Record<string, unknown>,
  ): void {
    threats.push({
      scanner: this.name,
      code,
      severity,
      message,
      meta: { ...this.buildMeta(ctx), ...extraMeta },
    });
  }

  private buildMeta(ctx: ScannerContext): Record<string, unknown> {
    return {
      claimedExtension: ctx.extension,
      detectedExt: ctx.detectedExt,
      declaredMime: ctx.declaredMime,
      detectedMime: ctx.detectedMime,
    };
  }
}
