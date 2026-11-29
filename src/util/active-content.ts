/**
 * Detection of "active" content — markup a browser renders or code a server
 * runs — in files that have no binary signature. These are the payloads of
 * the most common upload attacks: a PHP web shell or an HTML/SVG page with
 * script, uploaded under an innocent name such as `avatar.jpg`.
 */

export type ActiveContentKind = "html" | "svg" | "php" | "script";

const HEAD_BYTES = 2048;

const PHP_START = /^\s*<\?php/i;
const SVG_START = /^\s*(?:<\?xml[^>]*>\s*)?(?:(?:<!--[\s\S]*?-->|<!doctype[^>]*>)\s*)*<svg\b/i;
const HTML_START =
  /^\s*(?:<\?xml[^>]*>\s*)?(?:<!--[\s\S]*?-->\s*)*<(?:!doctype\s+html|html|head|body|script|iframe|frameset)\b/i;

/** Classify the start of a file, or `undefined` if it is not active content. */
export function sniffActiveContent(buffer: Buffer): ActiveContentKind | undefined {
  const head = decodeHead(buffer);
  if (PHP_START.test(head)) return "php";
  if (head.startsWith("#!")) return "script";
  if (SVG_START.test(head)) return "svg";
  if (HTML_START.test(head)) return "html";
  return undefined;
}

/**
 * Claims under which a given kind of active content is expected rather than
 * disguised. Whether such files should be accepted at all is a separate
 * question, answered by the metadata scanner's extension deny list.
 */
const EXPECTED_CLAIMS: Readonly<
  Record<ActiveContentKind, { extensions: ReadonlySet<string>; mimes: ReadonlySet<string> }>
> = {
  html: {
    extensions: new Set(["html", "htm", "xhtml", "shtml"]),
    mimes: new Set(["text/html", "application/xhtml+xml"]),
  },
  svg: {
    extensions: new Set(["svg", "xml"]),
    mimes: new Set(["image/svg+xml", "application/xml", "text/xml"]),
  },
  php: {
    extensions: new Set(["php", "php3", "php4", "php5", "php7", "php8", "phtml", "pht", "phps"]),
    mimes: new Set(["application/x-php", "text/x-php", "application/x-httpd-php"]),
  },
  script: {
    extensions: new Set(["sh", "bash", "zsh", "ksh", "py", "pl", "rb", "js", "mjs", "cjs"]),
    mimes: new Set([
      "application/x-sh",
      "text/x-shellscript",
      "text/x-python",
      "text/x-script.python",
      "application/x-perl",
      "text/x-perl",
      "application/x-ruby",
      "text/javascript",
      "application/javascript",
    ]),
  },
};

export function isExpectedActiveContent(
  kind: ActiveContentKind,
  extension: string | undefined,
  canonicalDeclaredMime: string | undefined,
): boolean {
  const expected = EXPECTED_CLAIMS[kind];
  return (
    (extension !== undefined && expected.extensions.has(extension)) ||
    (canonicalDeclaredMime !== undefined && expected.mimes.has(canonicalDeclaredMime))
  );
}

/**
 * Script inside an SVG runs when the image is opened directly or embedded
 * with `<object>`/`<iframe>` — stored XSS from an "image" upload.
 */
const SVG_ACTIVE =
  /<script\b|\son[a-z]+\s*=|javascript:|<foreignobject\b|<iframe\b|<embed\b|<object\b/i;

export function svgHasActiveContent(buffer: Buffer): boolean {
  return SVG_ACTIVE.test(decodeText(buffer));
}

/**
 * Whether the buffer contains a PHP opening tag anywhere. Used on images:
 * a valid JPEG/PNG with `<?php` in a metadata field is a classic web shell
 * that runs when a vulnerable server includes the "image".
 */
export function containsPhpTag(buffer: Buffer): boolean {
  for (let i = buffer.indexOf("<?"); i !== -1; i = buffer.indexOf("<?", i + 2)) {
    if (
      buffer
        .subarray(i + 2, i + 5)
        .toString("latin1")
        .toLowerCase() === "php"
    )
      return true;
  }
  return false;
}

function decodeHead(buffer: Buffer): string {
  return decodeText(buffer.subarray(0, HEAD_BYTES));
}

/** Lenient decode for pattern matching: UTF-16 by BOM, otherwise byte-per-char. */
function decodeText(buffer: Buffer): string {
  if (buffer[0] === 0xff && buffer[1] === 0xfe) return buffer.subarray(2).toString("utf16le");
  if (buffer[0] === 0xfe && buffer[1] === 0xff) {
    const body = Buffer.from(buffer.subarray(2, 2 + ((buffer.length - 2) & ~1)));
    return body.swap16().toString("utf16le");
  }
  const hasUtf8Bom = buffer[0] === 0xef && buffer[1] === 0xbb && buffer[2] === 0xbf;
  return buffer.subarray(hasUtf8Bom ? 3 : 0).toString("latin1");
}
