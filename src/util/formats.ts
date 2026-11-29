/**
 * Binary formats with a reliable file signature that `file-type` detects.
 * If a file claims one of these but no signature is found, its content is
 * not what it says it is (e.g. a PHP script named `avatar.jpg`).
 *
 * Deliberately curated: formats that are text-based (csv, svg, xml...) or
 * whose extension collides with text files (e.g. `.ts` is both MPEG-TS video
 * and TypeScript) are left out, because "no signature" is normal for them.
 */
const SIGNATURE_FORMATS: Readonly<Record<string, string>> = {
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  jpe: "image/jpeg",
  jfif: "image/jpeg",
  png: "image/png",
  gif: "image/gif",
  webp: "image/webp",
  bmp: "image/bmp",
  tif: "image/tiff",
  tiff: "image/tiff",
  ico: "image/x-icon",
  heic: "image/heic",
  heif: "image/heif",
  avif: "image/avif",
  psd: "image/vnd.adobe.photoshop",
  pdf: "application/pdf",
  zip: "application/zip",
  "7z": "application/x-7z-compressed",
  rar: "application/x-rar-compressed",
  gz: "application/gzip",
  tgz: "application/gzip",
  docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  pptx: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
  odt: "application/vnd.oasis.opendocument.text",
  ods: "application/vnd.oasis.opendocument.spreadsheet",
  odp: "application/vnd.oasis.opendocument.presentation",
  epub: "application/epub+zip",
  doc: "application/msword",
  ppt: "application/vnd.ms-powerpoint",
  // `xls` is listed for extensions only — see SIGNATURE_MIMES below.
  xls: "application/vnd.ms-excel",
  mp3: "audio/mpeg",
  m4a: "audio/x-m4a",
  wav: "audio/wav",
  flac: "audio/flac",
  ogg: "audio/ogg",
  mp4: "video/mp4",
  m4v: "video/x-m4v",
  mov: "video/quicktime",
  webm: "video/webm",
  mkv: "video/matroska",
  avi: "video/vnd.avi",
};

/**
 * Declared MIME types that imply a signature. Only used when the file has no
 * extension. `application/vnd.ms-excel` is excluded: Windows declares it for
 * plain-text `.csv` files.
 */
const SIGNATURE_MIMES = new Set(
  Object.values(SIGNATURE_FORMATS).filter((mime) => mime !== "application/vnd.ms-excel"),
);

export const extensionImpliesSignature = (extension: string): boolean =>
  Object.hasOwn(SIGNATURE_FORMATS, extension);

export const mimeImpliesSignature = (canonicalMime: string): boolean =>
  SIGNATURE_MIMES.has(canonicalMime);

/**
 * Families whose members are routinely mislabelled as each other without any
 * security impact: a PNG saved as `.jpg`, an `.mp4` that is really QuickTime.
 * A mismatch inside one of these families is reported at lower severity.
 */
type BenignFamily = "image" | "media";

const IMAGE_EXTENSIONS = new Set([
  "jpg",
  "jpeg",
  "jpe",
  "jfif",
  "png",
  "gif",
  "webp",
  "bmp",
  "tif",
  "tiff",
  "ico",
  "heic",
  "heif",
  "avif",
  "svg",
]);

const MEDIA_EXTENSIONS = new Set([
  "mp3",
  "m4a",
  "wav",
  "flac",
  "ogg",
  "oga",
  "opus",
  "aac",
  "mp4",
  "m4v",
  "mov",
  "webm",
  "mkv",
  "avi",
  "mpg",
  "mpeg",
  "3gp",
]);

export const familyOfExtension = (extension: string): BenignFamily | undefined => {
  if (IMAGE_EXTENSIONS.has(extension)) return "image";
  if (MEDIA_EXTENSIONS.has(extension)) return "media";
  return undefined;
};

export const familyOfMime = (canonicalMime: string): BenignFamily | undefined => {
  if (canonicalMime.startsWith("image/")) return "image";
  if (canonicalMime.startsWith("audio/") || canonicalMime.startsWith("video/")) return "media";
  return undefined;
};
