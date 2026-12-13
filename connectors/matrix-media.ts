/**
 * Matrix media helpers (pure, SDK-free)
 *
 * Extracted from the Matrix connector so attachment parsing, filename
 * sanitisation and encrypted-media decryption can be unit tested without a
 * homeserver or the native crypto bindings.
 */

import crypto from "crypto"
import path from "path"

export type MatrixAttachmentKind = "image" | "file" | "audio" | "video"

/** The `file` object Matrix puts on encrypted media events. */
export interface MatrixEncryptedFile {
  url: string
  key: {
    kty?: string
    key_ops?: string[]
    alg?: string
    k: string
    ext?: boolean
  }
  iv: string
  hashes?: {
    sha256?: string
  }
  v?: string
}

/** A user-sent attachment, before it is downloaded to disk. */
export interface MatrixAttachment {
  kind: MatrixAttachmentKind
  /** mxc:// URL of the (possibly encrypted) ciphertext. */
  mxcUrl: string
  /** Present when the media is encrypted (Matrix E2EE rooms). */
  encrypted?: MatrixEncryptedFile
  fileName: string
  mimeType: string
  size?: number
  /** Caption supplied with the file, when the client sends one. */
  caption: string
}

const KIND_BY_MSGTYPE: Record<string, MatrixAttachmentKind> = {
  "m.image": "image",
  "m.file": "file",
  "m.audio": "audio",
  "m.video": "video",
}

const DEFAULT_MIME: Record<MatrixAttachmentKind, string> = {
  image: "image/jpeg",
  file: "application/octet-stream",
  audio: "audio/ogg",
  video: "video/mp4",
}

const DEFAULT_EXT: Record<MatrixAttachmentKind, string> = {
  image: "jpg",
  file: "bin",
  audio: "ogg",
  video: "mp4",
}

const EXT_BY_MIME: Record<string, string> = {
  "image/jpeg": "jpg",
  "image/png": "png",
  "image/gif": "gif",
  "image/webp": "webp",
  "image/heic": "heic",
  "application/pdf": "pdf",
  "application/zip": "zip",
  "application/json": "json",
  "text/plain": "txt",
  "text/markdown": "md",
  "audio/mpeg": "mp3",
  "audio/ogg": "ogg",
  "audio/wav": "wav",
  "video/mp4": "mp4",
  "video/webm": "webm",
}

const MIME_BY_EXT: Record<string, string> = {
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  png: "image/png",
  gif: "image/gif",
  webp: "image/webp",
  heic: "image/heic",
  pdf: "application/pdf",
  zip: "application/zip",
  json: "application/json",
  txt: "text/plain",
  md: "text/markdown",
  csv: "text/csv",
  mp3: "audio/mpeg",
  ogg: "audio/ogg",
  wav: "audio/wav",
  mp4: "video/mp4",
  webm: "video/webm",
}

function isEncryptedFile(value: unknown): value is MatrixEncryptedFile {
  if (!value || typeof value !== "object") return false
  const file = value as Partial<MatrixEncryptedFile>
  return (
    typeof file.url === "string" &&
    file.url.startsWith("mxc://") &&
    !!file.key &&
    typeof file.key.k === "string" &&
    file.key.k.length > 0 &&
    typeof file.iv === "string" &&
    file.iv.length > 0
  )
}

/**
 * Extract the attachment carried by a Matrix `m.room.message` event.
 *
 * Matrix sends exactly one file per message event. Returns an empty array for
 * text messages, unsupported message types, or events without a usable URL.
 *
 * `body` is the caption when the client supports captions; otherwise it is
 * the filename. Both are useful, so the original body is kept as the caption
 * and `filename` (when present) wins for the on-disk name.
 */
export function extractMatrixAttachments(event: any): MatrixAttachment[] {
  const content = event?.content ?? event
  if (!content || typeof content !== "object") return []

  const kind = KIND_BY_MSGTYPE[content.msgtype]
  if (!kind) return []

  const encrypted = isEncryptedFile(content.file) ? content.file : undefined
  const rawUrl = encrypted?.url ?? content.url
  if (typeof rawUrl !== "string" || !rawUrl.startsWith("mxc://")) return []

  const body = typeof content.body === "string" ? content.body.trim() : ""
  const explicitName = typeof content.filename === "string" ? content.filename.trim() : ""
  const caption = body
  const fileName =
    explicitName ||
    body ||
    `${kind}.${DEFAULT_EXT[kind]}`

  const info = content.info && typeof content.info === "object" ? content.info : {}
  const mimeType =
    typeof info.mimetype === "string" && info.mimetype.trim()
      ? info.mimetype.trim()
      : DEFAULT_MIME[kind]
  const size =
    typeof info.size === "number" && Number.isFinite(info.size) && info.size >= 0
      ? info.size
      : undefined

  return [
    {
      kind,
      mxcUrl: rawUrl,
      encrypted,
      fileName,
      mimeType,
      size,
      caption,
    },
  ]
}

function decodeBase64(value: string, encoding: "base64" | "base64url"): Buffer {
  const normalised = value.replace(/-/g, "+").replace(/_/g, "/")
  return Buffer.from(normalised, encoding === "base64url" ? "base64" : encoding)
}

/**
 * Decrypt Matrix encrypted media (AES-256-CTR) and verify its SHA-256 hash
 * when one is supplied.
 *
 * The key is base64url-encoded; the IV and hash are standard base64. Matrix
 * omits padding, so both padded and unpadded inputs are accepted.
 */
export function decryptMatrixFile(data: Buffer, file: MatrixEncryptedFile): Buffer {
  if (!file || typeof file !== "object") throw new Error("Missing encrypted file metadata")
  if (!file.key || typeof file.key.k !== "string" || !file.key.k) {
    throw new Error("Encrypted file is missing its key")
  }
  if (typeof file.iv !== "string" || !file.iv) {
    throw new Error("Encrypted file is missing its IV")
  }

  const key = decodeBase64(file.key.k, "base64url")
  const iv = decodeBase64(file.iv, "base64")
  if (key.length !== 32) throw new Error(`Invalid encrypted file key length: ${key.length}`)
  if (iv.length !== 16) throw new Error(`Invalid encrypted file IV length: ${iv.length}`)

  const decipher = crypto.createDecipheriv("aes-256-ctr", key, iv)
  const plaintext = Buffer.concat([decipher.update(data), decipher.final()])

  const expected = file.hashes?.sha256
  if (expected) {
    const actual = crypto.createHash("sha256").update(plaintext).digest("base64")
    if (!safeEqualBase64(actual, expected)) {
      throw new Error("Encrypted file integrity check failed (SHA-256 mismatch)")
    }
  }

  return plaintext
}

/** The payload produced when encrypting outgoing Matrix media. */
export interface MatrixEncryptedPayload {
  /** AES-256-CTR ciphertext to upload to the media repository. */
  ciphertext: Buffer
  /** Matrix `file` descriptor; set `file.url` after uploading. */
  file: MatrixEncryptedFile
}

/**
 * Encrypt outgoing media for an encrypted Matrix room.
 *
 * Matrix uses AES-256-CTR with a random 256-bit key and 128-bit IV, then
 * stores the SHA-256 of the plaintext in the event content.
 */
export function encryptMatrixFile(plaintext: Buffer): MatrixEncryptedPayload {
  const key = crypto.randomBytes(32)
  const iv = crypto.randomBytes(16)
  const cipher = crypto.createCipheriv("aes-256-ctr", key, iv)
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()])

  return {
    ciphertext,
    file: {
      url: "",
      key: {
        kty: "oct",
        key_ops: ["encrypt", "decrypt"],
        alg: "A256CTR",
        k: key.toString("base64url"),
        ext: true,
      },
      iv: iv.toString("base64").replace(/=+$/, ""),
      hashes: {
        sha256: crypto
          .createHash("sha256")
          .update(plaintext)
          .digest("base64")
          .replace(/=+$/, ""),
      },
      v: "v2",
    },
  }
}

function safeEqualBase64(a: string, b: string): boolean {
  const left = a.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "")
  const right = b.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "")
  if (left.length !== right.length) return false
  return crypto.timingSafeEqual(Buffer.from(left), Buffer.from(right))
}

/** Keep only a safe basename and a sane extension. */
export function sanitizeMatrixAttachmentName(
  original: string,
  kind: MatrixAttachmentKind,
  mimeType: string
): string {
  const base = path
    .basename(String(original || "").replace(/\\/g, "/"))
    .replace(/[\u0000-\u001f\u007f]/g, "")
    .replace(/[^a-zA-Z0-9._-]/g, "_")
    .replace(/\.{2,}/g, "_")
    .replace(/^\.+/, "_")
    .slice(0, 80)

  const requestedExt = base.includes(".") ? base.split(".").pop() : ""
  const ext = (requestedExt || EXT_BY_MIME[mimeType] || DEFAULT_EXT[kind])
    .toLowerCase()
    .replace(/[^a-z0-9]/g, "")
    .slice(0, 12) || DEFAULT_EXT[kind]

  const stem = (base.replace(/\.[^.]+$/, "") || kind).slice(0, 70) || kind
  return `${stem}.${ext}`
}

/** Prefix with a timestamp + random suffix so concurrent uploads never clash. */
export function buildMatrixAttachmentFilename(attachment: MatrixAttachment): string {
  const safe = sanitizeMatrixAttachmentName(
    attachment.fileName,
    attachment.kind,
    attachment.mimeType
  )
  const stem = safe.replace(/\.[^.]+$/, "")
  const ext = safe.split(".").pop() || DEFAULT_EXT[attachment.kind]
  const unique = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`
  return `${unique}-${stem}.${ext}`
}

/** Header lines prepended to the user's prompt so the agent can read the files. */
export function formatAttachmentPrompt(
  files: Array<{ localPath: string; mimeType: string; size: number; kind: string; fileName: string }>
): string {
  return files
    .map(
      (file) =>
        `[Attached file: ${file.localPath} (${file.mimeType}, ${file.size} bytes, ${file.kind}, filename="${file.fileName}")]`
    )
    .join("\n")
}

/** Return the caption of the first attachment, if the client supplied one. */
export function attachmentCaption(attachments: MatrixAttachment[]): string {
  return attachments[0]?.caption?.trim() || ""
}

/** Best-effort MIME type for outgoing files (images/documents). */
export function mimeTypeForFilename(fileName: string): string {
  const ext = fileName.includes(".") ? fileName.split(".").pop()!.toLowerCase() : ""
  return MIME_BY_EXT[ext] || "application/octet-stream"
}
