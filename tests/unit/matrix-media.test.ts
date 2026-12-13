import { describe, expect, test } from "bun:test"
import crypto from "crypto"
import {
  attachmentCaption,
  buildMatrixAttachmentFilename,
  decryptMatrixFile,
  encryptMatrixFile,
  extractMatrixAttachments,
  formatAttachmentPrompt,
  mimeTypeForFilename,
  sanitizeMatrixAttachmentName,
  type MatrixEncryptedFile,
} from "../../connectors/matrix-media"

function encryptedFile(plaintext: Buffer, url = "mxc://example.org/ciphertext"): MatrixEncryptedFile {
  const key = crypto.randomBytes(32)
  const iv = crypto.randomBytes(16)
  const cipher = crypto.createCipheriv("aes-256-ctr", key, iv)
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()])
  return {
    url,
    key: {
      kty: "oct",
      key_ops: ["encrypt", "decrypt"],
      alg: "A256CTR",
      k: key.toString("base64url"),
      ext: true,
    },
    iv: iv.toString("base64").replace(/=+$/, ""),
    hashes: {
      sha256: crypto.createHash("sha256").update(plaintext).digest("base64").replace(/=+$/, ""),
    },
    v: "v2",
    // ciphertext is returned separately from this descriptor in the tests
    // below; keeping it out of the type avoids polluting the Matrix shape.
    ...( { __ciphertext: ciphertext } as any ),
  }
}

describe("Matrix attachment extraction", () => {
  test("extracts an unencrypted image", () => {
    const attachments = extractMatrixAttachments({
      event_id: "$event",
      content: {
        msgtype: "m.image",
        body: "photo.jpg",
        filename: "photo.jpg",
        url: "mxc://example.org/media",
        info: { mimetype: "image/png", size: 1234 },
      },
    })

    expect(attachments).toEqual([
      {
        kind: "image",
        mxcUrl: "mxc://example.org/media",
        encrypted: undefined,
        fileName: "photo.jpg",
        mimeType: "image/png",
        size: 1234,
        caption: "photo.jpg",
      },
    ])
  })

  test("keeps a caption separate from the filename", () => {
    const [attachment] = extractMatrixAttachments({
      content: {
        msgtype: "m.file",
        body: "please review this",
        filename: "report.pdf",
        url: "mxc://example.org/report",
        info: { mimetype: "application/pdf", size: 42 },
      },
    })

    expect(attachment.fileName).toBe("report.pdf")
    expect(attachment.caption).toBe("please review this")
    expect(attachment.kind).toBe("file")
  })

  test("extracts encrypted media and prefers the encrypted URL", () => {
    const file = encryptedFile(Buffer.from("hello"))
    const [attachment] = extractMatrixAttachments({
      content: {
        msgtype: "m.video",
        body: "clip.mp4",
        file,
        info: { mimetype: "video/mp4", size: 5 },
      },
    })

    expect(attachment.encrypted).toBe(file)
    expect(attachment.mxcUrl).toBe("mxc://example.org/ciphertext")
    expect(attachment.kind).toBe("video")
  })

  test("ignores text, reactions and non-mxc URLs", () => {
    expect(extractMatrixAttachments({ content: { msgtype: "m.text", body: "hi" } })).toEqual([])
    expect(extractMatrixAttachments({ content: { msgtype: "m.image", body: "x", url: "https://example.org/x" } })).toEqual([])
    expect(extractMatrixAttachments(null)).toEqual([])
  })

  test("returns the first caption", () => {
    const [attachment] = extractMatrixAttachments({
      content: { msgtype: "m.file", body: "look here", filename: "a.txt", url: "mxc://example.org/a" },
    })
    expect(attachmentCaption([attachment])).toBe("look here")
  })
})

describe("Matrix encrypted media", () => {
  test("decrypts AES-256-CTR media and verifies SHA-256", () => {
    const plaintext = Buffer.from("Matrix attachment round-trip \u{1F512}")
    const file = encryptedFile(plaintext)
    const ciphertext = (file as any).__ciphertext as Buffer

    expect(decryptMatrixFile(ciphertext, file).equals(plaintext)).toBe(true)
  })

  test("rejects a tampered ciphertext", () => {
    const plaintext = Buffer.from("sensitive data")
    const file = encryptedFile(plaintext)
    const ciphertext = (file as any).__ciphertext as Buffer
    ciphertext[0] ^= 0xff

    expect(() => decryptMatrixFile(ciphertext, file)).toThrow(/integrity/i)
  })

  test("rejects an invalid key length", () => {
    const file = encryptedFile(Buffer.from("x"))
    file.key.k = Buffer.from("short").toString("base64url")

    expect(() => decryptMatrixFile(Buffer.from("x"), file)).toThrow(/key length/i)
  })
})

describe("Matrix attachment filenames", () => {
  test("strips directory traversal and unsafe characters", () => {
    expect(sanitizeMatrixAttachmentName("../../etc/passwd", "file", "text/plain")).toBe("passwd.txt")
    expect(sanitizeMatrixAttachmentName("my report (final).pdf", "file", "application/pdf")).toBe(
      "my_report__final_.pdf"
    )
  })

  test("adds an extension derived from the MIME type", () => {
    expect(sanitizeMatrixAttachmentName("screenshot", "image", "image/png")).toBe("screenshot.png")
  })

  test("builds unique names while preserving the extension", () => {
    const name = buildMatrixAttachmentFilename({
      kind: "file",
      mxcUrl: "mxc://example.org/x",
      fileName: "notes.txt",
      mimeType: "text/plain",
      caption: "",
    })

    expect(name).toMatch(/^\d+-[a-z0-9]{6}-notes\.txt$/)
  })

  test("resolves common MIME types for outgoing files", () => {
    expect(mimeTypeForFilename("report.pdf")).toBe("application/pdf")
    expect(mimeTypeForFilename("photo.JPEG")).toBe("image/jpeg")
    expect(mimeTypeForFilename("archive.unknown")).toBe("application/octet-stream")
    expect(mimeTypeForFilename("README")).toBe("application/octet-stream")
  })

  test("formats a prompt header the agent can read", () => {
    expect(
      formatAttachmentPrompt([
        {
          localPath: "/tmp/session/uploads/a.png",
          mimeType: "image/png",
          size: 10,
          kind: "image",
          fileName: "a.png",
        },
      ])
    ).toBe('[Attached file: /tmp/session/uploads/a.png (image/png, 10 bytes, image, filename="a.png")]')
  })
})

describe("Matrix outgoing media encryption", () => {
  test("round-trips plaintext through encryptMatrixFile and decryptMatrixFile", () => {
    const plaintext = Buffer.from("%PDF-1.7\nhello encrypted matrix media\n")
    const payload = encryptMatrixFile(plaintext)

    expect(payload.ciphertext.equals(plaintext)).toBe(false)
    expect(payload.ciphertext.length).toBe(plaintext.length)
    expect(decryptMatrixFile(payload.ciphertext, payload.file).equals(plaintext)).toBe(true)
  })

  test("builds a v2 A256CTR descriptor with a SHA-256 of the plaintext", () => {
    const plaintext = Buffer.from("image-bytes")
    const { file } = encryptMatrixFile(plaintext)

    expect(file.v).toBe("v2")
    expect(file.key.alg).toBe("A256CTR")
    expect(file.key.kty).toBe("oct")
    expect(file.key.k).not.toContain("=")
    expect(Buffer.from(file.iv, "base64").length).toBe(16)

    const expected = crypto
      .createHash("sha256")
      .update(plaintext)
      .digest("base64")
      .replace(/=+$/, "")
    expect(file.hashes?.sha256).toBe(expected)
  })

  test("rejects ciphertext that was modified after upload", () => {
    const payload = encryptMatrixFile(Buffer.from("original contents"))
    payload.ciphertext[0] ^= 0xff

    expect(() => decryptMatrixFile(payload.ciphertext, payload.file)).toThrow(
      "integrity check failed"
    )
  })
})
