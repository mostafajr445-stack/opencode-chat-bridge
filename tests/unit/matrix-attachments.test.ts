import { afterAll, describe, expect, test } from "bun:test"
import crypto from "crypto"
import fs from "fs"
import os from "os"
import path from "path"
import { MatrixConnector } from "../../connectors/matrix"
import {
  decryptMatrixFile,
  type MatrixAttachment,
  type MatrixEncryptedFile,
} from "../../connectors/matrix-media"

const sessionBase = fs.mkdtempSync(path.join(os.tmpdir(), "matrix-attach-test-"))
const previousSessionBase = process.env.SESSION_BASE_DIR
process.env.SESSION_BASE_DIR = sessionBase

afterAll(() => {
  if (previousSessionBase === undefined) delete process.env.SESSION_BASE_DIR
  else process.env.SESSION_BASE_DIR = previousSessionBase
  fs.rmSync(sessionBase, { recursive: true, force: true })
})

function makeEncrypted(plaintext: Buffer): { file: MatrixEncryptedFile; ciphertext: Buffer } {
  const key = crypto.randomBytes(32)
  const iv = crypto.randomBytes(16)
  const cipher = crypto.createCipheriv("aes-256-ctr", key, iv)
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()])
  return {
    ciphertext,
    file: {
      url: "mxc://example.org/cipher",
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
    },
  }
}

function attachment(overrides: Partial<MatrixAttachment> = {}): MatrixAttachment {
  return {
    kind: "file",
    mxcUrl: "mxc://example.org/file",
    fileName: "report.pdf",
    mimeType: "application/pdf",
    caption: "please review",
    ...overrides,
  }
}

describe("Matrix attachment downloads", () => {
  test("writes an encrypted attachment into the session uploads directory", async () => {
    const plaintext = Buffer.from("%PDF-1.7 encrypted test")
    const { file, ciphertext } = makeEncrypted(plaintext)
    const connector = new MatrixConnector()

    ;(connector as any).matrix = {
      downloadContent: async (mxc: string) => {
        expect(mxc).toBe("mxc://example.org/cipher")
        return { data: ciphertext, contentType: "application/octet-stream" }
      },
    }

    const downloaded = await (connector as any).downloadAttachmentsToSession(
      "!room:example.org:$thread",
      [attachment({ mxcUrl: "mxc://example.org/cipher", encrypted: file })]
    )

    expect(downloaded).toHaveLength(1)
    expect(downloaded[0].size).toBe(plaintext.length)
    expect(downloaded[0].fileName).toMatch(/report\.pdf$/)
    expect(downloaded[0].localPath.startsWith(sessionBase)).toBe(true)
    expect(downloaded[0].localPath).toContain(`${path.sep}uploads${path.sep}`)
    expect(fs.readFileSync(downloaded[0].localPath).equals(plaintext)).toBe(true)
  })

  test("skips a file whose encrypted hash does not match", async () => {
    const plaintext = Buffer.from("tampered")
    const { file, ciphertext } = makeEncrypted(plaintext)
    ciphertext[0] ^= 0xff
    const connector = new MatrixConnector()

    ;(connector as any).matrix = {
      downloadContent: async () => ({ data: ciphertext, contentType: "application/octet-stream" }),
    }

    const downloaded = await (connector as any).downloadAttachmentsToSession(
      "!room:example.org:$thread2",
      [attachment({ mxcUrl: "mxc://example.org/cipher", encrypted: file })]
    )

    expect(downloaded).toEqual([])
  })

  test("skips files above the configured size limit before downloading", async () => {
    let called = false
    const connector = new MatrixConnector()

    ;(connector as any).matrix = {
      downloadContent: async () => {
        called = true
        return { data: Buffer.alloc(0), contentType: "application/octet-stream" }
      },
    }

    const downloaded = await (connector as any).downloadAttachmentsToSession(
      "!room:example.org:$thread3",
      [attachment({ size: 51 * 1024 * 1024 })]
    )

    expect(downloaded).toEqual([])
    expect(called).toBe(false)
  })

  test("handles a DM file event and augments the prompt with its local path", async () => {
    const connector = new MatrixConnector()
    let capturedQuery = ""

    ;(connector as any).matrix = {
      getUserId: async () => "@srv1-bot:example.org",
      getJoinedRoomMembers: async () => ["@srv1-bot:example.org", "@user:example.org"],
      downloadContent: async () => ({
        data: Buffer.from("%PDF-1.7"),
        contentType: "application/pdf",
      }),
    }
    ;(connector as any).processQuery = async (_context: unknown, query: string) => {
      capturedQuery = query
    }

    await (connector as any).handleRoomMessage("!dm:example.org", {
      event_id: "$file-event",
      sender: "@user:example.org",
      type: "m.room.message",
      content: {
        msgtype: "m.file",
        body: "report.pdf",
        filename: "report.pdf",
        url: "mxc://example.org/file",
        info: { mimetype: "application/pdf", size: 8 },
      },
    })

    expect(capturedQuery).toContain("[Attached file:")
    expect(capturedQuery).toContain("report.pdf")
    expect(capturedQuery).toContain(`${path.sep}uploads${path.sep}`)
  })
})

describe("Matrix attachment uploads", () => {
  test("uploads plaintext bytes unchanged in an unencrypted room", async () => {
    const connector = new MatrixConnector()
    const plaintext = Buffer.from("hello")
    let uploaded: Buffer | null = null

    ;(connector as any).matrix = {
      getRoomStateEvent: async () => {
        throw new Error("not encrypted")
      },
      uploadContent: async (data: Buffer) => {
        uploaded = data
        return "mxc://example.org/plain"
      },
    }

    const media = await (connector as any).uploadMedia(
      "!room:example.org",
      plaintext,
      "text/plain",
      "hello.txt"
    )

    expect(media).toEqual({ url: "mxc://example.org/plain" })
    expect(uploaded!.equals(plaintext)).toBe(true)
  })

  test("uploads AES-256-CTR ciphertext and a file descriptor in an encrypted room", async () => {
    const connector = new MatrixConnector()
    const plaintext = Buffer.from("secret report contents")
    let uploaded: Buffer | null = null
    let uploadedType = ""

    ;(connector as any).matrix = {
      getRoomStateEvent: async () => ({ algorithm: "m.megolm.v1.aes-sha2" }),
      uploadContent: async (data: Buffer, type: string) => {
        uploaded = data
        uploadedType = type
        return "mxc://example.org/ciphertext"
      },
    }

    const media = await (connector as any).uploadMedia(
      "!room:example.org",
      plaintext,
      "application/pdf",
      "report.pdf"
    )

    expect(media.url).toBeUndefined()
    expect(media.file.url).toBe("mxc://example.org/ciphertext")
    expect(media.file.key.alg).toBe("A256CTR")
    expect(uploadedType).toBe("application/octet-stream")
    expect(uploaded!.equals(plaintext)).toBe(false)
    expect(decryptMatrixFile(uploaded!, media.file).equals(plaintext)).toBe(true)
  })
})
