/**
 * Canonical byte encoding for transport-v2 signatures and MACs (design §22).
 *
 * This is the server-side twin of `src/chat/v2/canon.ts`. The Node relay and
 * the Cloudflare Worker must derive exactly the same preimage as the PWA, so
 * the layout, tags and NFC rules are duplicated rather than re-invented.
 *
 * Layout: `ASCII("pmc/v2/" + type)` ‖ `0x00` ‖ one tagged, length-prefixed
 * field per §22.3. Tags plus explicit lengths are what stop one field's tail
 * from impersonating the next field's head (§22.6).
 *
 * The tuple form is kept identical to the reference snippet in §22.7:
 * `['s', text] | ['b', bytes] | ['n', int] | ['t', bool] | ['l', items] |
 * ['r', items]`.
 */
import { concat, sha256, te } from './crypto.js'

const td = new TextDecoder('utf-8', { fatal: true })

const CANON_PREFIX = 'pmc/v2/'
const PREFIX_BYTES = te.encode(CANON_PREFIX)

const TAG_STRING = 0x01
const TAG_BYTES = 0x02
const TAG_INT = 0x03
const TAG_BOOL = 0x04
const TAG_LIST = 0x05
const TAG_RECORD = 0x06

const MAX_DEPTH = 32
const MAX_TYPE_BYTES = 64
const TYPE_RE = /^[a-z][a-z0-9-]*$/

export class CanonError extends Error {
  constructor(message) {
    super(message)
    this.name = 'CanonError'
  }
}

const assertTypeName = (type) => {
  if (typeof type !== 'string' || type.length === 0 || type.length > MAX_TYPE_BYTES || !TYPE_RE.test(type)) {
    throw new CanonError(`invalid canonical type name: ${JSON.stringify(type)}`)
  }
}

const u32 = (n) => {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) throw new CanonError('length/count must be a u32')
  return Uint8Array.of((n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255)
}

const u64 = (n) => {
  if (!Number.isSafeInteger(n) || n < 0) throw new CanonError('integer must be a non-negative safe integer')
  const out = new Uint8Array(8)
  new DataView(out.buffer).setBigUint64(0, BigInt(n))
  return out
}

const encodeField = (field) => {
  if (!Array.isArray(field) || field.length !== 2) throw new CanonError('field must be [tag, value]')
  switch (field[0]) {
    case 's': {
      if (typeof field[1] !== 'string') throw new CanonError('string field must be a string')
      const text = field[1].normalize('NFC')
      const bytes = te.encode(text)
      // TextEncoder replaces unpaired surrogates with U+FFFD, which would map a
      // malformed string onto a different string's bytes. Reject it instead.
      if (td.decode(bytes) !== text) throw new CanonError('string is not well-formed UTF-16')
      return concat(Uint8Array.of(TAG_STRING), u32(bytes.length), bytes)
    }
    case 'b':
      if (!(field[1] instanceof Uint8Array)) throw new CanonError('bytes field must be a Uint8Array')
      return concat(Uint8Array.of(TAG_BYTES), u32(field[1].length), field[1])
    case 'n':
      return concat(Uint8Array.of(TAG_INT), u64(field[1]))
    case 't':
      if (typeof field[1] !== 'boolean') throw new CanonError('bool field must be a boolean')
      return Uint8Array.of(TAG_BOOL, field[1] ? 1 : 0)
    case 'l':
    case 'r': {
      if (!Array.isArray(field[1])) throw new CanonError('list field must be an array')
      return concat(
        Uint8Array.of(field[0] === 'l' ? TAG_LIST : TAG_RECORD),
        u32(field[1].length),
        ...field[1].map(encodeField),
      )
    }
  }
  throw new CanonError('unknown field kind')
}

/** `canon(type, fields)` — field order is fixed by §22.3 and may not change. */
export function canon(type, fields) {
  assertTypeName(type)
  const parts = [te.encode(CANON_PREFIX + type), Uint8Array.of(0)]
  for (const field of fields) parts.push(encodeField(field))
  return concat(...parts)
}

class Reader {
  #pos = 0
  #bytes

  constructor(bytes) {
    this.#bytes = bytes
  }

  get remaining() {
    return this.#bytes.length - this.#pos
  }

  get eof() {
    return this.remaining === 0
  }

  u8() {
    if (this.remaining < 1) throw new CanonError('truncated field')
    const value = this.#bytes[this.#pos]
    this.#pos += 1
    return value
  }

  take(length) {
    if (!Number.isInteger(length) || length < 0 || length > this.remaining) {
      throw new CanonError('field length exceeds the input')
    }
    const out = this.#bytes.slice(this.#pos, this.#pos + length)
    this.#pos += length
    return out
  }

  u32() {
    const b = this.take(4)
    return ((b[0] << 24) >>> 0) + (b[1] << 16) + (b[2] << 8) + b[3]
  }

  u64() {
    const b = this.take(8)
    const value = new DataView(b.buffer, b.byteOffset, 8).getBigUint64(0)
    if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw new CanonError('integer exceeds the safe range')
    return Number(value)
  }
}

const decodeItems = (reader, depth) => {
  const count = reader.u32()
  if (count > reader.remaining) throw new CanonError('list count exceeds the input')
  const items = []
  for (let i = 0; i < count; i += 1) items.push(decodeField(reader, depth + 1))
  return items
}

const decodeField = (reader, depth) => {
  if (depth > MAX_DEPTH) throw new CanonError('field nesting is too deep')
  const tag = reader.u8()
  switch (tag) {
    case TAG_STRING: {
      const raw = reader.take(reader.u32())
      let text
      try {
        text = td.decode(raw)
      } catch {
        throw new CanonError('string is not valid UTF-8')
      }
      if (text.normalize('NFC') !== text) throw new CanonError('string is not NFC')
      return ['s', text]
    }
    case TAG_BYTES:
      return ['b', reader.take(reader.u32())]
    case TAG_INT:
      return ['n', reader.u64()]
    case TAG_BOOL: {
      const value = reader.u8()
      if (value > 1) throw new CanonError('boolean must be 0x00 or 0x01')
      return ['t', value === 1]
    }
    case TAG_LIST:
      return ['l', decodeItems(reader, depth)]
    case TAG_RECORD:
      return ['r', decodeItems(reader, depth)]
    default:
      throw new CanonError(`unknown field tag 0x${tag.toString(16)}`)
  }
}

/** Strict inverse of `canon`; throws `CanonError` on malformed input. */
export function decodeCanon(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new CanonError('expected a byte array')
  if (bytes.length < PREFIX_BYTES.length + 1) throw new CanonError('truncated canonical header')
  for (let i = 0; i < PREFIX_BYTES.length; i += 1) {
    if (bytes[i] !== PREFIX_BYTES[i]) throw new CanonError('bad domain prefix')
  }
  let end = PREFIX_BYTES.length
  while (end < bytes.length && bytes[end] !== 0) end += 1
  if (end === bytes.length) throw new CanonError('unterminated canonical type name')
  if (end - PREFIX_BYTES.length > MAX_TYPE_BYTES) throw new CanonError('canonical type name is too long')
  const type = String.fromCharCode(...bytes.slice(PREFIX_BYTES.length, end))
  assertTypeName(type)

  const reader = new Reader(bytes.subarray(end + 1))
  const fields = []
  while (!reader.eof) fields.push(decodeField(reader, 0))
  return { type, fields }
}

/** sha256 as bytes, re-exported so callers do not import two modules. */
export const sha256Bytes = (text) => sha256(te.encode(text))
