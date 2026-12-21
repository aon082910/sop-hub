// Optional part (2.1): authenticator secrets at rest (S-2FA-2, S-2FA-9). Port of go/signin/seal.go.
//
// index.js does not export it: an app with a second step imports './lib/aon-signin/seal.js'. node:crypto only.

import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { closeSync, fsyncSync, mkdirSync, openSync, readFileSync, unlinkSync, writeSync } from 'node:fs';
import { dirname, join } from 'node:path';

/**
 * The key file's name in a new app. An app that already has a key file under another name keeps that name:
 * a renamed or new key cannot open the secrets sealed with the old one.
 */
export const KEY_FILE_NAME = 'signin.key';
/** Length of the key and of the key file in bytes (AES-256). */
export const KEY_BYTES = 32;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;

/**
 * Where the key file is: setting (the app's own setting for another path) if it is not empty, else name in
 * dataDir. An app with an older key file passes that file's name.
 * @param {string | null | undefined} setting
 * @param {string} dataDir
 * @param {string} [name]
 */
export function keyPath(setting, dataDir, name = KEY_FILE_NAME) {
  return String(setting ?? '').trim() || join(dataDir, name || KEY_FILE_NAME);
}

/** @param {unknown} e @param {string} code */
const isCode = (e, code) => /** @type {any} */ (e)?.code === code;

/** @param {string} path */
function readKey(path) {
  // Another process may have made the file and not written it yet: give it a moment.
  for (let i = 0; ; i++) {
    const key = readFileSync(path);
    if (key.length === KEY_BYTES) return key;
    if (key.length > KEY_BYTES || i >= 20) throw new Error(`aon-signin: ${path} is not a ${KEY_BYTES}-byte key file`);
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50);
  }
}

/** @param {string} path @returns {[Buffer, boolean]} */
function readOrMakeKey(path) {
  try {
    return [readKey(path), false];
  } catch (e) {
    if (!isCode(e, 'ENOENT')) throw e;
  }
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const key = randomBytes(KEY_BYTES);
  let fd;
  try {
    fd = openSync(path, 'wx', 0o600);
  } catch (e) {
    if (isCode(e, 'EEXIST')) return [readKey(path), false]; // another process made it meanwhile
    throw e;
  }
  try {
    if (writeSync(fd, key) !== KEY_BYTES) throw new Error(`aon-signin: could not write ${path}`);
    fsyncSync(fd);
  } catch (e) {
    closeSync(fd);
    unlinkSync(path);
    throw e;
  }
  closeSync(fd);
  return [key, true];
}

/** Seals short texts with AES-256-GCM. */
export class Sealer {
  /** @type {Buffer} */
  #key;

  /**
   * Whether fromFile made a new key file. Log it ("back it up with the data"); if the app already has sealed
   * secrets, the old key file is missing and they cannot be opened.
   */
  created = false;

  /** @param {Uint8Array} key 32 bytes the app already holds. Most apps use Sealer.fromFile. */
  constructor(key) {
    if (!(key instanceof Uint8Array) || key.length !== KEY_BYTES) throw new TypeError(`aon-signin: the key must be ${KEY_BYTES} bytes`);
    this.#key = Buffer.from(key);
  }

  /**
   * Reads the key file, or makes it with a random key (exclusive create, mode 0600) if it does not exist.
   * Call it when the server starts, never in a command such as reset-password: a command run as root would
   * leave a key file the server cannot read. A file that is not 32 bytes throws and is never replaced.
   * @param {string} path
   */
  static fromFile(path) {
    const [key, created] = readOrMakeKey(path);
    const s = new Sealer(key);
    s.created = created;
    return s;
  }

  /**
   * Encrypts text for one account: standard base64 of nonce, ciphertext and tag. account is the associated
   * data: use "user:" plus the account's id, which never changes (an app that already seals with another
   * value keeps it). A sealed text copied to another account does not open.
   * @param {string} text
   * @param {string} account
   * @returns {string}
   */
  seal(text, account) {
    return this._seal(randomBytes(NONCE_BYTES), text, account);
  }

  /** For the shared cases only: never pass your own nonce. @param {Uint8Array} nonce @param {string} text @param {string} account */
  _seal(nonce, text, account) {
    if (typeof text !== 'string' || typeof account !== 'string' || account === '') throw new TypeError('aon-signin: seal needs a text and an account');
    const c = createCipheriv('aes-256-gcm', this.#key, nonce, { authTagLength: TAG_BYTES });
    c.setAAD(Buffer.from(account, 'utf8'));
    return Buffer.concat([nonce, c.update(text, 'utf8'), c.final(), c.getAuthTag()]).toString('base64');
  }

  /**
   * The text seal was given, or null: another key, another account or a changed value. An empty account opens
   * texts an app sealed before 2.1 without associated data. Remove an app's own prefix ("gcm1:") first.
   * @param {string | null | undefined} sealed
   * @param {string} account
   * @returns {string | null}
   */
  open(sealed, account) {
    // Buffer.from skips what is not base64, so check the form first.
    if (typeof sealed !== 'string' || sealed.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(sealed) || sealed.endsWith('\n')) return null;
    const raw = Buffer.from(sealed, 'base64');
    if (raw.length < NONCE_BYTES + TAG_BYTES) return null;
    try {
      const d = createDecipheriv('aes-256-gcm', this.#key, raw.subarray(0, NONCE_BYTES), { authTagLength: TAG_BYTES });
      d.setAAD(Buffer.from(String(account ?? ''), 'utf8'));
      d.setAuthTag(raw.subarray(-TAG_BYTES));
      const text = Buffer.concat([d.update(raw.subarray(NONCE_BYTES, -TAG_BYTES)), d.final()]);
      return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(text);
    } catch {
      return null;
    }
  }
}
