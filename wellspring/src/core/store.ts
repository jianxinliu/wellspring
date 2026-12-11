/**
 * Wellspring core: crypto + storage.
 * Store: JSON file, values encrypted with AES-256-GCM.
 * Master key: from env WELLSPRING_KEY (base64) or keyfile ~/.wellspring/master.key
 */
import { validateUsePolicy, type UsePolicy } from "../policy/access.ts";
import { gcm } from "@noble/ciphers/aes";
import { randomBytes, scryptSync } from "node:crypto";
import { obtainPassphrase, SEALED_KEY_ERROR } from "./custody.ts";
import { parseSource, readSource, sourceLabel, type Source } from "./source.ts";
import { mkdirSync, readFileSync, writeFileSync, existsSync, renameSync, chmodSync } from "node:fs";
import { join, dirname } from "node:path";
import { homedir } from "node:os";

export const WS_HOME = process.env.WELLSPRING_HOME ?? join(homedir(), ".wellspring");
export const STORE_PATH = join(WS_HOME, "store.json");
const MASTER_KEY_PATH = join(WS_HOME, "master.key");

// ---------- master key ----------
export const SCRYPT_PARAMS = Object.freeze({ N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
export type ScryptParams = typeof SCRYPT_PARAMS;
const KEYFILE_V2_LENGTH = 1 + 16 + 12 + 32 + 16;

/** Parameters can be supplied by isolated tests; files do not encode a KDF profile. */
export function unwrapMasterKey(blob: Uint8Array, passphrase: string, params: ScryptParams = SCRYPT_PARAMS): Uint8Array {
  if (blob.length !== KEYFILE_V2_LENGTH || blob[0] !== 2) throw new Error("corrupt master key (expected raw v1 or sealed v2 keyfile)");
  try {
    const wrappingKey = scryptSync(passphrase, blob.subarray(1, 17), 32, params);
    try { return gcm(wrappingKey, blob.subarray(17, 29)).decrypt(blob.subarray(29)); }
    finally { wrappingKey.fill(0); }
  } catch { throw new Error(SEALED_KEY_ERROR); }
}

export function wrapMasterKey(key: Uint8Array, passphrase: string, params: ScryptParams = SCRYPT_PARAMS): Uint8Array {
  if (key.length !== 32 || !passphrase) throw new Error("a 32-byte master key and nonempty passphrase are required");
  const salt = randomBytes(16);
  const nonce = randomBytes(12);
  const wrappingKey = scryptSync(passphrase, salt, 32, params);
  try { return Buffer.concat([Buffer.from([2]), salt, nonce, gcm(wrappingKey, nonce).encrypt(key)]); }
  finally { wrappingKey.fill(0); }
}

export function getMasterKey(): Uint8Array {
  if (process.env.WELLSPRING_KEY) {
    return Buffer.from(process.env.WELLSPRING_KEY, "base64");
  }
  if (existsSync(MASTER_KEY_PATH)) {
    const k = readFileSync(MASTER_KEY_PATH);
    if (k.length === 32) return new Uint8Array(k); // v1 is always exactly 32 raw bytes.
    if (k.length !== KEYFILE_V2_LENGTH || k[0] !== 2) throw new Error("corrupt master key (expected raw v1 or sealed v2 keyfile)");
    return unwrapMasterKey(k, obtainPassphrase());
  }
  return initMasterKey();
}

function replaceMasterKey(blob: Uint8Array): void {
  const tmp = MASTER_KEY_PATH + ".tmp";
  writeFileSync(tmp, blob, { mode: 0o600 });
  chmodSync(tmp, 0o600);
  renameSync(tmp, MASTER_KEY_PATH);
  chmodSync(MASTER_KEY_PATH, 0o600);
}

export function sealMasterKey(): void {
  if (process.env.WELLSPRING_KEY !== undefined) throw new Error("seal refuses WELLSPRING_KEY: unset it to use file custody");
  if (!existsSync(MASTER_KEY_PATH)) throw new Error("no master keyfile to seal; initialize the store first");
  const key = getMasterKey(); // A sealed key must be unlocked before re-wrapping.
  try { replaceMasterKey(wrapMasterKey(key, obtainPassphrase(true))); }
  finally { key.fill(0); }
}

export function unsealMasterKey(): void {
  if (process.env.WELLSPRING_KEY !== undefined) throw new Error("unseal refuses WELLSPRING_KEY: unset it to use file custody");
  if (!existsSync(MASTER_KEY_PATH)) throw new Error("no master keyfile to unseal");
  const key = getMasterKey();
  try { replaceMasterKey(key); }
  finally { key.fill(0); }
}

function initMasterKey(): Uint8Array {
  mkdirSync(WS_HOME, { recursive: true });
  const key = randomBytes(32);
  writeFileSync(MASTER_KEY_PATH, key, { mode: 0o600 });
  chmodSync(MASTER_KEY_PATH, 0o600);
  return new Uint8Array(key);
}

// ---------- aead ----------
function encrypt(key: Uint8Array, plaintext: Uint8Array): string {
  const nonce = randomBytes(12);
  const ct = gcm(key, nonce).encrypt(plaintext);
  // nonce(12) | ct | tag(16)
  const blob = Buffer.concat([nonce, ct]);
  return blob.toString("base64");
}

function decrypt(key: Uint8Array, b64: string): Uint8Array {
  const blob = Buffer.from(b64, "base64");
  const nonce = blob.subarray(0, 12);
  const ct = blob.subarray(12);
  return gcm(key, nonce).decrypt(ct);
}

// ---------- store ----------
export type Class = "credential" | "pii" | "pii_high" | "public";
export type Recipe = { id: string; channel: string; template: unknown };

export type Field = {
  /** Encrypted b64. Absent when the field is an external reference and stores nothing. */
  value?: string;
  /** External origin, read at draw time. Mutually exclusive with `value`. */
  source?: Source;
  class: Class;
  mask?: string; // for pii: keep1 | phone | region | none
  usePolicy?: UsePolicy;
  expiresAt?: number; // epoch ms; after this instant the daemon refuses to draw the value
};

/** True when the field holds no ciphertext because the value lives elsewhere. */
export function isExternal(f: Field): boolean {
  return f.source !== undefined;
}

export type Entry = {
  id: string; // e.g. cred:db_prod / person:zhang_san
  type: "credential" | "person" | "record";
  fields: Record<string, Field>;
  recipes?: Recipe[];
  tags?: string[];
};

type Store = { version: 1; entries: Record<string, Entry> };

function loadStore(): Store {
  if (!existsSync(STORE_PATH)) return { version: 1, entries: {} };
  return JSON.parse(readFileSync(STORE_PATH, "utf8"));
}

function saveStore(s: Store) {
  mkdirSync(dirname(STORE_PATH), { recursive: true });
  const tmp = STORE_PATH + ".tmp";
  writeFileSync(tmp, JSON.stringify(s, null, 2), { mode: 0o600 });
  renameSync(tmp, STORE_PATH);
  chmodSync(STORE_PATH, 0o600);
}

// ---------- fingerprint ----------
import { createHash } from "node:crypto";
export function fingerprint(plaintext: string): string {
  return "sha256:" + createHash("sha256").update(plaintext).digest("hex").slice(0, 16);
}

// ---------- public API ----------
// Reject prototype keys even when input arrives from untyped JSON-RPC callers.
const RESERVED_KEYS = new Set([...Object.getOwnPropertyNames(Object.prototype), "prototype"]);
const hasOwn = (object: object, key: string): boolean => Object.prototype.hasOwnProperty.call(object, key);

function validateKey(value: unknown, name: "id" | "field"): asserts value is string {
  const max = name === "id" ? 256 : 128;
  if (typeof value !== "string" || !value.length || value.length > max || /[\s\u0000-\u001f\u007f/]/u.test(value) || RESERVED_KEYS.has(value)) {
    throw new Error(`invalid ${name}`);
  }
}

function assertTags(tags: unknown): asserts tags is string[] {
  if (!Array.isArray(tags) || tags.length > 100 ||
    Array.from(tags).some((tag) => typeof tag !== "string" || !tag.trim() || tag.length > 128 || /[\u0000-\u001f\u007f]/u.test(tag))) {
    throw new Error("invalid tags: expected at most 100 nonempty strings of at most 128 characters");
  }
}

export const MIN_TTL_MS = 1000;                 // 1 second
export const MAX_TTL_MS = 31_536_000_000;       // 1 year (365 days)
/** True when the field carries an expiry that has already elapsed. Never reads plaintext. */
export function isExpired(f: Field): boolean {
  return f.expiresAt !== undefined && Date.now() >= f.expiresAt;
}
/** True when a draw failure was caused by expiry rather than a missing secret. */
export function isExpiryError(error: unknown): boolean {
  return error instanceof Error && error.message.startsWith("secret expired: ");
}

function resolveExpiry(opts?: { ttlMs?: number; expiresAt?: number }): number | undefined {
  const ttlMs = opts?.ttlMs;
  const expiresAt = opts?.expiresAt;
  if (ttlMs !== undefined && expiresAt !== undefined) throw new Error("specify either ttlMs or expiresAt, not both");
  if (ttlMs !== undefined) {
    if (!Number.isInteger(ttlMs) || ttlMs < MIN_TTL_MS || ttlMs > MAX_TTL_MS) {
      throw new Error(`invalid ttlMs: expected an integer from ${MIN_TTL_MS} to ${MAX_TTL_MS} (1 second .. 1 year)`);
    }
    return Date.now() + ttlMs;
  }
  if (expiresAt !== undefined) {
    if (!Number.isInteger(expiresAt)) throw new Error("invalid expiresAt: expected an integer epoch timestamp in milliseconds");
    const now = Date.now();
    if (expiresAt <= now) throw new Error("invalid expiresAt: must be in the future");
    if (expiresAt - now > MAX_TTL_MS) throw new Error(`invalid expiresAt: at most 1 year (${MAX_TTL_MS} ms) from now`);
    return expiresAt;
  }
  return undefined; // no expiry supplied: the credential becomes permanent again
}

/** Resolve a field's current plaintext, whether stored locally or read from a source. */
function valueOf(f: Field): string {
  if (f.source) return readSource(f.source);
  if (f.value === undefined) throw new Error("corrupt field: neither ciphertext nor source");
  return Buffer.from(decrypt(getMasterKey(), f.value)).toString("utf8");
}

/**
 * A source-backed field stores no ciphertext, so there is nothing to compute a
 * fingerprint from without reading it. The fingerprint therefore describes the
 * source itself: swapping the origin changes it, rotating the value does not.
 */
function descriptorFingerprint(f: Field): string {
  if (f.source) return fingerprint(`source:${f.source.kind}:${f.source.ref}:${f.source.field ?? ""}`);
  return fingerprint(Buffer.from(decrypt(getMasterKey(), f.value!)).toString("utf8"));
}

/**
 * Mask preview for a source-backed field. Reading an external source here would
 * turn "look at the list" into a draw, so the preview is deliberately blank.
 */
const EXTERNAL_PREVIEW = "（外部来源，未读取）";

export function putSecret(id: string, field: string, plaintext: string, opts?: { cls?: Class; mask?: string; tags?: string[]; ttlMs?: number; expiresAt?: number; usePolicy?: UsePolicy }) {
  validateKey(id, "id");
  validateKey(field, "field");
  if (typeof plaintext !== "string" || !plaintext.length || Buffer.byteLength(plaintext, "utf8") > 1024 * 1024) {
    throw new Error("invalid value: expected a nonempty string of at most 1 MiB");
  }
  if (opts !== undefined && (opts === null || typeof opts !== "object" || Array.isArray(opts))) throw new Error("invalid options");
  if (opts?.cls !== undefined && !["credential", "pii", "pii_high", "public"].includes(opts.cls)) throw new Error("invalid class");
  if (opts?.mask !== undefined && !["keep1", "phone", "region", "none"].includes(opts.mask)) throw new Error("invalid mask");
  if (opts?.tags !== undefined) assertTags(opts.tags);
  const usePolicy = opts?.usePolicy === undefined ? undefined : validateUsePolicy(opts.usePolicy);
  const expiresAt = resolveExpiry(opts);
  const s = loadStore();
  if (!hasOwn(s.entries, id)) s.entries[id] = { id, type: id.startsWith("person:") ? "person" : "credential", fields: Object.create(null) };
  const cls = opts?.cls ?? (id.startsWith("person:") ? "pii" : "credential");
  const stored: Field = {
    value: encrypt(getMasterKey(), Buffer.from(plaintext, "utf8")),
    class: cls,
    mask: opts?.mask,
  };
  // An omitted expiry explicitly makes the replacement permanent.
  if (expiresAt !== undefined) stored.expiresAt = expiresAt;
  stored.usePolicy = usePolicy ?? s.entries[id].fields[field]?.usePolicy;
  s.entries[id].fields[field] = stored;
  if (opts?.tags) s.entries[id].tags = opts.tags;
  saveStore(s);
}

/**
 * Bind a field to an external source. Nothing is copied: the ciphertext slot is
 * cleared so the store cannot hold a stale copy of a secret it no longer owns.
 */
export function putSource(id: string, field: string, spec: unknown, opts?: { cls?: Class; mask?: string; tags?: string[]; ttlMs?: number; expiresAt?: number; usePolicy?: UsePolicy }) {
  validateKey(id, "id");
  validateKey(field, "field");
  const source = parseSource(spec);
  if (opts !== undefined && (opts === null || typeof opts !== "object" || Array.isArray(opts))) throw new Error("invalid options");
  if (opts?.cls !== undefined && !["credential", "pii", "pii_high", "public"].includes(opts.cls)) throw new Error("invalid class");
  if (opts?.mask !== undefined && !["keep1", "phone", "region", "none"].includes(opts.mask)) throw new Error("invalid mask");
  if (opts?.tags !== undefined) assertTags(opts.tags);
  const usePolicy = opts?.usePolicy === undefined ? undefined : validateUsePolicy(opts.usePolicy);
  const expiresAt = resolveExpiry(opts);
  // Fail fast: a reference that cannot be read on day one is almost always a
  // typo in a path or variable name, and finding that out at draw time is worse.
  readSource(source);
  const s = loadStore();
  if (!hasOwn(s.entries, id)) s.entries[id] = { id, type: id.startsWith("person:") ? "person" : "credential", fields: Object.create(null) };
  const cls = opts?.cls ?? s.entries[id].fields[field]?.class ?? (id.startsWith("person:") ? "pii" : "credential");
  const stored: Field = { source, class: cls, mask: opts?.mask ?? s.entries[id].fields[field]?.mask };
  if (expiresAt !== undefined) stored.expiresAt = expiresAt;
  stored.usePolicy = usePolicy ?? s.entries[id].fields[field]?.usePolicy;
  s.entries[id].fields[field] = stored;
  if (opts?.tags) s.entries[id].tags = opts.tags;
  saveStore(s);
}

/** Detach a field from its external source and store a local encrypted copy. */
export function adoptSource(id: string, field: string): void {
  validateKey(id, "id");
  validateKey(field, "field");
  const s = loadStore();
  const f = hasOwn(s.entries, id) && hasOwn(s.entries[id].fields, field) ? s.entries[id].fields[field] : undefined;
  if (!f) throw new Error(`no such secret: ${id}/${field}`);
  if (!f.source) throw new Error(`not an external reference: ${id}/${field}`);
  const plaintext = readSource(f.source);
  const stored: Field = { value: encrypt(getMasterKey(), Buffer.from(plaintext, "utf8")), class: f.class, mask: f.mask };
  if (f.expiresAt !== undefined) stored.expiresAt = f.expiresAt;
  if (f.usePolicy !== undefined) stored.usePolicy = f.usePolicy;
  s.entries[id].fields[field] = stored;
  saveStore(s);
}

export function deleteSecret(id: string, field?: string): void {
  validateKey(id, "id");
  if (field !== undefined) validateKey(field, "field");
  const s = loadStore();
  if (!hasOwn(s.entries, id)) throw new Error(`no such entry: ${id}`);
  if (field === undefined) {
    delete s.entries[id];
  } else {
    const entry = s.entries[id];
    if (!hasOwn(entry.fields, field)) throw new Error(`no such secret: ${id}/${field}`);
    delete entry.fields[field];
    if (Object.keys(entry.fields).length === 0) delete s.entries[id];
  }
  saveStore(s);
}

export type EntryChange = { newId?: string; tags?: string[] };

/**
 * Change entry-level metadata without reading or rewriting any field value:
 * rename the entry and/or replace its tags. A rename keeps the entry's position
 * in the store (listings stay stable) and refuses to overwrite an existing id.
 */
export function updateEntry(id: string, change: EntryChange): { id: string } {
  validateKey(id, "id");
  if (!change || typeof change !== "object" || Array.isArray(change)) throw new Error("invalid change");
  if (change.newId !== undefined) validateKey(change.newId, "id");
  if (change.tags !== undefined) assertTags(change.tags);
  if (change.newId === undefined && change.tags === undefined) throw new Error("nothing to update");
  const s = loadStore();
  if (!hasOwn(s.entries, id)) throw new Error(`no such entry: ${id}`);
  const newId = change.newId;
  if (newId !== undefined && newId !== id && hasOwn(s.entries, newId)) throw new Error(`entry already exists: ${newId}`);
  const entry = s.entries[id];
  if (change.tags !== undefined) {
    if (change.tags.length) entry.tags = change.tags;
    else delete entry.tags;
  }
  if (newId !== undefined && newId !== id) {
    // The prefix decides the entry type, the same rule used at creation time.
    const type = newId.startsWith("person:") ? "person" : newId.startsWith("cred:") ? "credential" : entry.type;
    const renamed: Entry = { ...entry, id: newId, type };
    const entries: Record<string, Entry> = {};
    for (const [key, value] of Object.entries(s.entries)) {
      if (key === id) entries[newId] = renamed;
      else entries[key] = value;
    }
    s.entries = entries;
  }
  saveStore(s);
  return { id: newId ?? id };
}

export function getSecret(id: string, field: string): string {
  validateKey(id, "id");
  validateKey(field, "field");
  const s = loadStore();
  const entry = hasOwn(s.entries, id) ? s.entries[id] : undefined;
  const f = entry && hasOwn(entry.fields, field) ? entry.fields[field] : undefined;
  if (!f) throw new Error(`no such secret: ${id}/${field}`);
  return valueOf(f);
}

/**
 * Draw-path read: identical to getSecret except that an expired field is refused
 * BEFORE any ciphertext touches the caller. Errors mention "expired".
 */
export function getSecretFresh(id: string, field: string): string {
  validateKey(id, "id");
  validateKey(field, "field");
  const s = loadStore();
  const entry = hasOwn(s.entries, id) ? s.entries[id] : undefined;
  const f = entry && hasOwn(entry.fields, field) ? entry.fields[field] : undefined;
  if (!f) throw new Error(`no such secret: ${id}/${field}`);
  // Expiry is checked before a source is contacted: a refused draw must not
  // spill the existence of the underlying file or variable.
  if (f.expiresAt !== undefined && Date.now() >= f.expiresAt) throw new Error(`secret expired: ${id}/${field}`);
  return valueOf(f);
}

export function mask(plaintext: string, mode?: string): string {
  switch (mode) {
    case "phone":
      return plaintext.length >= 7
        ? plaintext.slice(0, 3) + "****" + plaintext.slice(-4)
        : "****";
    case "region": {
      // keep first 6 chars (city/district) then mask
      return plaintext.length <= 6 ? "*".repeat(plaintext.length) : plaintext.slice(0, 6) + "***";
    }
    case "none":
      return "****";
    case "keep1":
    default:
      return plaintext.length <= 1 ? "*" : plaintext[0] + "*".repeat(Math.max(plaintext.length - 1, 1));
  }
}

/** Descriptor: everything an agent is allowed to see. Never contains plaintext. */
export type Descriptor = {
  ref: string;
  fields: { name: string; class: Class; mask?: string; fingerprint: string; source?: string; publicValue?: string; expiresAt?: number; expired?: boolean; usePolicy?: UsePolicy }[];
  recipes: { id: string; channel: string }[];
  tags: string[];
};

/**
 * Expiry projection for the agent-visible surfaces: a future expiry, or the flag
 * that it elapsed. Both keys are omitted for permanent credentials. No plaintext.
 */
function expiryProjection(f: Field): { expiresAt?: number; expired?: boolean; usePolicy?: UsePolicy } {
  return { ...(f.usePolicy ? { usePolicy: f.usePolicy } : {}), ...(f.expiresAt === undefined ? {} : { expiresAt: f.expiresAt, expired: Date.now() >= f.expiresAt }) };
}

const BUILTIN_RECIPES = [
  {id:'env',channel:'A1/exec'}, {id:'fd',channel:'A2/fd'},
  {id:'file',channel:'C1/file'}, {id:'template',channel:'C1/template'},
  {id:'askpass',channel:'git/askpass'},
];
function availableRecipes(entry: Entry): Descriptor['recipes'] {
  return [...BUILTIN_RECIPES,...(entry.recipes ?? []).map(({id,channel})=>({id,channel}))];
}
export function listDescriptors(filter?: { tag?: string }, visible: (f: Field) => boolean = () => true): Descriptor[] {
  const s = loadStore();
  let cachedKey: Uint8Array | null | undefined;
  const readPub = (f: Field): string | undefined => {
    if (f.class !== "public" || f.source || !f.value) return undefined;
    try {
      if (cachedKey === undefined) cachedKey = getMasterKey();
      return cachedKey ? Buffer.from(decrypt(cachedKey, f.value)).toString("utf8") : undefined;
    } catch { cachedKey = null; return undefined; }
  };
  return Object.values(s.entries)
    .filter((e) => !filter?.tag || (e.tags ?? []).includes(filter.tag))
    .map((e) => ({
      ref: `secret://${e.id}`,
      fields: Object.entries(e.fields).filter(([, f]) => visible(f)).map(([name, f]) => {
        const publicValue = readPub(f);
        return {
          name,
          class: f.class,
          mask: f.mask,
          fingerprint: descriptorFingerprint(f),
          ...(f.source ? { source: sourceLabel(f.source) } : {}),
          ...(publicValue !== undefined ? { publicValue } : {}),
          ...expiryProjection(f),
        };
      }),
      recipes: availableRecipes(e),
      tags: e.tags ?? [],
    })).filter(e => e.fields.length > 0);
}

export function describe(id: string, visible: (f: Field) => boolean = () => true): Descriptor & { maskedPreview: Record<string, string> } {
  validateKey(id, "id");
  const s = loadStore();
  const e = hasOwn(s.entries, id) ? s.entries[id] : undefined;
  if (!e) throw new Error(`no such entry: ${id}`);
  const masked: Record<string, string> = Object.create(null);
  const fields: Descriptor["fields"] = [];
  for (const [name, f] of Object.entries(e.fields)) {
    if (!visible(f)) continue;
    if (f.source) {
      // Describing must never read an external source: that would be a draw.
      masked[name] = EXTERNAL_PREVIEW;
      fields.push({ name, class: f.class, mask: f.mask, fingerprint: descriptorFingerprint(f), source: sourceLabel(f.source), ...expiryProjection(f) });
      continue;
    }
    const pt = Buffer.from(decrypt(getMasterKey(), f.value!)).toString("utf8");
    masked[name] = f.class === "public" ? pt : f.class === "credential" ? "****" : mask(pt, f.mask);
    fields.push({
      name, class: f.class, mask: f.mask, fingerprint: fingerprint(pt),
      ...(f.class === "public" ? { publicValue: pt } : {}),
      ...expiryProjection(f),
    });
  }
  if (!fields.length) throw new Error(`no such entry: ${id}`);
  return {
    ref: `secret://${e.id}`,
    fields,
    recipes: availableRecipes(e),
    tags: e.tags ?? [],
    maskedPreview: masked,
  };
}

/** Metadata-only lookup: never decrypts or contacts an external source. */
export function getField(id: string, field: string): Field {
  validateKey(id, "id"); validateKey(field, "field");
  const s = loadStore();
  const f = hasOwn(s.entries, id) && hasOwn(s.entries[id].fields, field) ? s.entries[id].fields[field] : undefined;
  if (!f) throw new Error(`no such secret: ${id}/${field}`);
  return f;
}
export function hasEntry(id: string): boolean { validateKey(id, "id"); return hasOwn(loadStore().entries, id); }
export function setUsePolicy(id: string, field: string, policy: UsePolicy): void {
  const validated = validateUsePolicy(policy);
  getField(id, field);
  const s = loadStore(); s.entries[id].fields[field].usePolicy = validated; saveStore(s);
}
