export class PqqrError extends Error {
  /** True when a well-formed code fails to verify: forged, altered, or from another issuer. */
  notVerified: boolean;
}

/** A log's files: path to contents. */
export type LogFiles = Record<string, Uint8Array>;

export interface Issuer {
  /** The issuer's verifier key, a c2sp.org/signed-note vkey. */
  vkey: string;
  /** Where the log is served. Defaults to https:// and the key's name. */
  url?: string;
  /** Witness verifier keys. */
  witnesses?: string[];
  /** How many of the witnesses must have cosigned. */
  quorum?: number;
}

export interface Verified {
  /** The payload the issuer vouches for. */
  payload: Uint8Array;
  /** The payload as text, or null if it is not UTF-8. */
  text: string | null;
  origin: string;
  index: number;
}

export interface CodeInfo {
  origin: string;
  index: number;
  start: number;
  end: number;
  /** The signed subtree note this code needs, relative to the log's URL. */
  subtreePath: string;
}

export interface IssuedCode {
  /** The code as text: PQ1: and base45. */
  text: string;
  /** The code as a link to a verifier page, if issued with one. */
  link?: string;
  index: number;
}

export interface SubtreeCache {
  get(key: string): string | undefined | null | Promise<string | undefined | null>;
  set(key: string, note: string): unknown;
}

export function init(source?: string | URL | Response | BufferSource | WebAssembly.Module): Promise<unknown>;
export function parse(text: string): Promise<CodeInfo>;
export function keyName(vkey: string): Promise<string>;
export function verify(
  text: string,
  options: { issuer: string; witnesses?: string[]; quorum?: number; subtree: string | Uint8Array },
): Promise<Verified>;
export function verifyOnline(
  text: string,
  options: { issuers: Issuer[]; cache?: SubtreeCache; fetch?: typeof fetch },
): Promise<Verified>;
export function generateKey(name: string): Promise<{ privateKey: string; vkey: string }>;
export function publicKey(privateKey: string | Uint8Array): Promise<{ name: string; vkey: string }>;
export function createLog(privateKey: string | Uint8Array): Promise<LogFiles>;
export function issue(
  privateKey: string | Uint8Array,
  files: LogFiles,
  payloads: Iterable<string | Uint8Array>,
  options?: { link?: string },
): Promise<{ codes: IssuedCode[]; files: LogFiles; changes: Record<string, Uint8Array | null> }>;
export function qr(text: string): Promise<{ size: number; version: number; modules: Uint8Array; svg: string }>;
export function zip(files: LogFiles): Promise<Uint8Array>;
