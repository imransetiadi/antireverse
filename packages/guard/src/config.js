// The signed Guard configuration (slice 18i, D-202 to D-204): what the challenge's `config` member says, verified. It
// is bound to the challenge request (D-213): Guard sends a fresh `config_nonce` and applies only a configuration that
// carries it.
// Every function may throw; the caller (guard.js) treats any failure as "no configuration".
import { GUARD_CONFIG, PATTERNS } from "./constants.js";

/** @typedef {import("./index.js").GuardCrypto} GuardCrypto */
/** @typedef {(typeof GUARD_CONFIG.levels)[number]} Level */
/**
 * A configuration to apply: its level, its `issued_at` (the API's clock, compared only with other configurations) and
 * how long it holds from the moment it was received.
 * @typedef {{ level: Level, issuedAt: number, holdsMs: number }} Config
 */

/** @param {unknown} value */
const isRecord = (value) => typeof value === "object" && value !== null && !Array.isArray(value);

/**
 * Bytes of base64url text without padding.
 * @param {string} text
 */
function fromBase64url(text) {
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

/**
 * A time as the API writes it, in milliseconds; NaN otherwise.
 * @param {unknown} value
 */
function timeOf(value) {
  return typeof value === "string" && PATTERNS.isoTime.test(value) ? Date.parse(value) : Number.NaN;
}

/**
 * The configuration a challenge answer carries, or null when there is none to apply: no `configKey`, no WebCrypto
 * Ed25519, no or a malformed member, a signature that does not verify over `GUARD_CONFIG.domain` and the exact
 * payload text, another format, App or level, another `config_nonce` than the one this request sent (D-213), or a
 * configuration not issued with this challenge or already expired at it. Freshness is judged against the challenge's own time (its `expires_at` less the nonce's lifetime), never the
 * page's wall clock, so a page whose clock is wrong still obeys (ticket 18i §6 L2).
 * @param {GuardCrypto} crypto
 * @param {unknown} keyText The pinned `configKey`.
 * @param {string} appId
 * @param {string | null} configNonce The `config_nonce` this challenge request sent; null: none was sent.
 * @param {Record<string, unknown>} answer The challenge's answer.
 * @returns {Promise<Config | null>}
 */
export async function readConfig(crypto, keyText, appId, configNonce, answer) {
  const signed = answer.config;
  if (typeof keyText !== "string" || !PATTERNS.configKey.test(keyText) || !isRecord(signed)) return null;
  if (configNonce === null) return null;
  const { payload, signature } = /** @type {Record<string, unknown>} */ (signed);
  if (typeof payload !== "string" || payload.length === 0 || payload.length > GUARD_CONFIG.payloadMax) return null;
  if (typeof signature !== "string" || !PATTERNS.configSignature.test(signature)) return null;
  const challengeAt = timeOf(answer.expires_at) - GUARD_CONFIG.nonceMs;
  if (!Number.isFinite(challengeAt)) return null;

  const subtle = crypto.subtle;
  if (typeof subtle?.importKey !== "function" || typeof subtle.verify !== "function") return null;
  const key = await subtle.importKey("raw", fromBase64url(keyText), { name: "Ed25519" }, false, ["verify"]);
  const message = new TextEncoder().encode(GUARD_CONFIG.domain + payload);
  if ((await subtle.verify({ name: "Ed25519" }, key, fromBase64url(signature), message)) !== true) return null;

  const config = JSON.parse(payload);
  if (!isRecord(config)) return null;
  const { format, app_id: forApp, config_nonce: forRequest, level, issued_at: issued, not_after: notAfter } = config;
  if (format !== GUARD_CONFIG.format || forApp !== appId || forRequest !== configNonce) return null;
  if (typeof level !== "string" || !(/** @type {readonly string[]} */ (GUARD_CONFIG.levels).includes(level))) {
    return null;
  }
  const issuedAt = timeOf(issued);
  const until = timeOf(notAfter);
  if (!Number.isFinite(issuedAt) || !Number.isFinite(until)) return null;
  if (!(until > issuedAt && until - issuedAt <= GUARD_CONFIG.lifetimeMs)) return null;
  // Issued with this challenge, and not expired at it.
  if (Math.abs(issuedAt - challengeAt) > GUARD_CONFIG.skewMs || !(until > challengeAt)) return null;
  return {
    level: /** @type {Level} */ (level),
    issuedAt,
    holdsMs: Math.min(until - challengeAt, GUARD_CONFIG.lifetimeMs),
  };
}
