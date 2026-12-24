import { fileURLToPath } from "node:url";

export interface Config {
  host: string;
  port: number;
  /** The PGlite data directory. Exactly one process may have it open. */
  dataDir: string;
  /** A PostgreSQL server (AR_DATABASE_URL, slice 28a). Set: the data lives there, and the data directory holds only the secret key files. */
  databaseUrl?: string;
  /** `AR_ACCEPT_NEWER_DATABASE` (slice 64): start on a database that a newer version migrated up to exactly this one. */
  acceptNewerDatabase?: string;
}

export const DEFAULT_HOST = "127.0.0.1";
export const DEFAULT_PORT = 8787;
/** `apps/api/.data/pg`, wherever the process was started from. */
export const DEFAULT_DATA_DIR = fileURLToPath(new URL("../.data/pg", import.meta.url));

/**
 * Reads `HOST`, `PORT`, `AR_DATA_DIR`, `AR_DATABASE_URL` and `AR_ACCEPT_NEWER_DATABASE`; an unset or empty variable
 * takes its default.
 * `PORT=0` asks the operating system for a free port.
 */
export function readConfig(env: Record<string, string | undefined>): Config {
  const portText = env.PORT || String(DEFAULT_PORT);
  const port = /^[0-9]{1,5}$/.test(portText) ? Number(portText) : Number.NaN;
  if (!(port >= 0 && port <= 65_535)) {
    throw new Error(`PORT must be an integer from 0 to 65535, got "${portText}".`);
  }
  const config: Config = { host: env.HOST || DEFAULT_HOST, port, dataDir: env.AR_DATA_DIR || DEFAULT_DATA_DIR };
  if (env.AR_DATABASE_URL) {
    if (!/^postgres(ql)?:\/\//.test(env.AR_DATABASE_URL)) {
      throw new Error("AR_DATABASE_URL must be a postgres:// or postgresql:// URL.");
    }
    config.databaseUrl = env.AR_DATABASE_URL;
  }
  const accept = env.AR_ACCEPT_NEWER_DATABASE?.trim();
  if (accept) config.acceptNewerDatabase = accept;
  return config;
}
