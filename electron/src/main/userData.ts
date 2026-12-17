/**
 * Where this installation keeps its data.
 *
 * On Windows the application prefers a dedicated data drive for the large
 * Electron caches, and migrates any existing data from the legacy
 * `%APPDATA%\Nalorel` location the first time. Two things matter more than the
 * drive choice itself:
 *
 *   - a migration that fails must NEVER leave the application pointing at a
 *     half-copied directory. The legacy location still has the user's history,
 *     so it stays in use and the migration is retried on the next start;
 *   - an existing-but-empty target directory is a previous failed attempt, not
 *     a finished migration, so it is filled rather than trusted.
 *
 * The copy goes to a staging directory and is renamed into place, so the
 * target is either absent/empty or a complete copy - never a partial one that
 * a later start would mistake for "already migrated".
 */

export interface UserDataOptions {
  /** DG_USER_DATA_DIR. Always wins, for tests and for unusual installs. */
  envOverride?: string | undefined;
  platform: NodeJS.Platform;
  /** Whether the dedicated data drive exists at all. */
  dataDriveAvailable: boolean;
  legacyPath: string;
  dataDrivePath: string;
  exists(path: string): boolean;
  /** True when the directory exists and has no entries. */
  isEmptyDirectory(path: string): boolean;
  mkdir(path: string): void;
  copy(from: string, to: string): void;
  rename(from: string, to: string): void;
  /** Best-effort, recursive removal (used for staging and the empty target). */
  remove(path: string): void;
  onError?(error: unknown): void;
}

export function chooseUserDataDir(options: UserDataOptions): string {
  if (options.envOverride) return options.envOverride;
  if (options.platform !== "win32" || !options.dataDriveAvailable) return options.legacyPath;

  const staging = `${options.dataDrivePath}.migrating`;
  try {
    options.mkdir(options.dataDrivePath);

    if (options.exists(options.legacyPath) && options.isEmptyDirectory(options.dataDrivePath)) {
      // Left over from a migration that failed before the swap.
      options.remove(staging);
      options.copy(options.legacyPath, staging);
      // Swap the complete copy into place. The target is empty, so removing
      // it loses nothing and keeps the rename atomic in meaning: the final
      // directory is always the full copy or absent.
      options.remove(options.dataDrivePath);
      options.rename(staging, options.dataDrivePath);
    }

    return options.dataDrivePath;
  } catch (error) {
    try {
      options.remove(staging);
    } catch {
      // The next start removes it before copying again.
    }
    options.onError?.(error);
    // Do not point the application at the failed target: the legacy location
    // still has the user's data, and this decision is retried next start.
    return options.legacyPath;
  }
}
