/**
 * Test-only shim for `node:sqlite`.
 *
 * Vite statically resolves import specifiers and does not know `node:sqlite`,
 * so it tries to load a package called "sqlite" and the suite fails before it
 * starts. This module reaches the real builtin through `createRequire` with a
 * computed specifier, which Vite cannot analyse away.
 *
 * The specifier is computed rather than literal on purpose: a literal
 * `require("node:sqlite")` would be rewritten by the same resolver that caused
 * the problem. Nothing outside the test suite uses this file - production code
 * imports the builtin directly and Electron's runtime handles it.
 */

import { createRequire } from "node:module";

const require = createRequire(import.meta.url);

const BUILTIN = ["node", "sqlite"].join(":");

const sqlite = require(BUILTIN);

export const DatabaseSync = sqlite.DatabaseSync;
export const StatementSync = sqlite.StatementSync;
export const constants = sqlite.constants;
export const backup = sqlite.backup;