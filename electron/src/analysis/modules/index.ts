/**
 * Module adapter registry.
 *
 * Adding a module means implementing the `ModuleAdapter` interface and adding
 * one line here. The engine has no per-module branches.
 */

import type { Module, ModuleAdapter } from "@nalorel/shared";
import { detectAdapter } from "./detect.js";
import { moderateAdapter } from "./moderate.js";
import { protectAdapter } from "./protect.js";
import { verifyAdapter } from "./verify.js";

const ADAPTERS: Record<Module, ModuleAdapter> = {
  verify: verifyAdapter,
  detect: detectAdapter,
  protect: protectAdapter,
  moderate: moderateAdapter,
};

export function getAdapter(module: Module): ModuleAdapter {
  return ADAPTERS[module];
}

export { detectAdapter, moderateAdapter, protectAdapter, verifyAdapter };
