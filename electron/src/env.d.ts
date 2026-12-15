/**
 * Ambient declarations for Vite's non-JS imports.
 */

declare module "*.sql?raw" {
  const content: string;
  export default content;
}