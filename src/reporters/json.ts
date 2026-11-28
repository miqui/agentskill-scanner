import type { ScanResult } from '../core/types.js';

export function formatJson(r: ScanResult): string {
  return JSON.stringify(r, null, 2) + '\n';
}
