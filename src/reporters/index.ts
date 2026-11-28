import type { ScanResult } from '../core/types.js';
import { rules } from '../rules/index.js';
import { formatJson } from './json.js';
import { formatSarif as sarif } from './sarif.js';
import { formatText } from './text.js';

export { formatJson, formatText };
export const formatSarif = (r: ScanResult): string => sarif(r, rules);
