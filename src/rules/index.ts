import type { Rule } from '../core/types.js';
import { ast03Rules } from './ast03-overprivileged.js';
import { ast04Metadata } from './ast04-metadata.js';
import { ast06Rules } from './ast06-isolation.js';
import { ast07Rules } from './ast07-drift.js';

/** Register new rules here. */
export const rules: Rule[] = [ast04Metadata, ...ast03Rules, ...ast06Rules, ...ast07Rules];
