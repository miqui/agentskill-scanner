import type { Rule } from '../core/types.js';
import { ast01Rules } from './ast01-malicious.js';
import { ast02Rules } from './ast02-supply-chain.js';
import { ast03Rules } from './ast03-overprivileged.js';
import { ast04Metadata, ast04Rules } from './ast04-metadata.js';
import { ast05Rules } from './ast05-external.js';
import { ast06Rules } from './ast06-isolation.js';
import { ast07Rules } from './ast07-drift.js';
import { ast08Rules } from './ast08-scanning.js';
import { ast09Rules } from './ast09-governance.js';
import { ast10Rules } from './ast10-crossplatform.js';

/** Register new rules here. */
export const rules: Rule[] = [
  ast04Metadata,
  ...ast04Rules,
  ...ast01Rules,
  ...ast02Rules,
  ...ast03Rules,
  ...ast05Rules,
  ...ast06Rules,
  ...ast07Rules,
  ...ast08Rules,
  ...ast09Rules,
  ...ast10Rules,
];
