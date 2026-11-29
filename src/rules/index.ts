import type { Rule } from '../core/types.js';
import { ast04Metadata, ast04Rules } from './ast04-metadata.js';
import { ast08Rules } from './ast08-scanning.js';
import { ast09Rules } from './ast09-governance.js';
import { ast10Rules } from './ast10-crossplatform.js';

/** Register new rules here. */
export const rules: Rule[] = [
  ast04Metadata,
  ...ast04Rules,
  ...ast08Rules,
  ...ast09Rules,
  ...ast10Rules,
];
