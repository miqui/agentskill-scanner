import type { Rule } from '../core/types.js';
import { ast01Rules } from './ast01-malicious.js';
import { ast02Rules } from './ast02-supply-chain.js';
import { ast04Metadata } from './ast04-metadata.js';
import { ast05Rules } from './ast05-external.js';

/** Register new rules here. */
export const rules: Rule[] = [ast04Metadata, ...ast01Rules, ...ast02Rules, ...ast05Rules];
