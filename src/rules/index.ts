import type { Rule } from '../types';
import { MISCONFIG_RULES } from './misconfigs';
import { SECRET_RULES } from './secrets';

export { MISCONFIG_RULES } from './misconfigs';
export { SECRET_RULES } from './secrets';

/** Combined catalog of all ShipSafe local security rules. */
export const ALL_RULES: readonly Rule[] = [...SECRET_RULES, ...MISCONFIG_RULES];

/** Look up a rule definition by its stable ShipSafe ID (e.g. `SS-SEC-001`). */
export function getRuleById(id: string): Rule | undefined {
  return ALL_RULES.find((rule) => rule.id === id);
}
