import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  ALL_RULES,
  MISCONFIG_RULES,
  SECRET_RULES,
  getRuleById,
} from '../../src/rules';

const EXPECTED_RULE_SPECS: ReadonlyArray<{
  id: string;
  severity: 'critical' | 'high' | 'medium';
  category: 'secrets' | 'misconfig';
}> = [
  { id: 'SS-SEC-001', severity: 'critical', category: 'secrets' },
  { id: 'SS-SEC-002', severity: 'critical', category: 'secrets' },
  { id: 'SS-SEC-003', severity: 'critical', category: 'secrets' },
  { id: 'SS-SEC-004', severity: 'critical', category: 'secrets' },
  { id: 'SS-SEC-005', severity: 'critical', category: 'secrets' },
  { id: 'SS-SEC-006', severity: 'high', category: 'secrets' },
  { id: 'SS-SEC-007', severity: 'critical', category: 'secrets' },
  { id: 'SS-SEC-008', severity: 'critical', category: 'secrets' },
  { id: 'SS-SEC-009', severity: 'critical', category: 'secrets' },
  { id: 'SS-SEC-010', severity: 'high', category: 'secrets' },
  { id: 'SS-SEC-011', severity: 'critical', category: 'secrets' },
  { id: 'SS-SEC-012', severity: 'critical', category: 'secrets' },
  { id: 'SS-SEC-013', severity: 'critical', category: 'secrets' },
  { id: 'SS-SEC-014', severity: 'critical', category: 'secrets' },
  { id: 'SS-CFG-001', severity: 'critical', category: 'misconfig' },
  { id: 'SS-CFG-002', severity: 'critical', category: 'misconfig' },
  { id: 'SS-CFG-003', severity: 'critical', category: 'misconfig' },
  { id: 'SS-CFG-004', severity: 'high', category: 'misconfig' },
  { id: 'SS-CFG-005', severity: 'high', category: 'misconfig' },
  { id: 'SS-CFG-006', severity: 'high', category: 'misconfig' },
  { id: 'SS-CFG-007', severity: 'high', category: 'misconfig' },
  { id: 'SS-CFG-008', severity: 'critical', category: 'misconfig' },
  { id: 'SS-CFG-009', severity: 'high', category: 'misconfig' },
  { id: 'SS-CFG-010', severity: 'medium', category: 'misconfig' },
];

describe('rules catalog', () => {
  it('registers all 24 unique security rules with valid metadata and tiers', () => {
    assert.equal(SECRET_RULES.length, 14);
    assert.equal(MISCONFIG_RULES.length, 10);
    assert.equal(ALL_RULES.length, 24);

    const ids = new Set(ALL_RULES.map((r) => r.id));
    assert.equal(ids.size, 24);

    const tiers = new Set<string>();
    for (const spec of EXPECTED_RULE_SPECS) {
      const rule = getRuleById(spec.id);
      assert.ok(rule, `Missing rule ${spec.id}`);
      assert.equal(rule.severity, spec.severity);
      assert.equal(rule.category, spec.category);
      assert.ok(rule.tier === 'free' || rule.tier === 'pro');
      assert.ok(rule.title.trim().length > 5);
      assert.ok(rule.explanation.trim().length > 20);
      assert.ok(rule.fixPromptTemplate.trim().length > 20);
      assert.equal(typeof rule.evaluate, 'function');
      tiers.add(rule.tier);
    }

    assert.ok(tiers.has('free'));
    assert.ok(tiers.has('pro'));
  });
});
