import type {
  PolicyDecisionTrace,
  PolicyRuleEffect,
  StandardizedPolicyRule,
  UserProfile,
} from '../src/types/governance.ts';
import { getDomainAccess, getEntityAccess, getRelationAccess } from './semanticPolicy.ts';

export interface PolicyEvalRequest {
  user: Pick<UserProfile, 'id' | 'role' | 'department' | 'region' | 'semanticPolicies'>;
  action: StandardizedPolicyRule['action'];
  domain?: string;
  entity?: string;
  relation?: string;
  relationSourceEntity?: string;
  relationTargetEntity?: string;
  property?: string;
  table?: string;
  column?: string;
  context?: Record<string, string>;
  rules?: StandardizedPolicyRule[];
  policyVersion?: string;
}

function matchCondition(
  expected: Record<string, string | string[]> | undefined,
  actual: Record<string, string> | undefined
): boolean {
  if (!expected) return true;
  const ctx = actual || {};
  for (const [k, expVal] of Object.entries(expected)) {
    const act = ctx[k];
    if (Array.isArray(expVal)) {
      if (!act || !expVal.includes(act)) return false;
    } else if (act !== expVal) {
      return false;
    }
  }
  return true;
}

function ruleMatches(rule: StandardizedPolicyRule, req: PolicyEvalRequest): boolean {
  const { subject, resource, action, condition } = rule;
  if (subject.role && subject.role !== req.user.role) return false;
  if (subject.userId && subject.userId !== req.user.id) return false;
  if (subject.department && subject.department !== req.user.department) return false;
  if (subject.region && subject.region !== req.user.region) return false;

  if (action !== '*' && action !== req.action) return false;

  if (resource.domain && resource.domain.toLowerCase() !== (req.domain || '').toLowerCase()) return false;
  if (resource.entity && resource.entity.toLowerCase() !== (req.entity || '').toLowerCase()) return false;
  if (resource.relation && resource.relation.toLowerCase() !== (req.relation || '').toLowerCase()) return false;
  if (resource.property && resource.property.toLowerCase() !== (req.property || '').toLowerCase()) return false;
  if (resource.table && resource.table.toLowerCase() !== (req.table || '').toLowerCase()) return false;
  if (resource.column && resource.column.toLowerCase() !== (req.column || '').toLowerCase()) return false;

  return matchCondition(condition, req.context);
}

/**
 * Unified PDP evaluator with explicit precedence: deny > mask > allow > default(deny).
 * Prevents side-channel relation traversal by verifying BOTH endpoint entities of a relation.
 */
export function evaluateUnifiedSemanticPolicy(req: PolicyEvalRequest): PolicyDecisionTrace {
  const policyVersion = req.policyVersion || 'p0';
  const effectiveAt = new Date().toISOString();
  const evaluatedLayers: string[] = [];
  const matchedRules: string[] = [];

  if (req.user.role === 'admin') {
    return {
      policyVersion,
      engine: 'node_pdp',
      decision: 'allow',
      reasonCode: 'ADMIN_BYPASS',
      matchedRules: ['role:admin'],
      evaluatedLayers: ['admin'],
      effectiveAt,
    };
  }

  let hasDeny = false;
  let hasMask = false;
  let hasAllow = false;

  // 1) Domain policy
  if (req.domain) {
    evaluatedLayers.push('domain');
    const domAcc = getDomainAccess(req.user, req.domain);
    if (domAcc === 'deny') {
      hasDeny = true;
      matchedRules.push(`domain:${req.domain}:deny`);
    } else if (domAcc === 'allow') {
      hasAllow = true;
      matchedRules.push(`domain:${req.domain}:allow`);
    }
  }

  // 2) Entity policy
  if (req.entity) {
    evaluatedLayers.push('entity');
    const entAcc = getEntityAccess(req.user, req.entity);
    if (entAcc === 'deny') {
      hasDeny = true;
      matchedRules.push(`entity:${req.entity}:deny`);
    } else if (entAcc === 'allow') {
      hasAllow = true;
      matchedRules.push(`entity:${req.entity}:allow`);
    }
  }

  // 3) Relation traversal policy (denies traversing to/from a denied endpoint entity!)
  if (req.relation) {
    evaluatedLayers.push('relation');
    const relAcc = getRelationAccess(req.user, req.relation);
    if (relAcc === 'deny') {
      hasDeny = true;
      matchedRules.push(`relation:${req.relation}:deny`);
    } else if (relAcc === 'allow') {
      hasAllow = true;
      matchedRules.push(`relation:${req.relation}:allow`);
    }
    if (req.relationSourceEntity && getEntityAccess(req.user, req.relationSourceEntity) === 'deny') {
      hasDeny = true;
      matchedRules.push(`relation_endpoint_denied:${req.relationSourceEntity}`);
    }
    if (req.relationTargetEntity && getEntityAccess(req.user, req.relationTargetEntity) === 'deny') {
      hasDeny = true;
      matchedRules.push(`relation_endpoint_denied:${req.relationTargetEntity}`);
    }
  }

  // 4) Property-level policy
  if (req.property) {
    evaluatedLayers.push('property');
    const propMap = req.user.semanticPolicies?.properties;
    const keyLow = req.property.trim().toLowerCase();
    if (propMap) {
      for (const [k, v] of Object.entries(propMap)) {
        if (k.trim().toLowerCase() === keyLow) {
          if (v === 'deny') {
            hasDeny = true;
            matchedRules.push(`property:${k}:deny`);
          } else if (v === 'mask') {
            hasMask = true;
            matchedRules.push(`property:${k}:mask`);
          } else if (v === 'allow') {
            hasAllow = true;
            matchedRules.push(`property:${k}:allow`);
          }
        }
      }
    }
  }

  // 5) Standardized ABAC/XACML-style rules
  if (req.rules && req.rules.length > 0) {
    evaluatedLayers.push('abac_rules');
    const ordered = [...req.rules].sort((a, b) => (b.priority ?? 0) - (a.priority ?? 0));
    for (const rule of ordered) {
      if (!ruleMatches(rule, req)) continue;
      matchedRules.push(`rule:${rule.id}:${rule.effect}`);
      const eff: PolicyRuleEffect = rule.effect;
      if (eff === 'deny') hasDeny = true;
      else if (eff === 'mask') hasMask = true;
      else if (eff === 'allow') hasAllow = true;
    }
  }

  if (hasDeny) {
    return {
      policyVersion,
      engine: 'node_pdp',
      decision: 'deny',
      reasonCode: 'EXPLICIT_DENY',
      matchedRules,
      evaluatedLayers,
      effectiveAt,
    };
  }
  if (hasMask) {
    return {
      policyVersion,
      engine: 'node_pdp',
      decision: 'filtered',
      reasonCode: 'MASK_REQUIRED',
      matchedRules,
      evaluatedLayers,
      effectiveAt,
    };
  }
  if (hasAllow) {
    return {
      policyVersion,
      engine: 'node_pdp',
      decision: 'allow',
      reasonCode: 'EXPLICIT_ALLOW',
      matchedRules,
      evaluatedLayers,
      effectiveAt,
    };
  }
  return {
    policyVersion,
    engine: 'node_pdp',
    decision: 'deny',
    reasonCode: 'DEFAULT_DENY',
    matchedRules,
    evaluatedLayers,
    effectiveAt,
  };
}
