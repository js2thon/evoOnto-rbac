export type OntologyProposalFamily = 'terms' | 'mappings' | 'relations' | 'constraints';

export interface SaveOntologyChangeInput {
  family: OntologyProposalFamily;
  operation: 'upsert' | 'delete';
  record: Record<string, unknown>;
  reason: string;
  publishImmediately: boolean;
}

export interface NodePos {
  x: number;
  y: number;
}

export function getTermTypeStyle(type?: string): {
  label: string;
  stroke: string;
  fill: string;
  text: string;
  dotColor: string;
} {
  const low = (type || 'term').toLowerCase();
  if (low.includes('metric') || low.includes('measure') || low.includes('kpi')) {
    return {
      label: '指标',
      stroke: '#16a34a',
      fill: '#f0fdf4',
      text: '#15803d',
      dotColor: 'bg-emerald-600',
    };
  }
  if (low.includes('entity') || low.includes('class') || low.includes('table')) {
    return {
      label: '实体',
      stroke: '#0f172a',
      fill: '#f8fafc',
      text: '#0f172a',
      dotColor: 'bg-slate-900',
    };
  }
  if (low.includes('attr') || low.includes('dim') || low.includes('prop')) {
    return {
      label: '属性',
      stroke: '#d97706',
      fill: '#fffbeb',
      text: '#b45309',
      dotColor: 'bg-amber-600',
    };
  }
  return {
    label: type || '概念',
    stroke: '#475569',
    fill: '#f8fafc',
    text: '#334155',
    dotColor: 'bg-slate-500',
  };
}

export function truncateText(value: string, max: number): string {
  const s = String(value || '');
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

export function slugifyId(prefix: string, raw: string): string {
  const cleaned = raw
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 32);
  return `${prefix}_${cleaned || Date.now().toString(36)}`;
}

/**
 * Deterministic radial/layered layout so graphs render predictably without random jitter.
 * Entities sit closer to the center, metrics in an outer ring, attributes around the rim.
 */
export function computeDeterministicGraphLayout(
  nodeIds: string[],
  nodeTypes: Map<string, string>,
  width: number,
  height: number
): Record<string, NodePos> {
  const positions: Record<string, NodePos> = {};
  if (nodeIds.length === 0) return positions;

  const cx = width / 2;
  const cy = height / 2;

  if (nodeIds.length === 1) {
    positions[nodeIds[0]] = { x: cx, y: cy };
    return positions;
  }

  const entities: string[] = [];
  const metrics: string[] = [];
  const others: string[] = [];
  for (const id of nodeIds) {
    const t = (nodeTypes.get(id) || '').toLowerCase();
    if (t.includes('entity') || t.includes('class')) entities.push(id);
    else if (t.includes('metric') || t.includes('measure')) metrics.push(id);
    else others.push(id);
  }

  const rings: { ids: string[]; rx: number; ry: number; phase: number }[] = [];
  const maxRx = Math.max(180, width * 0.39);
  const maxRy = Math.max(140, height * 0.37);

  if (entities.length > 0 && (metrics.length > 0 || others.length > 0)) {
    rings.push({ ids: entities, rx: maxRx * 0.42, ry: maxRy * 0.42, phase: -Math.PI / 2 });
    const outer = [...metrics, ...others];
    rings.push({ ids: outer, rx: maxRx, ry: maxRy, phase: -Math.PI / 2 + Math.PI / Math.max(outer.length, 4) });
  } else {
    rings.push({ ids: nodeIds, rx: maxRx * 0.85, ry: maxRy * 0.85, phase: -Math.PI / 2 });
  }

  for (const ring of rings) {
    const count = ring.ids.length;
    if (count === 1 && ring === rings[0]) {
      positions[ring.ids[0]] = { x: cx, y: cy };
      continue;
    }
    ring.ids.forEach((id, i) => {
      const angle = ring.phase + (2 * Math.PI * i) / count;
      positions[id] = {
        x: Math.round(cx + Math.cos(angle) * ring.rx),
        y: Math.round(cy + Math.sin(angle) * ring.ry),
      };
    });
  }

  return positions;
}

/** Light force relaxation for cleaner separation without jittering on every render. */
export function relaxNodePositions(
  initial: Record<string, NodePos>,
  edges: { source: string; target: string }[],
  width: number,
  height: number,
  iterations = 48
): Record<string, NodePos> {
  const ids = Object.keys(initial);
  if (ids.length <= 2) return initial;

  const pos: Record<string, NodePos> = {};
  for (const id of ids) {
    pos[id] = { ...initial[id] };
  }

  const padX = 96;
  const padY = 58;
  const idealRepulse = 155;

  for (let iter = 0; iter < iterations; iter++) {
    const disp: Record<string, NodePos> = {};
    for (const id of ids) disp[id] = { x: 0, y: 0 };

    // Repulsion between all node pairs
    for (let i = 0; i < ids.length; i++) {
      for (let j = i + 1; j < ids.length; j++) {
        const a = pos[ids[i]];
        const b = pos[ids[j]];
        const dx = a.x - b.x || 1;
        const dy = a.y - b.y || 1;
        const dist = Math.hypot(dx, dy) || 1;
        if (dist < idealRepulse * 1.8) {
          const force = ((idealRepulse * idealRepulse) / dist) * 0.16;
          const fx = (dx / dist) * force;
          const fy = (dy / dist) * force;
          disp[ids[i]].x += fx;
          disp[ids[i]].y += fy;
          disp[ids[j]].x -= fx;
          disp[ids[j]].y -= fy;
        }
      }
    }

    // Gentle attraction along edges
    for (const e of edges) {
      if (!pos[e.source] || !pos[e.target] || e.source === e.target) continue;
      const a = pos[e.source];
      const b = pos[e.target];
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const dist = Math.hypot(dx, dy) || 1;
      const targetLen = 190;
      const force = (dist - targetLen) * 0.035;
      const fx = (dx / dist) * force;
      const fy = (dy / dist) * force;
      disp[e.source].x += fx;
      disp[e.source].y += fy;
      disp[e.target].x -= fx;
      disp[e.target].y -= fy;
    }

    for (const id of ids) {
      const dx = Math.max(-18, Math.min(18, disp[id].x));
      const dy = Math.max(-18, Math.min(18, disp[id].y));
      pos[id].x = Math.max(padX, Math.min(width - padX, pos[id].x + dx));
      pos[id].y = Math.max(padY, Math.min(height - padY, pos[id].y + dy));
    }
  }

  return pos;
}
