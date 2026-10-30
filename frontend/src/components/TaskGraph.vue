<script setup>
// Radial exploration-graph renderer for the task workspace.
//
// The backend only stores nodes + edges, so the layout is computed here: BFS
// depth from the goal node(s), depth 0 in the middle, deeper levels on rings.
// It keeps the graph readable for the small graphs an engagement produces and
// avoids pulling in a layout library.
import { computed } from 'vue'

const props = defineProps({
  graph: { type: Object, default: () => ({ nodes: [], edges: [] }) },
  selectedId: { type: String, default: '' },
})
const emit = defineEmits(['select'])

const WIDTH = 820
const HEIGHT = 420
const CENTER_X = WIDTH / 2
const CENTER_Y = HEIGHT / 2 - 6
const MAX_RADIUS = 178
const NODE_RADIUS = 7

const kinds = [
  { key: 'goal', label: '目标', color: '#63e6be' },
  { key: 'intent', label: '意图', color: '#7cc4ff' },
  { key: 'fact', label: '事实', color: '#ffd166' },
  { key: 'finding', label: '发现', color: '#ff6b6b' },
  { key: 'hint', label: '提示', color: '#b28dff' },
]
const kindMap = Object.fromEntries(kinds.map((k) => [k.key, k]))
const markerId = `tg-arrow-${Math.random().toString(36).slice(2, 9)}`

const nodes = computed(() =>
  Array.isArray(props.graph?.nodes) ? props.graph.nodes.filter((node) => node && node.id) : [],
)
const edges = computed(() =>
  Array.isArray(props.graph?.edges)
    ? props.graph.edges.filter((edge) => edge && edge.src && edge.dst)
    : [],
)

function colorOf(kind) {
  return kindMap[kind]?.color || '#7c959c'
}
function kindLabelOf(kind) {
  return kindMap[kind]?.label || kind || '节点'
}
function truncate(value, max) {
  const text = String(value ?? '')
  return text.length > max ? `${text.slice(0, max)}…` : text
}
function edgeEndpoints(from, to) {
  const dx = to.x - from.x
  const dy = to.y - from.y
  const distance = Math.hypot(dx, dy)
  if (!distance) return null
  const ux = dx / distance
  const uy = dy / distance
  return {
    x1: from.x + ux * (NODE_RADIUS + 2),
    y1: from.y + uy * (NODE_RADIUS + 2),
    x2: to.x - ux * (NODE_RADIUS + 6),
    y2: to.y - uy * (NODE_RADIUS + 6),
  }
}

const layout = computed(() => {
  const list = nodes.value
  if (!list.length) return { nodes: [], edges: [] }

  const ids = new Set(list.map((node) => node.id))
  const adjacency = new Map()
  for (const node of list) adjacency.set(node.id, [])
  for (const edge of edges.value) {
    if (!ids.has(edge.src) || !ids.has(edge.dst)) continue
    adjacency.get(edge.src).push(edge.dst)
    adjacency.get(edge.dst).push(edge.src)
  }

  // Depth assignment: BFS from goal nodes (or true roots when no goal exists).
  const depth = new Map()
  const queue = []
  const goals = list.filter((node) => node.kind === 'goal')
  const roots = goals.length
    ? goals
    : list.filter((node) => !edges.value.some((edge) => edge.dst === node.id))
  for (const node of roots.length ? roots : list.slice(0, 1)) {
    if (depth.has(node.id)) continue
    depth.set(node.id, 0)
    queue.push(node.id)
  }
  for (let index = 0; index < queue.length; index += 1) {
    const current = queue[index]
    const currentDepth = depth.get(current) || 0
    for (const next of adjacency.get(current) || []) {
      if (depth.has(next)) continue
      depth.set(next, currentDepth + 1)
      queue.push(next)
    }
  }

  let maxDepth = 0
  for (const value of depth.values()) maxDepth = Math.max(maxDepth, value)
  const looseDepth = maxDepth + 1
  let hasLoose = false
  for (const node of list) {
    if (depth.has(node.id)) continue
    depth.set(node.id, looseDepth)
    hasLoose = true
  }
  if (hasLoose) maxDepth = looseDepth

  const rings = new Map()
  for (const node of list) {
    const level = depth.get(node.id) || 0
    if (!rings.has(level)) rings.set(level, [])
    rings.get(level).push(node)
  }

  const positions = new Map()
  for (const [level, group] of rings) {
    const count = group.length
    // Multiple unconnected goals get a tiny ring so they do not overlap.
    const radius = level === 0 ? (count > 1 ? 46 : 0) : Math.min(MAX_RADIUS, 96 * level)
    const offset = -Math.PI / 2 + level * 0.55
    group.forEach((node, index) => {
      const angle = count === 1 && level === 0 ? 0 : offset + (Math.PI * 2 * index) / count
      positions.set(node.id, {
        x: CENTER_X + radius * Math.cos(angle),
        y: CENTER_Y + radius * Math.sin(angle),
      })
    })
  }

  const placedNodes = list.map((node) => {
    const position = positions.get(node.id) || { x: CENTER_X, y: CENTER_Y }
    return {
      node,
      x: position.x,
      y: position.y,
      color: colorOf(node.kind),
      kindLabel: kindLabelOf(node.kind),
      status: node.status || '',
      label: truncate(node.title || node.id, 13),
    }
  })

  const placedEdges = []
  for (const edge of edges.value) {
    const from = positions.get(edge.src)
    const to = positions.get(edge.dst)
    if (!from || !to) continue
    const points = edgeEndpoints(from, to)
    if (!points) continue
    placedEdges.push({
      key: `${edge.src}->${edge.dst}:${edge.rel || ''}`,
      ...points,
      rel: edge.rel || '',
    })
  }

  return { nodes: placedNodes, edges: placedEdges }
})

const selectedNode = computed(() => props.selectedId || '')
function onNodeClick(node) {
  emit('select', node)
}
</script>

<template>
  <div class="graph-wrap">
    <div v-if="!nodes.length" class="empty" style="height: 420px">
      <span class="big">◇</span>
      <div>探索图谱尚未生成</div>
      <div class="hint">智能体推进任务后会在这里展开目标、意图与发现。</div>
    </div>

    <svg
      v-else
      :viewBox="`0 0 ${WIDTH} ${HEIGHT}`"
      preserveAspectRatio="xMidYMid meet"
      role="img"
      aria-label="任务探索图谱"
    >
      <defs>
        <marker
          :id="markerId"
          viewBox="0 0 8 8"
          markerWidth="7"
          markerHeight="7"
          refX="6.4"
          refY="4"
          orient="auto"
        >
          <path d="M0,0 L8,4 L0,8 Z" fill="rgba(169,191,197,.55)" />
        </marker>
      </defs>

      <g class="edges">
        <line
          v-for="edge in layout.edges"
          :key="edge.key"
          :x1="edge.x1"
          :y1="edge.y1"
          :x2="edge.x2"
          :y2="edge.y2"
          :marker-end="`url(#${markerId})`"
        >
          <title>{{ edge.rel || '关系' }}</title>
        </line>
      </g>

      <g class="nodes">
        <g
          v-for="item in layout.nodes"
          :key="item.node.id"
          class="gnode"
          :class="{ selected: selectedNode === item.node.id }"
          :data-status="item.status"
          @click="onNodeClick(item.node)"
        >
          <title>
            {{ item.kindLabel }} · {{ item.node.title || item.node.id
            }}{{ item.node.status ? ` · ${item.node.status}` : '' }}
          </title>
          <circle
            :cx="item.x"
            :cy="item.y"
            :r="NODE_RADIUS"
            :fill="item.color"
            fill-opacity="0.22"
            :stroke="item.color"
            stroke-width="1.6"
          />
          <circle :cx="item.x" :cy="item.y" r="2.2" :fill="item.color" />
          <text :x="item.x" :y="item.y + 20" text-anchor="middle">{{ item.label }}</text>
        </g>
      </g>
    </svg>

    <div class="graph-legend">
      <span v-for="kind in kinds" :key="kind.key">
        <i :style="{ background: kind.color }" />{{ kind.label }}
      </span>
    </div>
  </div>
</template>

<style scoped>
.edges line {
  stroke: rgba(124, 196, 255, 0.28);
  stroke-width: 1.2;
}
.gnode {
  cursor: pointer;
}
.gnode text {
  fill: #a9bfc5;
  font-size: 10.5px;
  paint-order: stroke;
  stroke: rgba(11, 20, 24, 0.85);
  stroke-width: 3px;
}
.gnode circle {
  transition: stroke-width 0.15s, fill-opacity 0.15s;
}
.gnode:hover circle:first-of-type {
  stroke-width: 2.6;
  fill-opacity: 0.36;
}
.gnode:hover text {
  fill: #e6f1f3;
}
.gnode.selected circle:first-of-type {
  stroke-width: 3;
  fill-opacity: 0.46;
}
.gnode.selected text {
  fill: #63e6be;
}
.gnode[data-status="done"] {
  opacity: 0.62;
}
.gnode[data-status="blocked"] circle:first-of-type {
  stroke: #ff6b6b;
}
.gnode[data-status="open"] circle:first-of-type {
  stroke-dasharray: 3 2;
}
</style>
