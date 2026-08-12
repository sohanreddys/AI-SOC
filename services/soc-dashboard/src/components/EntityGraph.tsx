// Same hand-rolled force layout as NetworkGraph.tsx (a full graph library
// would be overkill for the dozens-of-nodes scale ueba_reader.py's
// entity_graph() returns), generalized here for UEBA's six entity types
// instead of NetworkGraph's host/remote pair -- each node is colored by
// entity_type and sized/highlighted by that entity's own real risk score
// (see ueba_engine/engine.py's `_record_relationships`, the real
// co-occurrence data every edge here comes from).

import { useEffect, useRef } from "react";
import type { UEBAEntityGraph, UEBAEntityType } from "../types";

interface SimNode {
  id: string;
  entityType: UEBAEntityType;
  entityId: string;
  risk: number;
  x: number;
  y: number;
  vx: number;
  vy: number;
}

const TYPE_COLORS: Record<UEBAEntityType, string> = {
  user: "#e2823a",
  device: "#4d8fc4",
  host: "#6ea8d8",
  process: "#8b7fd6",
  application: "#5fb488",
  network_destination: "#94a3b8",
};

const SUSPICIOUS = "#e0475c";
const EDGE_COLOR = "#2a3644";

export function EntityGraph({ graph, loading }: { graph: UEBAEntityGraph; loading: boolean }) {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas || graph.nodes.length === 0) return;

    const width = canvas.clientWidth;
    const height = canvas.clientHeight;
    canvas.width = width * devicePixelRatio;
    canvas.height = height * devicePixelRatio;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.scale(devicePixelRatio, devicePixelRatio);

    const nodes: SimNode[] = graph.nodes.map((n) => ({
      id: n.id, entityType: n.entity_type, entityId: n.entity_id, risk: n.total_score,
      x: width / 2 + (Math.random() - 0.5) * 100,
      y: height / 2 + (Math.random() - 0.5) * 100,
      vx: 0, vy: 0,
    }));
    const nodeById = new Map(nodes.map((n) => [n.id, n]));

    let frame = 0;
    let raf: number;

    const tick = () => {
      frame += 1;
      for (let i = 0; i < nodes.length; i++) {
        for (let j = i + 1; j < nodes.length; j++) {
          const a = nodes[i];
          const b = nodes[j];
          const dx = a.x - b.x;
          const dy = a.y - b.y;
          const distSq = Math.max(dx * dx + dy * dy, 1);
          const force = 1400 / distSq;
          const dist = Math.sqrt(distSq);
          const fx = (dx / dist) * force;
          const fy = (dy / dist) * force;
          a.vx += fx;
          a.vy += fy;
          b.vx -= fx;
          b.vy -= fy;
        }
      }
      for (const edge of graph.edges) {
        const a = nodeById.get(edge.source);
        const b = nodeById.get(edge.target);
        if (!a || !b) continue;
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const dist = Math.max(Math.sqrt(dx * dx + dy * dy), 1);
        const force = (dist - 110) * 0.01;
        const fx = (dx / dist) * force;
        const fy = (dy / dist) * force;
        a.vx += fx;
        a.vy += fy;
        b.vx -= fx;
        b.vy -= fy;
      }
      for (const n of nodes) {
        n.vx += (width / 2 - n.x) * 0.002;
        n.vy += (height / 2 - n.y) * 0.002;
        n.vx *= 0.85;
        n.vy *= 0.85;
        n.x += n.vx;
        n.y += n.vy;
        n.x = Math.min(Math.max(n.x, 20), width - 20);
        n.y = Math.min(Math.max(n.y, 20), height - 20);
      }

      ctx.clearRect(0, 0, width, height);

      ctx.lineWidth = 1;
      for (const edge of graph.edges) {
        const a = nodeById.get(edge.source);
        const b = nodeById.get(edge.target);
        if (!a || !b) continue;
        ctx.strokeStyle = EDGE_COLOR;
        ctx.globalAlpha = Math.min(0.75, 0.25 + edge.weight * 0.03);
        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        ctx.lineTo(b.x, b.y);
        ctx.stroke();
      }
      ctx.globalAlpha = 1;

      for (const n of nodes) {
        const radius = 5 + Math.min(n.risk / 15, 6);
        ctx.beginPath();
        ctx.arc(n.x, n.y, radius, 0, Math.PI * 2);
        ctx.fillStyle = n.risk >= 40 ? SUSPICIOUS : TYPE_COLORS[n.entityType];
        ctx.fill();
        if (n.entityType === "user" || n.entityType === "host") {
          ctx.font = "10px ui-monospace, monospace";
          ctx.fillStyle = "#cbd5e1";
          ctx.textAlign = "center";
          ctx.fillText(n.entityId, n.x, n.y - radius - 4);
        }
      }

      if (frame < 240) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);

    return () => cancelAnimationFrame(raf);
  }, [graph]);

  return (
    <div className="panel">
      <div className="panel-title">Entity Relationship Graph</div>
      <div className="px-4 pb-4">
        {loading && graph.nodes.length === 0 ? (
          <div className="h-80 animate-pulse rounded bg-base-800" />
        ) : graph.nodes.length === 0 ? (
          <p className="py-6 text-center text-sm text-base-500">No entity relationships observed yet.</p>
        ) : (
          <canvas ref={canvasRef} className="h-80 w-full rounded bg-base-850" />
        )}
        <div className="mt-2 flex flex-wrap gap-3 text-xs text-base-400">
          {(Object.entries(TYPE_COLORS) as [UEBAEntityType, string][]).map(([type, color]) => (
            <span key={type} className="flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full" style={{ background: color }} /> {type.replace("_", " ")}
            </span>
          ))}
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full" style={{ background: SUSPICIOUS }} /> high risk (40+)
          </span>
        </div>
      </div>
    </div>
  );
}
