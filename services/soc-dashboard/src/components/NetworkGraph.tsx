// Hand-rolled force layout on a <canvas>, not a graph library — the graph
// here is small (dozens of nodes, see data_store.py's network_graph()) and
// a full library like d3-force or vis-network would be a heavy dependency
// for something a ~60-line simulation loop covers completely. Physics runs
// once per data change and settles via simple velocity damping, not a
// continuous animation loop, to keep CPU use flat when the tab is idle.

import { useEffect, useRef } from "react";
import type { NetworkGraph as NetworkGraphData } from "../types";

interface SimNode {
  id: string;
  label: string;
  type: "host" | "remote";
  risk: number;
  x: number;
  y: number;
  vx: number;
  vy: number;
}

const COLORS = {
  host: "#6ea8d8",
  remote: "#94a3b8",
  suspicious: "#e0475c",
  edge: "#2a3644",
};

export function NetworkGraph({ graph, loading }: { graph: NetworkGraphData; loading: boolean }) {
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
      ...n,
      x: width / 2 + (Math.random() - 0.5) * 100,
      y: height / 2 + (Math.random() - 0.5) * 100,
      vx: 0,
      vy: 0,
    }));
    const nodeById = new Map(nodes.map((n) => [n.id, n]));

    let frame = 0;
    let raf: number;

    const tick = () => {
      frame += 1;
      // Repulsion between all node pairs.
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
      // Attraction along edges.
      for (const edge of graph.edges) {
        const a = nodeById.get(edge.source);
        const b = nodeById.get(edge.target);
        if (!a || !b) continue;
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const dist = Math.max(Math.sqrt(dx * dx + dy * dy), 1);
        const force = (dist - 120) * 0.01;
        const fx = (dx / dist) * force;
        const fy = (dy / dist) * force;
        a.vx += fx;
        a.vy += fy;
        b.vx -= fx;
        b.vy -= fy;
      }
      // Centering + damping + integrate.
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
        ctx.strokeStyle = edge.suspicious ? COLORS.suspicious : COLORS.edge;
        ctx.globalAlpha = edge.suspicious ? 0.9 : 0.5;
        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        ctx.lineTo(b.x, b.y);
        ctx.stroke();
      }
      ctx.globalAlpha = 1;

      for (const n of nodes) {
        const radius = n.type === "host" ? 8 : 5 + Math.min(n.risk / 20, 5);
        ctx.beginPath();
        ctx.arc(n.x, n.y, radius, 0, Math.PI * 2);
        ctx.fillStyle = n.risk >= 65 ? COLORS.suspicious : n.type === "host" ? COLORS.host : COLORS.remote;
        ctx.fill();
        if (n.type === "host") {
          ctx.font = "10px ui-monospace, monospace";
          ctx.fillStyle = "#cbd5e1";
          ctx.textAlign = "center";
          ctx.fillText(n.label, n.x, n.y - radius - 4);
        }
      }

      if (frame < 240) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);

    return () => cancelAnimationFrame(raf);
  }, [graph]);

  return (
    <div className="panel">
      <div className="panel-title">Live Network Graph</div>
      <div className="px-4 pb-4">
        {loading && graph.nodes.length === 0 ? (
          <div className="h-80 animate-pulse rounded bg-base-800" />
        ) : graph.nodes.length === 0 ? (
          <p className="py-6 text-center text-sm text-base-500">No network activity observed.</p>
        ) : (
          <canvas ref={canvasRef} className="h-80 w-full rounded bg-base-850" />
        )}
        <div className="mt-2 flex gap-4 text-xs text-base-400">
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full" style={{ background: COLORS.host }} /> host
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full" style={{ background: COLORS.remote }} /> remote
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full" style={{ background: COLORS.suspicious }} /> high risk
          </span>
        </div>
      </div>
    </div>
  );
}
