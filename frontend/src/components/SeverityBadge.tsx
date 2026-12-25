import React from "react";
import type { Severity } from "../types";

const BADGE_MAP: Record<Severity, string> = {
  Critical: "bg-red-500/15 text-red-400 border-red-500/30",
  High: "bg-orange-500/15 text-orange-400 border-orange-500/30",
  Medium: "bg-amber-500/15 text-amber-400 border-amber-500/30",
  Low: "bg-sky-500/15 text-sky-400 border-sky-500/30",
  Informational: "bg-slate-500/15 text-slate-300 border-slate-500/30",
};

export const SEVERITY_HEX: Record<Severity, string> = {
  Critical: "#ef4444",
  High: "#f97316",
  Medium: "#f59e0b",
  Low: "#38bdf8",
  Informational: "#64748b",
};

export const SeverityBadge: React.FC<{ severity: string; className?: string }> = ({
  severity,
  className = "",
}) => {
  const style = BADGE_MAP[severity as Severity] || BADGE_MAP.Informational;
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-semibold border tracking-wide whitespace-nowrap ${style} ${className}`}
    >
      {severity}
    </span>
  );
};
