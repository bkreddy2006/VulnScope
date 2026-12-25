import React from "react";
import { CheckCircle2, Clock, Loader2, MinusCircle, XCircle, AlertTriangle } from "lucide-react";

const STATUS_CONFIG: Record<string, { label: string; style: string; icon: React.ReactNode }> = {
  queued: {
    label: "Queued",
    style: "bg-slate-500/15 text-slate-300 border-slate-500/30",
    icon: <Clock className="w-3.5 h-3.5" />,
  },
  pending: {
    label: "Pending",
    style: "bg-slate-500/15 text-slate-400 border-slate-500/25",
    icon: <Clock className="w-3.5 h-3.5" />,
  },
  running: {
    label: "Running",
    style: "bg-sky-500/15 text-sky-400 border-sky-500/30",
    icon: <Loader2 className="w-3.5 h-3.5 animate-spin" />,
  },
  completed: {
    label: "Completed",
    style: "bg-emerald-500/15 text-emerald-400 border-emerald-500/30",
    icon: <CheckCircle2 className="w-3.5 h-3.5" />,
  },
  failed: {
    label: "Failed",
    style: "bg-red-500/15 text-red-400 border-red-500/30",
    icon: <XCircle className="w-3.5 h-3.5" />,
  },
  cancelled: {
    label: "Cancelled",
    style: "bg-amber-500/15 text-amber-400 border-amber-500/30",
    icon: <MinusCircle className="w-3.5 h-3.5" />,
  },
  skipped: {
    label: "Skipped",
    style: "bg-slate-500/15 text-slate-400 border-slate-500/30",
    icon: <MinusCircle className="w-3.5 h-3.5" />,
  },
  unavailable: {
    label: "Unavailable",
    style: "bg-amber-500/15 text-amber-400 border-amber-500/30",
    icon: <AlertTriangle className="w-3.5 h-3.5" />,
  },
};

export const StatusBadge: React.FC<{ status: string }> = ({ status }) => {
  const cfg = STATUS_CONFIG[status.toLowerCase()] || {
    label: status,
    style: "bg-slate-500/15 text-slate-300 border-slate-500/30",
    icon: null,
  };
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded text-xs font-medium border whitespace-nowrap ${cfg.style}`}
    >
      {cfg.icon}
      {cfg.label}
    </span>
  );
};
