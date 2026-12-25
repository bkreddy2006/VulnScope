import React from "react";
import { Loader2 } from "lucide-react";

export const LoadingState: React.FC<{ label?: string }> = ({ label = "Loading data..." }) => (
  <div className="flex flex-col items-center justify-center py-20 text-slate-400">
    <Loader2 className="w-6 h-6 animate-spin text-accent mb-3" />
    <p className="text-sm">{label}</p>
  </div>
);

export const EmptyState: React.FC<{
  icon: React.ReactNode;
  title: string;
  description: string;
  action?: React.ReactNode;
}> = ({ icon, title, description, action }) => (
  <div className="panel flex flex-col items-center justify-center text-center py-14 px-6">
    <div className="w-11 h-11 rounded-lg bg-elevated border border-border flex items-center justify-center text-slate-400 mb-4">
      {icon}
    </div>
    <h3 className="text-base font-semibold text-slate-100 mb-1.5">{title}</h3>
    <p className="text-sm text-slate-400 max-w-md mb-5">{description}</p>
    {action}
  </div>
);

export const formatDateTime = (iso: string | null | undefined): string => {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
};
