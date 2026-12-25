import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { FileText, Download, Eye, Radar } from "lucide-react";
import { getApiErrorMessage, reportsApi, scansApi } from "../services/api";
import type { Scan } from "../types";
import { StatusBadge } from "../components/StatusBadge";
import { EmptyState, LoadingState, formatDateTime } from "../components/Common";
import { useToast } from "../hooks/useToast";

export const ReportsPage: React.FC = () => {
  const { showToast } = useToast();
  const [scans, setScans] = useState<Scan[]>([]);
  const [loading, setLoading] = useState(true);
  const [generatingId, setGeneratingId] = useState<number | null>(null);

  useEffect(() => {
    scansApi
      .list({ page: 1, page_size: 50, sort_by: "created_at", sort_order: "desc" })
      .then((res) => setScans(res.items.filter((s) => !["queued", "running"].includes(s.status))))
      .catch((err) => showToast(getApiErrorMessage(err, "Failed to load reportable scans."), "error"))
      .finally(() => setLoading(false));
  }, [showToast]);

  const handleDownload = async (scanId: number) => {
    setGeneratingId(scanId);
    try {
      await reportsApi.downloadPdf(scanId);
      showToast(`Generated & downloaded PDF report for Scan #${scanId}.`, "success");
    } catch (err) {
      showToast(getApiErrorMessage(err, "PDF report generation failed."), "error");
    } finally {
      setGeneratingId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-100">PDF Security Reports</h1>
        <p className="text-sm text-slate-400 mt-0.5">
          Generate formal ReportLab PDF assessment reports containing executive summary, severity
          charts, technical evidence, remediation, limitations, and authorization disclaimer.
        </p>
      </div>

      {loading ? (
        <LoadingState label="Loading reportable assessments..." />
      ) : scans.length === 0 ? (
        <EmptyState
          icon={<FileText className="w-5 h-5" />}
          title="No completed assessments ready for reporting"
          description="Complete a vulnerability assessment to generate a downloadable PDF security report."
          action={
            <Link to="/scans/new" className="btn-primary">
              <Radar className="w-4 h-4" /> Start New Scan
            </Link>
          }
        />
      ) : (
        <div className="grid grid-cols-1 gap-4">
          {scans.map((scan) => {
            const s = scan.severity_summary;
            return (
              <div
                key={scan.id}
                className="panel p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4"
              >
                <div className="space-y-2 min-w-0">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span className="font-mono text-xs font-semibold text-slate-300">
                      Scan #{scan.id}
                    </span>
                    <StatusBadge status={scan.status} />
                    <span className="text-xs text-slate-500">
                      {formatDateTime(scan.completed_at || scan.created_at)}
                    </span>
                  </div>
                  <div className="font-mono text-sm text-sky-300 truncate">{scan.target_url}</div>
                  <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
                    <span>
                      <strong className="text-slate-200">{scan.total_findings}</strong> total finding(s):
                    </span>
                    <span className="text-red-400 font-mono">{s.Critical} Critical</span>
                    <span>·</span>
                    <span className="text-orange-400 font-mono">{s.High} High</span>
                    <span>·</span>
                    <span className="text-amber-400 font-mono">{s.Medium} Medium</span>
                    <span>·</span>
                    <span className="text-sky-400 font-mono">{s.Low} Low</span>
                    <span>·</span>
                    <span className="text-slate-300 font-mono">{s.Informational} Info</span>
                  </div>
                </div>

                <div className="flex items-center gap-2.5 shrink-0">
                  <Link to={`/scans/${scan.id}`} className="btn-secondary">
                    <Eye className="w-4 h-4" /> View Findings
                  </Link>
                  <button
                    onClick={() => handleDownload(scan.id)}
                    disabled={generatingId === scan.id}
                    className="btn-primary"
                  >
                    <Download className="w-4 h-4" />
                    <span>
                      {generatingId === scan.id ? "Generating..." : "Download PDF"}
                    </span>
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
