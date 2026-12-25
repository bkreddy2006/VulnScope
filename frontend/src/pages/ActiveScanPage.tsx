import React, { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  ArrowLeft,
  Download,
  StopCircle,
  Clock,
  ShieldCheck,
  AlertCircle,
  ExternalLink,
} from "lucide-react";
import { getApiErrorMessage, reportsApi, scansApi } from "../services/api";
import type { Finding, Scan } from "../types";
import { StatusBadge } from "../components/StatusBadge";
import { SeverityBadge } from "../components/SeverityBadge";
import { LoadingState, formatDateTime } from "../components/Common";
import { useToast } from "../hooks/useToast";

export const ActiveScanPage: React.FC = () => {
  const { scanId } = useParams();
  const id = Number(scanId);
  const { showToast } = useToast();

  const [scan, setScan] = useState<Scan | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [cancelling, setCancelling] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [nowMs, setNowMs] = useState(Date.now());

  const fetchData = useCallback(async () => {
    if (!id || Number.isNaN(id)) return;
    try {
      const [scanRes, findingsRes] = await Promise.all([
        scansApi.get(id),
        scansApi.getFindings(id, { page: 1, page_size: 100 }),
      ]);
      setScan(scanRes);
      setFindings(findingsRes.items);
      setError(null);
    } catch (err) {
      setError(getApiErrorMessage(err, "Failed to load scan details."));
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    fetchData();
  }, [fetchData]);

  // Poll backend for genuine real-time scanner progress while queued or running.
  useEffect(() => {
    if (!scan || !["queued", "running"].includes(scan.status)) return;
    const interval = window.setInterval(fetchData, 1500);
    const clock = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => {
      window.clearInterval(interval);
      window.clearInterval(clock);
    };
  }, [scan?.status, fetchData]);

  const handleCancel = async () => {
    if (!scan) return;
    setCancelling(true);
    try {
      const updated = await scansApi.cancel(scan.id);
      setScan(updated);
      showToast("Cancellation requested for this scan.", "info");
    } catch (err) {
      showToast(getApiErrorMessage(err, "Unable to cancel scan."), "error");
    } finally {
      setCancelling(false);
    }
  };

  const handleDownloadPdf = async () => {
    if (!scan) return;
    setDownloading(true);
    try {
      await reportsApi.downloadPdf(scan.id);
      showToast("PDF security report downloaded.", "success");
    } catch (err) {
      showToast(getApiErrorMessage(err, "Failed to generate PDF report."), "error");
    } finally {
      setDownloading(false);
    }
  };

  if (loading) return <LoadingState label="Loading scan telemetry..." />;
  if (error || !scan) {
    return (
      <div className="panel p-8 text-center">
        <AlertCircle className="w-8 h-8 text-red-400 mx-auto mb-3" />
        <p className="text-sm text-red-200 mb-4">{error || "Scan not found."}</p>
        <Link to="/scans" className="btn-secondary">
          <ArrowLeft className="w-4 h-4" /> Back to Scan History
        </Link>
      </div>
    );
  }

  const isActive = scan.status === "queued" || scan.status === "running";
  const startRef = scan.started_at ? new Date(scan.started_at).getTime() : new Date(scan.created_at).getTime();
  const endRef = scan.completed_at ? new Date(scan.completed_at).getTime() : nowMs;
  const elapsedSec = Math.max(0, Math.floor((endRef - startRef) / 1000));
  const modules = Object.values(scan.module_statuses || {});

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div className="min-w-0">
          <Link to="/scans" className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-slate-200 mb-2">
            <ArrowLeft className="w-3.5 h-3.5" /> Scan History
          </Link>
          <div className="flex flex-wrap items-center gap-3">
            <h1 className="text-2xl font-bold tracking-tight text-slate-100">Scan #{scan.id}</h1>
            <StatusBadge status={scan.status} />
            <span className="text-xs px-2 py-0.5 rounded bg-elevated border border-border text-slate-300 font-mono">
              {scan.scan_mode === "local_lab" ? "LOCAL LAB" : "PUBLIC"}
            </span>
          </div>
          <p className="font-mono text-sm text-sky-300 mt-1 break-all">{scan.target_url}</p>
        </div>

        <div className="flex items-center gap-2.5 shrink-0">
          {isActive ? (
            <button
              id="btn-cancel-scan"
              onClick={handleCancel}
              disabled={cancelling}
              className="btn-danger"
            >
              <StopCircle className="w-4 h-4" />
              <span>{cancelling ? "Cancelling..." : "Cancel Scan"}</span>
            </button>
          ) : (
            <button
              id="btn-download-pdf"
              onClick={handleDownloadPdf}
              disabled={downloading}
              className="btn-primary"
            >
              <Download className="w-4 h-4" />
              <span>{downloading ? "Generating..." : "Download PDF Report"}</span>
            </button>
          )}
        </div>
      </div>

      {/* Progress Card */}
      <div className="panel p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4 text-sm">
          <div className="flex items-center gap-5 text-xs text-slate-400">
            <span className="flex items-center gap-1.5">
              <Clock className="w-3.5 h-3.5" />
              Elapsed: <strong className="text-slate-200 font-mono">{elapsedSec}s</strong>
            </span>
            <span className="flex items-center gap-1.5">
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
              Auth recorded: <strong className="text-slate-200">{formatDateTime(scan.authorization_timestamp)}</strong>
            </span>
          </div>
          <div className="font-mono text-sm font-semibold text-accent">{scan.progress}%</div>
        </div>

        <div className="w-full h-2.5 bg-canvas rounded-full overflow-hidden border border-border">
          <div
            className={`h-full transition-all duration-300 ${
              scan.status === "failed"
                ? "bg-red-500"
                : scan.status === "cancelled"
                ? "bg-amber-500"
                : "bg-accent"
            }`}
            style={{ width: `${Math.min(100, Math.max(0, scan.progress))}%` }}
          />
        </div>

        {scan.error_message && (
          <div className="rounded-md bg-red-500/10 border border-red-500/30 px-3.5 py-2 text-xs text-red-300">
            {scan.error_message}
          </div>
        )}

        {/* Severity summary strip */}
        <div className="grid grid-cols-5 gap-2 pt-1">
          {(["Critical", "High", "Medium", "Low", "Informational"] as const).map((sev) => (
            <div key={sev} className="bg-canvas/70 border border-border rounded-md px-3 py-2 text-center">
              <div className="text-lg font-bold font-mono text-slate-100">
                {scan.severity_summary[sev] || 0}
              </div>
              <div className="text-[10px] uppercase tracking-wider text-slate-400">{sev}</div>
            </div>
          ))}
        </div>
      </div>

      {/* Scanner Modules Pipeline */}
      <div className="panel overflow-hidden">
        <div className="px-5 py-3.5 border-b border-border">
          <h2 className="text-sm font-semibold text-slate-200">Scanner Module Execution</h2>
        </div>
        <div className="divide-y divide-border">
          {modules.map((mod) => (
            <div key={mod.module} className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 px-5 py-3.5">
              <div className="min-w-0">
                <div className="flex items-center gap-2.5">
                  <span className="text-sm font-medium text-slate-100">{mod.label}</span>
                  <StatusBadge status={mod.status} />
                </div>
                <p className="text-xs text-slate-400 mt-1">
                  {mod.error ? (
                    <span className="text-red-400">{mod.error}</span>
                  ) : (
                    mod.message || "Waiting to start"
                  )}
                </p>
              </div>
              <div className="flex items-center gap-4 text-xs text-slate-400 font-mono shrink-0">
                <span>{mod.findings_count} finding(s)</span>
                <span>{mod.duration_ms !== null ? `${mod.duration_ms} ms` : "—"}</span>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Findings Discovered */}
      <div className="panel overflow-hidden">
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-border">
          <h2 className="text-sm font-semibold text-slate-200">
            Findings Discovered ({findings.length})
          </h2>
        </div>
        {findings.length === 0 ? (
          <div className="p-10 text-center text-sm text-slate-400">
            {isActive
              ? "Scanning in progress — normalized findings will appear here as modules complete."
              : "No findings recorded for this assessment."}
          </div>
        ) : (
          <div className="divide-y divide-border">
            {findings.map((finding) => (
              <Link
                key={finding.id}
                to={`/findings/${finding.id}`}
                className="flex items-start justify-between gap-4 px-5 py-4 hover:bg-elevated/40 transition-colors"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-semibold text-slate-100">
                      {finding.vulnerability_name}
                    </span>
                    <ExternalLink className="w-3.5 h-3.5 text-slate-500 shrink-0" />
                  </div>
                  <div className="text-xs text-slate-400 mt-1">
                    {finding.category} · Module:{" "}
                    <span className="font-mono text-slate-300">{finding.scanner_module}</span> ·
                    Confidence: {finding.confidence}
                  </div>
                </div>
                <SeverityBadge severity={finding.severity} />
              </Link>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
