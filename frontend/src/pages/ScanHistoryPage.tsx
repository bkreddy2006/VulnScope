import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Search, History, Eye, Download, ChevronLeft, ChevronRight, Radar } from "lucide-react";
import { getApiErrorMessage, reportsApi, scansApi } from "../services/api";
import type { Scan } from "../types";
import { StatusBadge } from "../components/StatusBadge";
import { EmptyState, LoadingState, formatDateTime } from "../components/Common";
import { useToast } from "../hooks/useToast";

export const ScanHistoryPage: React.FC = () => {
  const { showToast } = useToast();
  const [scans, setScans] = useState<Scan[]>([]);
  const [total, setTotal] = useState(0);
  const [pages, setPages] = useState(1);
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [sortBy, setSortBy] = useState("created_at");
  const [sortOrder, setSortOrder] = useState<"asc" | "desc">("desc");
  const [loading, setLoading] = useState(true);

  const loadScans = useCallback(async () => {
    setLoading(true);
    try {
      const res = await scansApi.list({
        page,
        page_size: 10,
        search: search || undefined,
        status: statusFilter || undefined,
        sort_by: sortBy,
        sort_order: sortOrder,
      });
      setScans(res.items);
      setTotal(res.total);
      setPages(res.pages);
    } catch (err) {
      showToast(getApiErrorMessage(err, "Failed to load scan history."), "error");
    } finally {
      setLoading(false);
    }
  }, [page, search, statusFilter, sortBy, sortOrder, showToast]);

  useEffect(() => {
    const timer = window.setTimeout(loadScans, 200);
    return () => window.clearTimeout(timer);
  }, [loadScans]);

  const handleDownload = async (scanId: number) => {
    try {
      await reportsApi.downloadPdf(scanId);
      showToast(`PDF report for Scan #${scanId} downloaded.`, "success");
    } catch (err) {
      showToast(getApiErrorMessage(err, "Failed to download report."), "error");
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-100">Scan History</h1>
          <p className="text-sm text-slate-400 mt-0.5">
            {total} recorded assessment(s) belonging to your account.
          </p>
        </div>
        <Link to="/scans/new" className="btn-primary">
          <Radar className="w-4 h-4" /> New Scan
        </Link>
      </div>

      {/* Filters */}
      <div className="panel p-4 grid grid-cols-1 md:grid-cols-4 gap-3">
        <div className="md:col-span-2 relative">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => {
              setPage(1);
              setSearch(e.target.value);
            }}
            placeholder="Search by target URL..."
            className="input-field pl-9"
          />
        </div>
        <select
          value={statusFilter}
          onChange={(e) => {
            setPage(1);
            setStatusFilter(e.target.value);
          }}
          className="input-field"
        >
          <option value="">All Statuses</option>
          <option value="completed">Completed</option>
          <option value="running">Running</option>
          <option value="queued">Queued</option>
          <option value="failed">Failed</option>
          <option value="cancelled">Cancelled</option>
        </select>
        <select
          value={`${sortBy}:${sortOrder}`}
          onChange={(e) => {
            const [field, ord] = e.target.value.split(":");
            setSortBy(field);
            setSortOrder(ord as "asc" | "desc");
          }}
          className="input-field"
        >
          <option value="created_at:desc">Newest first</option>
          <option value="created_at:asc">Oldest first</option>
          <option value="total_findings:desc">Most findings</option>
          <option value="target_url:asc">Target (A–Z)</option>
        </select>
      </div>

      {loading ? (
        <LoadingState label="Fetching scan history..." />
      ) : scans.length === 0 ? (
        <EmptyState
          icon={<History className="w-5 h-5" />}
          title="No scans match your filter"
          description="Start an authorized vulnerability assessment to see scan records and severity summaries here."
          action={
            <Link to="/scans/new" className="btn-primary">
              <Radar className="w-4 h-4" /> Start Assessment
            </Link>
          }
        />
      ) : (
        <div className="panel overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="bg-elevated/60 text-xs text-slate-400">
                <tr>
                  <th className="text-left font-medium px-5 py-3">ID</th>
                  <th className="text-left font-medium px-3 py-3">Target URL</th>
                  <th className="text-left font-medium px-3 py-3">Status</th>
                  <th className="text-left font-medium px-3 py-3">Severity Breakdown</th>
                  <th className="text-right font-medium px-3 py-3">Total</th>
                  <th className="text-right font-medium px-3 py-3">Date</th>
                  <th className="text-right font-medium px-5 py-3">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {scans.map((scan) => {
                  const s = scan.severity_summary;
                  const canPdf = !["queued", "running"].includes(scan.status);
                  return (
                    <tr key={scan.id} className="hover:bg-elevated/40 transition-colors">
                      <td className="px-5 py-3.5 font-mono text-xs text-slate-400">#{scan.id}</td>
                      <td className="px-3 py-3.5 max-w-[280px]">
                        <Link
                          to={`/scans/${scan.id}`}
                          className="font-mono text-xs text-sky-300 hover:text-sky-200 truncate block"
                        >
                          {scan.target_url}
                        </Link>
                        <span className="text-[10px] text-slate-500 uppercase">
                          {scan.scan_mode === "local_lab" ? "Local Lab" : "Public"}
                        </span>
                      </td>
                      <td className="px-3 py-3.5">
                        <StatusBadge status={scan.status} />
                      </td>
                      <td className="px-3 py-3.5">
                        <div className="flex items-center gap-1.5 font-mono text-[11px]">
                          <span className="px-1.5 py-0.5 rounded bg-red-500/15 text-red-400" title="Critical">
                            C:{s.Critical}
                          </span>
                          <span className="px-1.5 py-0.5 rounded bg-orange-500/15 text-orange-400" title="High">
                            H:{s.High}
                          </span>
                          <span className="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-400" title="Medium">
                            M:{s.Medium}
                          </span>
                          <span className="px-1.5 py-0.5 rounded bg-sky-500/15 text-sky-400" title="Low">
                            L:{s.Low}
                          </span>
                          <span className="px-1.5 py-0.5 rounded bg-slate-500/15 text-slate-300" title="Informational">
                            I:{s.Informational}
                          </span>
                        </div>
                      </td>
                      <td className="px-3 py-3.5 text-right font-mono text-xs text-slate-100">
                        {scan.total_findings}
                      </td>
                      <td className="px-3 py-3.5 text-right text-xs text-slate-400 whitespace-nowrap">
                        {formatDateTime(scan.created_at)}
                      </td>
                      <td className="px-5 py-3.5">
                        <div className="flex items-center justify-end gap-2">
                          <Link
                            to={`/scans/${scan.id}`}
                            className="p-1.5 rounded border border-border bg-canvas hover:bg-elevated text-slate-300 transition-colors"
                            title="View results"
                          >
                            <Eye className="w-3.5 h-3.5" />
                          </Link>
                          <button
                            onClick={() => handleDownload(scan.id)}
                            disabled={!canPdf}
                            className="p-1.5 rounded border border-border bg-canvas hover:bg-elevated text-slate-300 disabled:opacity-40 transition-colors"
                            title={canPdf ? "Download PDF report" : "Wait for scan to finish"}
                          >
                            <Download className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {pages > 1 && (
            <div className="flex items-center justify-between px-5 py-3 border-t border-border text-xs text-slate-400">
              <span>
                Page {page} of {pages} ({total} total)
              </span>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  disabled={page <= 1}
                  className="btn-secondary py-1.5 px-2.5 text-xs"
                >
                  <ChevronLeft className="w-3.5 h-3.5" /> Prev
                </button>
                <button
                  onClick={() => setPage((p) => Math.min(pages, p + 1))}
                  disabled={page >= pages}
                  className="btn-secondary py-1.5 px-2.5 text-xs"
                >
                  Next <ChevronRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
