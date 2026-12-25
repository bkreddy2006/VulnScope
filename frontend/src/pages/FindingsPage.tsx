import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Search, ShieldAlert, ChevronLeft, ChevronRight, ExternalLink } from "lucide-react";
import { findingsApi, getApiErrorMessage } from "../services/api";
import type { Finding } from "../types";
import { SeverityBadge } from "../components/SeverityBadge";
import { EmptyState, LoadingState, formatDateTime } from "../components/Common";
import { useToast } from "../hooks/useToast";

const CATEGORIES = [
  "Security Misconfiguration",
  "Cryptographic Failures",
  "Session Management",
  "CORS Misconfiguration",
  "Information Disclosure",
  "Sensitive Data Exposure",
  "OWASP ZAP Passive Finding",
];

export const FindingsPage: React.FC = () => {
  const { showToast } = useToast();
  const [findings, setFindings] = useState<Finding[]>([]);
  const [total, setTotal] = useState(0);
  const [pages, setPages] = useState(1);
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [category, setCategory] = useState("");
  const [sortBy, setSortBy] = useState("severity");
  const [sortOrder, setSortOrder] = useState<"asc" | "desc">("desc");
  const [loading, setLoading] = useState(true);

  const loadFindings = useCallback(async () => {
    setLoading(true);
    try {
      const res = await findingsApi.list({
        page,
        page_size: 15,
        search: search || undefined,
        severity: severity || undefined,
        category: category || undefined,
        sort_by: sortBy,
        sort_order: sortOrder,
      });
      setFindings(res.items);
      setTotal(res.total);
      setPages(res.pages);
    } catch (err) {
      showToast(getApiErrorMessage(err, "Failed to load vulnerability findings."), "error");
    } finally {
      setLoading(false);
    }
  }, [page, search, severity, category, sortBy, sortOrder, showToast]);

  useEffect(() => {
    const t = window.setTimeout(loadFindings, 200);
    return () => window.clearTimeout(t);
  }, [loadFindings]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-100">Vulnerability Findings</h1>
        <p className="text-sm text-slate-400 mt-0.5">
          {total} normalized finding(s) across your authorized assessments.
        </p>
      </div>

      {/* Filters */}
      <div className="panel p-4 grid grid-cols-1 md:grid-cols-5 gap-3">
        <div className="md:col-span-2 relative">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => {
              setPage(1);
              setSearch(e.target.value);
            }}
            placeholder="Search findings, descriptions, or URLs..."
            className="input-field pl-9"
          />
        </div>
        <select
          value={severity}
          onChange={(e) => {
            setPage(1);
            setSeverity(e.target.value);
          }}
          className="input-field"
        >
          <option value="">All Severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
          <option value="Informational">Informational</option>
        </select>
        <select
          value={category}
          onChange={(e) => {
            setPage(1);
            setCategory(e.target.value);
          }}
          className="input-field"
        >
          <option value="">All Categories</option>
          {CATEGORIES.map((c) => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </select>
        <select
          value={`${sortBy}:${sortOrder}`}
          onChange={(e) => {
            const [f, o] = e.target.value.split(":");
            setSortBy(f);
            setSortOrder(o as "asc" | "desc");
          }}
          className="input-field"
        >
          <option value="severity:desc">Highest severity</option>
          <option value="severity:asc">Lowest severity</option>
          <option value="created_at:desc">Newest detected</option>
          <option value="vulnerability_name:asc">Name (A–Z)</option>
        </select>
      </div>

      {loading ? (
        <LoadingState label="Loading normalized findings..." />
      ) : findings.length === 0 ? (
        <EmptyState
          icon={<ShieldAlert className="w-5 h-5" />}
          title="No vulnerability findings found"
          description="Try broadening your filters or run a new assessment against an authorized target."
        />
      ) : (
        <div className="panel overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="bg-elevated/60 text-xs text-slate-400">
                <tr>
                  <th className="text-left font-medium px-5 py-3">Vulnerability</th>
                  <th className="text-left font-medium px-3 py-3">Severity</th>
                  <th className="text-left font-medium px-3 py-3">Category</th>
                  <th className="text-left font-medium px-3 py-3">Module</th>
                  <th className="text-left font-medium px-3 py-3">Confidence</th>
                  <th className="text-right font-medium px-5 py-3">Detected</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {findings.map((f) => (
                  <tr key={f.id} className="hover:bg-elevated/40 transition-colors">
                    <td className="px-5 py-3.5 max-w-[340px]">
                      <Link
                        to={`/findings/${f.id}`}
                        className="font-medium text-slate-100 hover:text-sky-300 flex items-center gap-1.5"
                      >
                        <span className="truncate">{f.vulnerability_name}</span>
                        <ExternalLink className="w-3 h-3 text-slate-500 shrink-0" />
                      </Link>
                      <div className="text-xs font-mono text-slate-500 truncate mt-0.5">
                        {f.affected_url}
                      </div>
                    </td>
                    <td className="px-3 py-3.5">
                      <SeverityBadge severity={f.severity} />
                    </td>
                    <td className="px-3 py-3.5 text-xs text-slate-300 whitespace-nowrap">
                      {f.category}
                    </td>
                    <td className="px-3 py-3.5 text-xs font-mono text-slate-400 whitespace-nowrap">
                      {f.scanner_module}
                    </td>
                    <td className="px-3 py-3.5 text-xs text-slate-300 whitespace-nowrap">
                      {f.confidence}
                    </td>
                    <td className="px-5 py-3.5 text-right text-xs text-slate-400 whitespace-nowrap">
                      {formatDateTime(f.created_at)}
                    </td>
                  </tr>
                ))}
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
