import React, { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  ArrowLeft,
  ExternalLink,
  ShieldAlert,
  Wrench,
  BookOpen,
  Terminal,
  AlertCircle,
} from "lucide-react";
import { findingsApi, getApiErrorMessage } from "../services/api";
import type { Finding } from "../types";
import { SeverityBadge } from "../components/SeverityBadge";
import { LoadingState, formatDateTime } from "../components/Common";

export const FindingDetailsPage: React.FC = () => {
  const { findingId } = useParams();
  const id = Number(findingId);

  const [finding, setFinding] = useState<Finding | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!id || Number.isNaN(id)) return;
    findingsApi
      .get(id)
      .then((res) => setFinding(res))
      .catch((err) => setError(getApiErrorMessage(err, "Finding not found.")))
      .finally(() => setLoading(false));
  }, [id]);

  if (loading) return <LoadingState label="Loading finding details..." />;
  if (error || !finding) {
    return (
      <div className="panel p-8 text-center">
        <AlertCircle className="w-8 h-8 text-red-400 mx-auto mb-3" />
        <p className="text-sm text-red-200 mb-4">{error || "Finding not found."}</p>
        <Link to="/findings" className="btn-secondary">
          <ArrowLeft className="w-4 h-4" /> Back to Findings
        </Link>
      </div>
    );
  }

  return (
    <div className="max-w-4xl space-y-6">
      <div>
        <Link
          to="/findings"
          className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-slate-200 mb-3"
        >
          <ArrowLeft className="w-3.5 h-3.5" /> Back to Findings
        </Link>
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2.5">
              <SeverityBadge severity={finding.severity} />
              <span className="text-xs px-2 py-0.5 rounded bg-elevated border border-border text-slate-300">
                {finding.category}
              </span>
              <span className="text-xs px-2 py-0.5 rounded bg-elevated border border-border text-slate-300">
                Confidence: {finding.confidence}
              </span>
              {finding.cvss_score !== null && (
                <span className="text-xs px-2 py-0.5 rounded bg-sky-500/15 border border-sky-500/30 text-sky-300 font-mono">
                  CVSS 4.0: {finding.cvss_score}
                </span>
              )}
            </div>
            <h1 className="text-2xl font-bold tracking-tight text-slate-100">
              {finding.vulnerability_name}
            </h1>
            <div className="text-xs text-slate-400 flex flex-wrap gap-x-4 gap-y-1">
              <span>
                Scan:{" "}
                <Link to={`/scans/${finding.scan_id}`} className="text-accent hover:underline font-mono">
                  #{finding.scan_id}
                </Link>
              </span>
              <span>
                Module: <strong className="font-mono text-slate-300">{finding.scanner_module}</strong>
              </span>
              <span>Detected: {formatDateTime(finding.created_at)}</span>
            </div>
          </div>
        </div>
      </div>

      {/* Affected Endpoint */}
      <div className="panel p-4">
        <div className="text-xs font-medium text-slate-400 uppercase tracking-wider mb-1">
          Affected Endpoint
        </div>
        <div className="font-mono text-sm text-sky-300 break-all">{finding.affected_url}</div>
        {finding.cvss_vector && (
          <div className="font-mono text-[11px] text-slate-500 mt-1.5 break-all">
            Vector: {finding.cvss_vector}
          </div>
        )}
      </div>

      {/* Description & Technical Explanation */}
      <div className="panel p-5 space-y-4">
        <section>
          <h2 className="text-sm font-semibold text-slate-100 mb-1.5 flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-accent" /> Description
          </h2>
          <p className="text-sm text-slate-300 leading-relaxed">{finding.description}</p>
        </section>

        {finding.technical_explanation && (
          <section className="pt-4 border-t border-border">
            <h2 className="text-sm font-semibold text-slate-100 mb-1.5">Technical Explanation</h2>
            <pre className="text-xs font-mono text-slate-300 bg-canvas border border-border rounded-md p-3.5 whitespace-pre-wrap leading-relaxed">
              {finding.technical_explanation}
            </pre>
          </section>
        )}
      </div>

      {/* Observed Evidence */}
      <div className="panel p-5">
        <h2 className="text-sm font-semibold text-slate-100 mb-2 flex items-center gap-2">
          <Terminal className="w-4 h-4 text-emerald-400" /> Observed Evidence (Sanitized)
        </h2>
        <pre className="text-xs font-mono text-emerald-200/90 bg-canvas border border-border rounded-md p-4 whitespace-pre-wrap break-all leading-relaxed">
          {finding.evidence || "No raw evidence string recorded."}
        </pre>
        <p className="text-[11px] text-slate-500 mt-2">
          VulnScope automatically redacts cookie values, authorization headers, and potential secrets before persistence.
        </p>
      </div>

      {/* Learning Context: Why This Matters + Potential Impact */}
      {(finding.why_it_matters || finding.potential_impact) && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {finding.why_it_matters && (
            <div className="panel p-5">
              <h2 className="text-sm font-semibold text-slate-100 mb-1.5">Why This Matters</h2>
              <p className="text-sm text-slate-300 leading-relaxed">{finding.why_it_matters}</p>
            </div>
          )}
          {finding.potential_impact && (
            <div className="panel p-5">
              <h2 className="text-sm font-semibold text-slate-100 mb-1.5">Potential Impact</h2>
              <p className="text-sm text-slate-300 leading-relaxed">{finding.potential_impact}</p>
            </div>
          )}
        </div>
      )}

      {/* Remediation */}
      <div className="panel p-5 border-emerald-500/25">
        <h2 className="text-sm font-semibold text-emerald-300 mb-1.5 flex items-center gap-2">
          <Wrench className="w-4 h-4" /> Remediation Recommendation
        </h2>
        <p className="text-sm text-slate-200 leading-relaxed">{finding.remediation}</p>
      </div>

      {/* References */}
      {finding.references && finding.references.length > 0 && (
        <div className="panel p-5">
          <h2 className="text-sm font-semibold text-slate-100 mb-2.5 flex items-center gap-2">
            <BookOpen className="w-4 h-4 text-accent" /> Standards &amp; References
          </h2>
          <ul className="space-y-2">
            {finding.references.map((ref, idx) => (
              <li key={idx}>
                <a
                  href={ref.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1.5 text-sm text-sky-400 hover:text-sky-300"
                >
                  <span>{ref.title}</span>
                  <ExternalLink className="w-3.5 h-3.5" />
                </a>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
};
