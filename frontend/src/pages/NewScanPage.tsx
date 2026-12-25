import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Radar, ShieldCheck, AlertCircle, Globe, Server, CheckSquare, Square } from "lucide-react";
import { dashboardApi, getApiErrorMessage, scansApi } from "../services/api";
import { ALL_MODULES, type ScanMode, type SystemStatus } from "../types";
import { useAuth } from "../hooks/useAuth";
import { useToast } from "../hooks/useToast";

export const NewScanPage: React.FC = () => {
  const { user } = useAuth();
  const navigate = useNavigate();
  const { showToast } = useToast();

  const [targetUrl, setTargetUrl] = useState("");
  const [scanMode, setScanMode] = useState<ScanMode>(user?.default_scan_mode || "public");
  const [authConfirmed, setAuthConfirmed] = useState(false);
  const [enabledModules, setEnabledModules] = useState<string[]>(ALL_MODULES.map((m) => m.key));
  const [systemStatus, setSystemStatus] = useState<SystemStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    dashboardApi
      .getSystemStatus()
      .then((res) => setSystemStatus(res))
      .catch(() => {});
  }, []);

  const toggleModule = (key: string) => {
    setEnabledModules((prev) =>
      prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]
    );
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    const trimmed = targetUrl.trim();
    if (!trimmed) {
      setError("Please enter a target URL (including http:// or https://).");
      return;
    }
    if (!/^https?:\/\//i.test(trimmed)) {
      setError("Target URL must start with http:// or https://.");
      return;
    }
    if (!authConfirmed) {
      setError("You must confirm explicit ownership or authorization before starting a scan.");
      return;
    }
    if (enabledModules.length === 0) {
      setError("Select at least one scanner module to execute.");
      return;
    }

    setSubmitting(true);
    try {
      const scan = await scansApi.create({
        target_url: trimmed,
        scan_mode: scanMode,
        authorization_confirmed: true,
        enabled_modules: enabledModules,
      });
      showToast(`Scan #${scan.id} queued for ${scan.target_url}`, "success");
      navigate(`/scans/${scan.id}`);
    } catch (err) {
      setError(getApiErrorMessage(err, "Failed to initiate vulnerability scan."));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="max-w-3xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-100">New Vulnerability Scan</h1>
        <p className="text-sm text-slate-400 mt-0.5">
          Submit an explicitly authorized target URL for passive &amp; safe security assessment.
        </p>
      </div>

      <form onSubmit={handleSubmit} className="space-y-5">
        {error && (
          <div className="flex items-start gap-2.5 rounded-lg border border-red-500/35 bg-red-500/10 px-4 py-3 text-sm text-red-200">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-red-400" />
            <span>{error}</span>
          </div>
        )}

        {/* Target URL */}
        <div className="panel p-5 space-y-4">
          <div>
            <label htmlFor="target-url" className="block text-sm font-semibold text-slate-200 mb-1.5">
              Target URL
            </label>
            <input
              id="target-url"
              type="url"
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder={
                scanMode === "local_lab"
                  ? "http://localhost:3000"
                  : "https://your-authorized-target.example"
              }
              className="input-field font-mono"
              required
            />
            <p className="text-xs text-slate-400 mt-2">
              Only HTTP/HTTPS targets are allowed. Embedded credentials, cloud metadata IPs, and
              unauthorized private networks are strictly blocked by server-side SSRF controls.
            </p>
          </div>

          {/* Scan Mode */}
          <div className="pt-2">
            <div className="text-sm font-semibold text-slate-200 mb-2.5">Target Scope Mode</div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <button
                type="button"
                onClick={() => setScanMode("public")}
                className={`text-left p-4 rounded-lg border transition-colors ${
                  scanMode === "public"
                    ? "bg-accent/10 border-accent text-slate-100"
                    : "bg-canvas border-border text-slate-300 hover:border-slate-600"
                }`}
              >
                <div className="flex items-center gap-2 font-semibold text-sm mb-1">
                  <Globe className="w-4 h-4 text-accent" />
                  Public Authorized Target
                </div>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Permits validated public IPs only. Blocks all loopback, private RFC1918, and
                  metadata addresses.
                </p>
              </button>

              <button
                type="button"
                onClick={() => setScanMode("local_lab")}
                className={`text-left p-4 rounded-lg border transition-colors ${
                  scanMode === "local_lab"
                    ? "bg-accent/10 border-accent text-slate-100"
                    : "bg-canvas border-border text-slate-300 hover:border-slate-600"
                }`}
              >
                <div className="flex items-center gap-2 font-semibold text-sm mb-1">
                  <Server className="w-4 h-4 text-emerald-400" />
                  Local Lab Mode
                </div>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Allows only explicitly allowlisted lab targets (e.g., OWASP Juice Shop).
                  {systemStatus && !systemStatus.local_lab_mode_enabled && (
                    <span className="block text-amber-400 mt-1">
                      Currently disabled in backend .env configuration.
                    </span>
                  )}
                </p>
              </button>
            </div>
            {scanMode === "local_lab" && systemStatus?.local_lab_mode_enabled && (
              <p className="text-xs text-slate-400 mt-2 font-mono">
                Allowed lab hosts: {systemStatus.local_lab_allowed_hosts.join(", ")}
              </p>
            )}
          </div>
        </div>

        {/* Scanner Modules */}
        <div className="panel p-5">
          <div className="flex items-center justify-between mb-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-200">Scanning Modules</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                All modules run strictly passive or safe non-destructive checks.
              </p>
            </div>
            <button
              type="button"
              onClick={() =>
                setEnabledModules(
                  enabledModules.length === ALL_MODULES.length
                    ? []
                    : ALL_MODULES.map((m) => m.key)
                )
              }
              className="text-xs text-accent hover:text-accent-hover font-medium"
            >
              {enabledModules.length === ALL_MODULES.length ? "Clear all" : "Select all"}
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            {ALL_MODULES.map((mod) => {
              const checked = enabledModules.includes(mod.key);
              const zapUnavailable =
                mod.key === "zap_baseline" && systemStatus && !systemStatus.zap_available;
              return (
                <button
                  key={mod.key}
                  type="button"
                  onClick={() => toggleModule(mod.key)}
                  className={`flex items-start gap-3 p-3 rounded-md border text-left transition-colors ${
                    checked
                      ? "bg-elevated border-slate-600 text-slate-100"
                      : "bg-canvas/60 border-border text-slate-400 hover:border-slate-700"
                  }`}
                >
                  {checked ? (
                    <CheckSquare className="w-4 h-4 text-accent shrink-0 mt-0.5" />
                  ) : (
                    <Square className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
                  )}
                  <div className="min-w-0">
                    <div className="text-xs font-semibold flex items-center gap-2">
                      <span>{mod.label}</span>
                      {zapUnavailable && (
                        <span className="text-[10px] font-normal text-amber-400">
                          (unavailable)
                        </span>
                      )}
                    </div>
                    <p className="text-[11px] text-slate-400 mt-0.5 leading-snug">
                      {mod.description}
                    </p>
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        {/* Authorization Confirmation */}
        <div className="panel p-5 border-amber-500/30">
          <label className="flex items-start gap-3 cursor-pointer">
            <input
              id="chk-authorization"
              type="checkbox"
              checked={authConfirmed}
              onChange={(e) => setAuthConfirmed(e.target.checked)}
              className="mt-1 h-4 w-4 rounded border-slate-600 bg-canvas text-accent focus:ring-accent"
            />
            <div>
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                <ShieldCheck className="w-4 h-4 text-amber-400" />
                Authorization Confirmation (Required)
              </div>
              <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                I confirm that I own this target application or have explicit written authorization
                to perform this automated vulnerability assessment. This confirmation and timestamp
                will be recorded in the scan audit log and PDF report.
              </p>
            </div>
          </label>
        </div>

        <div className="flex items-center justify-end gap-3">
          <button
            type="button"
            onClick={() => navigate(-1)}
            className="btn-secondary"
          >
            Cancel
          </button>
          <button
            type="submit"
            id="btn-start-scan"
            disabled={submitting || !authConfirmed}
            className="btn-primary px-6"
          >
            <Radar className="w-4 h-4" />
            <span>{submitting ? "Validating & Starting..." : "Start Vulnerability Assessment"}</span>
          </button>
        </div>
      </form>
    </div>
  );
};
