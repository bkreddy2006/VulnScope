import React, { useEffect, useState } from "react";
import { User as UserIcon, Server, ShieldCheck, CheckCircle2, AlertTriangle, Save } from "lucide-react";
import { authApi, dashboardApi, getApiErrorMessage } from "../services/api";
import type { ScanMode, SystemStatus } from "../types";
import { useAuth } from "../hooks/useAuth";
import { useToast } from "../hooks/useToast";
import { LoadingState, formatDateTime } from "../components/Common";

export const SettingsPage: React.FC = () => {
  const { user, refreshUser } = useAuth();
  const { showToast } = useToast();

  const [defaultMode, setDefaultMode] = useState<ScanMode>(user?.default_scan_mode || "public");
  const [systemStatus, setSystemStatus] = useState<SystemStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    dashboardApi
      .getSystemStatus()
      .then((res) => setSystemStatus(res))
      .catch((err) => showToast(getApiErrorMessage(err, "Failed to fetch system status."), "error"))
      .finally(() => setLoading(false));
  }, [showToast]);

  const handleSavePrefs = async () => {
    setSaving(true);
    try {
      await authApi.updatePreferences(defaultMode);
      await refreshUser();
      showToast("Scan preferences saved.", "success");
    } catch (err) {
      showToast(getApiErrorMessage(err, "Failed to save preferences."), "error");
    } finally {
      setSaving(false);
    }
  };

  if (loading) return <LoadingState label="Loading settings..." />;

  return (
    <div className="max-w-3xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-100">Settings &amp; System Status</h1>
        <p className="text-sm text-slate-400 mt-0.5">
          Manage your profile, scan defaults, local lab allowlist status, and OWASP ZAP integration.
        </p>
      </div>

      {/* User Profile */}
      <div className="panel p-5 space-y-4">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
          <UserIcon className="w-4 h-4 text-accent" />
          Analyst Profile
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-sm">
          <div>
            <div className="text-xs text-slate-500">Username</div>
            <div className="font-mono text-slate-200 mt-0.5">{user?.username}</div>
          </div>
          <div>
            <div className="text-xs text-slate-500">Email</div>
            <div className="text-slate-200 mt-0.5">{user?.email}</div>
          </div>
          <div>
            <div className="text-xs text-slate-500">Member Since</div>
            <div className="text-slate-200 mt-0.5">{formatDateTime(user?.created_at)}</div>
          </div>
        </div>
      </div>

      {/* Scan Defaults */}
      <div className="panel p-5 space-y-4">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
          <ShieldCheck className="w-4 h-4 text-accent" />
          Scan Defaults
        </div>
        <div className="flex flex-col sm:flex-row sm:items-end gap-4">
          <div className="flex-1">
            <label htmlFor="default-mode" className="block text-xs text-slate-400 mb-1.5">
              Default Target Scope Mode
            </label>
            <select
              id="default-mode"
              value={defaultMode}
              onChange={(e) => setDefaultMode(e.target.value as ScanMode)}
              className="input-field"
            >
              <option value="public">Public Authorized Target Mode</option>
              <option value="local_lab">Local Lab Mode (Allowlisted Targets Only)</option>
            </select>
          </div>
          <button onClick={handleSavePrefs} disabled={saving} className="btn-primary">
            <Save className="w-4 h-4" />
            <span>{saving ? "Saving..." : "Save Preference"}</span>
          </button>
        </div>
      </div>

      {/* Runtime Integration Status */}
      {systemStatus && (
        <div className="panel p-5 space-y-5">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <Server className="w-4 h-4 text-accent" />
            Security Engine &amp; Integration Status
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {/* Local Lab */}
            <div className="bg-canvas border border-border rounded-lg p-4 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-200">Local Lab Mode</span>
                {systemStatus.local_lab_mode_enabled ? (
                  <span className="inline-flex items-center gap-1 text-xs text-emerald-400 font-medium">
                    <CheckCircle2 className="w-3.5 h-3.5" /> Enabled
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 text-xs text-slate-400 font-medium">
                    <AlertTriangle className="w-3.5 h-3.5" /> Disabled
                  </span>
                )}
              </div>
              <p className="text-xs text-slate-400 leading-relaxed">
                Configured via <code className="font-mono text-slate-300">LOCAL_LAB_MODE_ENABLED</code>.
                Even when enabled, only allowlisted hosts are permitted.
              </p>
              <div className="text-[11px] font-mono text-slate-300 bg-elevated/60 rounded px-2.5 py-1.5 break-all">
                Allowed: {systemStatus.local_lab_allowed_hosts.join(", ") || "(none)"}
              </div>
            </div>

            {/* ZAP */}
            <div className="bg-canvas border border-border rounded-lg p-4 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-200">OWASP ZAP Baseline</span>
                {systemStatus.zap_available ? (
                  <span className="inline-flex items-center gap-1 text-xs text-emerald-400 font-medium">
                    <CheckCircle2 className="w-3.5 h-3.5" /> Available
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 text-xs text-amber-400 font-medium">
                    <AlertTriangle className="w-3.5 h-3.5" /> Unavailable
                  </span>
                )}
              </div>
              <p className="text-xs text-slate-400 leading-relaxed">
                {systemStatus.zap_status_message}
              </p>
              <div className="text-[11px] font-mono text-slate-300 bg-elevated/60 rounded px-2.5 py-1.5">
                Runner: {systemStatus.zap_runner} · Passive baseline only
              </div>
            </div>
          </div>

          <div className="grid grid-cols-3 gap-3 pt-1 text-xs">
            <div className="bg-canvas/70 border border-border rounded-md p-3">
              <div className="text-slate-500">Max Concurrent / User</div>
              <div className="font-mono text-base font-semibold text-slate-100 mt-1">
                {systemStatus.max_concurrent_per_user}
              </div>
            </div>
            <div className="bg-canvas/70 border border-border rounded-md p-3">
              <div className="text-slate-500">Max URLs / Scan</div>
              <div className="font-mono text-base font-semibold text-slate-100 mt-1">
                {systemStatus.max_urls_per_scan}
              </div>
            </div>
            <div className="bg-canvas/70 border border-border rounded-md p-3">
              <div className="text-slate-500">Request Interval</div>
              <div className="font-mono text-base font-semibold text-slate-100 mt-1">
                {systemStatus.scan_request_interval_seconds}s
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
