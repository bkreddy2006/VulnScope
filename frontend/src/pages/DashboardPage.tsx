import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Radar,
  ShieldAlert,
  AlertTriangle,
  Activity,
  ArrowRight,
  RefreshCw,
} from "lucide-react";
import {
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  Tooltip,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  AreaChart,
  Area,
} from "recharts";
import { dashboardApi, getApiErrorMessage } from "../services/api";
import type { DashboardStats, Scan } from "../types";
import { SEVERITY_HEX, SeverityBadge } from "../components/SeverityBadge";
import { StatusBadge } from "../components/StatusBadge";
import { EmptyState, LoadingState, formatDateTime } from "../components/Common";

const SEVERITY_KEYS = ["Critical", "High", "Medium", "Low", "Informational"] as const;

export const DashboardPage: React.FC = () => {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [recentScans, setRecentScans] = useState<Scan[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadData = async () => {
    setError(null);
    try {
      const [statsRes, scansRes] = await Promise.all([
        dashboardApi.getStats(),
        dashboardApi.getRecentScans(),
      ]);
      setStats(statsRes);
      setRecentScans(scansRes);
    } catch (err) {
      setError(getApiErrorMessage(err, "Failed to load dashboard statistics."));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  if (loading) return <LoadingState label="Loading security telemetry..." />;

  if (error || !stats) {
    return (
      <EmptyState
        icon={<AlertTriangle className="w-5 h-5 text-red-400" />}
        title="Unable to load dashboard"
        description={error || "No telemetry available."}
        action={
          <button onClick={loadData} className="btn-secondary">
            <RefreshCw className="w-4 h-4" /> Retry
          </button>
        }
      />
    );
  }

  const pieData = SEVERITY_KEYS.map((k) => ({
    name: k,
    value: stats.severity_distribution[k] || 0,
    color: SEVERITY_HEX[k],
  })).filter((d) => d.value > 0);

  const kpiCards = [
    { label: "Total Scans", value: stats.total_scans, color: "text-slate-100", sub: `${stats.active_scans} active` },
    { label: "Total Findings", value: stats.total_findings, color: "text-slate-100", sub: `${stats.completed_scans} completed scans` },
    { label: "Critical", value: stats.critical_findings, color: "text-red-400", sub: "Immediate action" },
    { label: "High", value: stats.high_findings, color: "text-orange-400", sub: "Priority fix" },
    { label: "Medium", value: stats.medium_findings, color: "text-amber-400", sub: "Planned fix" },
    { label: "Low", value: stats.low_findings, color: "text-sky-400", sub: "Hardening" },
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-100">Security Dashboard</h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Live vulnerability assessment metrics pulled directly from your scan database.
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <button onClick={loadData} className="btn-secondary">
            <RefreshCw className="w-4 h-4" />
            <span>Refresh</span>
          </button>
          <Link to="/scans/new" id="btn-quick-scan" className="btn-primary">
            <Radar className="w-4 h-4" />
            <span>New Assessment</span>
          </Link>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-4">
        {kpiCards.map((card) => (
          <div key={card.label} className="panel p-4">
            <div className="text-xs font-medium text-slate-400">{card.label}</div>
            <div className={`text-3xl font-bold tracking-tight mt-1.5 font-mono ${card.color}`}>
              {card.value}
            </div>
            <div className="text-[11px] text-slate-500 mt-1">{card.sub}</div>
          </div>
        ))}
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        {/* Severity Distribution */}
        <div className="panel p-5 flex flex-col">
          <h2 className="text-sm font-semibold text-slate-200 mb-1">Severity Distribution</h2>
          <p className="text-xs text-slate-400 mb-4">Normalized findings across all scans</p>
          {pieData.length === 0 ? (
            <div className="flex-1 flex items-center justify-center text-xs text-slate-500 py-14">
              Run a scan to populate severity distribution.
            </div>
          ) : (
            <div className="flex-1 min-h-[230px]">
              <ResponsiveContainer width="100%" height={230}>
                <PieChart>
                  <Pie
                    data={pieData}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={56}
                    outerRadius={86}
                    paddingAngle={2}
                    stroke="#11161f"
                    strokeWidth={2}
                  >
                    {pieData.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#171e2a",
                      borderColor: "#222b3a",
                      borderRadius: "8px",
                      fontSize: "12px",
                      color: "#f1f5f9",
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
              <div className="flex flex-wrap justify-center gap-x-4 gap-y-1.5 mt-1">
                {pieData.map((d) => (
                  <div key={d.name} className="flex items-center gap-1.5 text-xs text-slate-300">
                    <span className="w-2.5 h-2.5 rounded-sm" style={{ backgroundColor: d.color }} />
                    <span>
                      {d.name}: <strong className="font-mono">{d.value}</strong>
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Findings by Category */}
        <div className="panel p-5 flex flex-col">
          <h2 className="text-sm font-semibold text-slate-200 mb-1">Findings by Category</h2>
          <p className="text-xs text-slate-400 mb-4">Top vulnerability classes observed</p>
          {stats.findings_by_category.length === 0 ? (
            <div className="flex-1 flex items-center justify-center text-xs text-slate-500 py-14">
              No categorized findings recorded yet.
            </div>
          ) : (
            <div className="flex-1 min-h-[250px]">
              <ResponsiveContainer width="100%" height={250}>
                <BarChart
                  data={stats.findings_by_category}
                  layout="vertical"
                  margin={{ top: 4, right: 16, left: 4, bottom: 4 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" horizontal={false} />
                  <XAxis type="number" allowDecimals={false} tick={{ fill: "#94a3b8", fontSize: 11 }} />
                  <YAxis
                    type="category"
                    dataKey="category"
                    width={130}
                    tick={{ fill: "#cbd5e1", fontSize: 11 }}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#171e2a",
                      borderColor: "#222b3a",
                      borderRadius: "8px",
                      fontSize: "12px",
                    }}
                  />
                  <Bar dataKey="count" fill="#0ea5e9" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        {/* Scan Activity Over Time */}
        <div className="panel p-5 flex flex-col">
          <h2 className="text-sm font-semibold text-slate-200 mb-1">Scan Activity (14 Days)</h2>
          <p className="text-xs text-slate-400 mb-4">Assessments and findings recorded daily</p>
          <div className="flex-1 min-h-[250px]">
            <ResponsiveContainer width="100%" height={250}>
              <AreaChart data={stats.scan_activity} margin={{ top: 8, right: 12, left: -16, bottom: 4 }}>
                <defs>
                  <linearGradient id="findingsFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#0ea5e9" stopOpacity={0.3} />
                    <stop offset="95%" stopColor="#0ea5e9" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="date" tick={{ fill: "#94a3b8", fontSize: 10 }} interval={2} />
                <YAxis allowDecimals={false} tick={{ fill: "#94a3b8", fontSize: 11 }} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#171e2a",
                    borderColor: "#222b3a",
                    borderRadius: "8px",
                    fontSize: "12px",
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="findings"
                  name="Findings"
                  stroke="#0ea5e9"
                  strokeWidth={2}
                  fillOpacity={1}
                  fill="url(#findingsFill)"
                />
                <Area
                  type="monotone"
                  dataKey="scans"
                  name="Scans"
                  stroke="#10b981"
                  strokeWidth={2}
                  fillOpacity={0}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Bottom Grid: Recent Scans + Recent Vulnerabilities */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        {/* Recent Scans */}
        <div className="panel overflow-hidden">
          <div className="flex items-center justify-between px-5 py-4 border-b border-border">
            <div className="flex items-center gap-2">
              <Activity className="w-4 h-4 text-accent" />
              <h2 className="text-sm font-semibold text-slate-200">Recent Scans</h2>
            </div>
            <Link to="/scans" className="text-xs text-accent hover:text-accent-hover flex items-center gap-1">
              View all <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>
          {recentScans.length === 0 ? (
            <div className="p-10 text-center">
              <p className="text-sm text-slate-400 mb-4">No assessments have been executed yet.</p>
              <Link to="/scans/new" className="btn-primary">
                <Radar className="w-4 h-4" /> Start Your First Scan
              </Link>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="bg-elevated/50 text-xs text-slate-400">
                  <tr>
                    <th className="text-left font-medium px-5 py-2.5">Target</th>
                    <th className="text-left font-medium px-3 py-2.5">Status</th>
                    <th className="text-right font-medium px-3 py-2.5">Findings</th>
                    <th className="text-right font-medium px-5 py-2.5">Date</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {recentScans.map((scan) => (
                    <tr key={scan.id} className="hover:bg-elevated/40 transition-colors">
                      <td className="px-5 py-3 max-w-[230px]">
                        <Link
                          to={`/scans/${scan.id}`}
                          className="font-mono text-xs text-sky-300 hover:text-sky-200 truncate block"
                        >
                          {scan.target_url}
                        </Link>
                      </td>
                      <td className="px-3 py-3">
                        <StatusBadge status={scan.status} />
                      </td>
                      <td className="px-3 py-3 text-right font-mono text-xs text-slate-200">
                        {scan.total_findings}
                      </td>
                      <td className="px-5 py-3 text-right text-xs text-slate-400 whitespace-nowrap">
                        {formatDateTime(scan.created_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Recent Vulnerabilities */}
        <div className="panel overflow-hidden">
          <div className="flex items-center justify-between px-5 py-4 border-b border-border">
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-orange-400" />
              <h2 className="text-sm font-semibold text-slate-200">Recent Vulnerabilities</h2>
            </div>
            <Link to="/findings" className="text-xs text-accent hover:text-accent-hover flex items-center gap-1">
              View all <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>
          {stats.recent_findings.length === 0 ? (
            <div className="p-10 text-center text-sm text-slate-400">
              Findings discovered during assessments will appear here.
            </div>
          ) : (
            <div className="divide-y divide-border">
              {stats.recent_findings.map((finding) => (
                <Link
                  key={finding.id}
                  to={`/findings/${finding.id}`}
                  className="flex items-start justify-between gap-3 px-5 py-3.5 hover:bg-elevated/40 transition-colors"
                >
                  <div className="min-w-0">
                    <div className="text-sm font-medium text-slate-100 truncate">
                      {finding.vulnerability_name}
                    </div>
                    <div className="text-xs text-slate-400 mt-0.5 truncate font-mono">
                      {finding.category} · {finding.affected_url}
                    </div>
                  </div>
                  <SeverityBadge severity={finding.severity} />
                </Link>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
