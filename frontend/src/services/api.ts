import axios from "axios";
import type {
  AuthResponse,
  DashboardStats,
  Finding,
  PaginatedResponse,
  Scan,
  ScanMode,
  SystemStatus,
  User,
} from "../types";

const TOKEN_KEY = "vulnscope_token";

export const api = axios.create({
  baseURL: "/api",
  headers: {
    "Content-Type": "application/json",
  },
});

api.interceptors.request.use((config) => {
  const token = localStorage.getItem(TOKEN_KEY);
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401 && !window.location.pathname.startsWith("/login") && !window.location.pathname.startsWith("/register")) {
      localStorage.removeItem(TOKEN_KEY);
      window.dispatchEvent(new Event("vulnscope:unauthorized"));
    }
    return Promise.reject(error);
  }
);

export function getApiErrorMessage(err: unknown, fallback = "An unexpected error occurred."): string {
  if (axios.isAxiosError(err)) {
    const detail = err.response?.data?.detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail) && detail[0]?.msg) return String(detail[0].msg);
    if (err.message) return err.message;
  }
  return fallback;
}

export const tokenStorage = {
  get: () => localStorage.getItem(TOKEN_KEY),
  set: (token: string) => localStorage.setItem(TOKEN_KEY, token),
  clear: () => localStorage.removeItem(TOKEN_KEY),
};

export const authApi = {
  register: async (username: string, email: string, password: string): Promise<AuthResponse> => {
    const { data } = await api.post<AuthResponse>("/auth/register", { username, email, password });
    return data;
  },
  login: async (username_or_email: string, password: string): Promise<AuthResponse> => {
    const { data } = await api.post<AuthResponse>("/auth/login", { username_or_email, password });
    return data;
  },
  logout: async (): Promise<void> => {
    await api.post("/auth/logout");
  },
  me: async (): Promise<User> => {
    const { data } = await api.get<User>("/auth/me");
    return data;
  },
  updatePreferences: async (default_scan_mode: ScanMode): Promise<User> => {
    const { data } = await api.patch<User>("/auth/preferences", { default_scan_mode });
    return data;
  },
};

export const dashboardApi = {
  getStats: async (): Promise<DashboardStats> => {
    const { data } = await api.get<DashboardStats>("/dashboard/stats");
    return data;
  },
  getRecentScans: async (): Promise<Scan[]> => {
    const { data } = await api.get<Scan[]>("/dashboard/recent-scans");
    return data;
  },
  getSystemStatus: async (): Promise<SystemStatus> => {
    const { data } = await api.get<SystemStatus>("/dashboard/system-status");
    return data;
  },
};

export const scansApi = {
  create: async (payload: {
    target_url: string;
    scan_mode: ScanMode;
    authorization_confirmed: boolean;
    enabled_modules: string[];
  }): Promise<Scan> => {
    const { data } = await api.post<Scan>("/scans", payload);
    return data;
  },
  list: async (params: {
    page?: number;
    page_size?: number;
    search?: string;
    status?: string;
    sort_by?: string;
    sort_order?: "asc" | "desc";
  }): Promise<PaginatedResponse<Scan>> => {
    const { data } = await api.get<PaginatedResponse<Scan>>("/scans", { params });
    return data;
  },
  get: async (scanId: number): Promise<Scan> => {
    const { data } = await api.get<Scan>(`/scans/${scanId}`);
    return data;
  },
  cancel: async (scanId: number): Promise<Scan> => {
    const { data } = await api.post<Scan>(`/scans/${scanId}/cancel`);
    return data;
  },
  getFindings: async (
    scanId: number,
    params?: { page?: number; page_size?: number; severity?: string; search?: string }
  ): Promise<PaginatedResponse<Finding>> => {
    const { data } = await api.get<PaginatedResponse<Finding>>(`/scans/${scanId}/findings`, { params });
    return data;
  },
};

export const findingsApi = {
  list: async (params: {
    page?: number;
    page_size?: number;
    severity?: string;
    category?: string;
    scanner_module?: string;
    search?: string;
    sort_by?: string;
    sort_order?: "asc" | "desc";
  }): Promise<PaginatedResponse<Finding>> => {
    const { data } = await api.get<PaginatedResponse<Finding>>("/findings", { params });
    return data;
  },
  get: async (findingId: number): Promise<Finding> => {
    const { data } = await api.get<Finding>(`/findings/${findingId}`);
    return data;
  },
};

export const reportsApi = {
  downloadPdf: async (scanId: number): Promise<void> => {
    const response = await api.get(`/reports/${scanId}/pdf`, {
      responseType: "blob",
    });
    const blob = new Blob([response.data], { type: "application/pdf" });
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.setAttribute("download", `vulnscope_report_scan_${scanId}.pdf`);
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.URL.revokeObjectURL(url);
  },
};
