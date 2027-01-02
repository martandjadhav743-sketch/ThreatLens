export type User = {
  id: string;
  email: string;
  full_name: string;
  role: string;
  permissions: string[];
};

type Tokens = {
  access_token: string;
  refresh_token: string;
  token_type: string;
};

export class ApiError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

const API_URL = process.env.NEXT_PUBLIC_API_URL ?? "http://127.0.0.1:8001";
const REFRESH_KEY = "threatlens_refresh_token";

let accessToken: string | null = null;

function saveTokens(tokens: Tokens): void {
  accessToken = tokens.access_token;
  sessionStorage.setItem(REFRESH_KEY, tokens.refresh_token);
}

export function clearSession(): void {
  accessToken = null;
  sessionStorage.removeItem(REFRESH_KEY);
}

export function getAccessToken(): string | null {
  return accessToken;
}

async function toApiError(res: Response): Promise<ApiError> {
  try {
    const body = await res.json();
    const detail = body?.detail;
    if (detail && typeof detail === "object" && "error_code" in detail) {
      return new ApiError(res.status, detail.error_code, detail.message);
    }
  } catch {
    // the body was not JSON; fall through to the generic error
  }
  return new ApiError(res.status, "request_failed", "Request failed");
}

async function send(
  path: string,
  init: RequestInit = {},
  auth = true,
): Promise<Response> {
  const headers = new Headers(init.headers);
  headers.set("Content-Type", "application/json");
  if (auth && accessToken) {
    headers.set("Authorization", `Bearer ${accessToken}`);
  }
  try {
    return await fetch(`${API_URL}${path}`, { ...init, headers });
  } catch {
    throw new ApiError(0, "network_error", "Cannot reach the ThreatLens API");
  }
}

async function refreshTokens(): Promise<boolean> {
  const refresh = sessionStorage.getItem(REFRESH_KEY);
  if (!refresh) return false;
  const res = await send(
    "/api/v1/auth/refresh",
    { method: "POST", body: JSON.stringify({ refresh_token: refresh }) },
    false,
  );
  if (!res.ok) {
    clearSession();
    return false;
  }
  saveTokens((await res.json()) as Tokens);
  return true;
}

export async function apiFetch<T>(
  path: string,
  init: RequestInit = {},
): Promise<T> {
  let res = await send(path, init);
  if (res.status === 401 && (await refreshTokens())) {
    res = await send(path, init);
  }
  if (!res.ok) throw await toApiError(res);
  return (await res.json()) as T;
}

export function getMe(): Promise<User> {
  return apiFetch<User>("/api/v1/auth/me");
}

export async function login(email: string, password: string): Promise<User> {
  const res = await send(
    "/api/v1/auth/login",
    { method: "POST", body: JSON.stringify({ email, password }) },
    false,
  );
  if (!res.ok) throw await toApiError(res);
  saveTokens((await res.json()) as Tokens);
  return getMe();
}

export async function restoreSession(): Promise<User | null> {
  if (!accessToken && !(await refreshTokens())) return null;
  try {
    return await getMe();
  } catch {
    return null;
  }
}

export function logout(): void {
  clearSession();
}

export type IndicatorSummary = {
  id: string;
  value: string;
  type: string;
  severity_score: number;
  confidence: number;
  tlp: string;
  status: string;
  first_seen: string;
  last_seen: string;
  expires_at: string | null;
};

export type IndicatorPage = {
  items: IndicatorSummary[];
  total: number;
  page: number;
  page_size: number;
};

export function listIndicators(params: {
  page?: number;
  page_size?: number;
  min_severity?: number;
  status?: string;
  type?: string;
} = {}): Promise<IndicatorPage> {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) search.set(key, String(value));
  }
  const query = search.toString();
  return apiFetch<IndicatorPage>(
    `/api/v1/indicators${query ? `?${query}` : ""}`,
  );
}

export type IncidentSummary = {
  id: string;
  title: string;
  description: string | null;
  status: string;
  lead_id: string | null;
  created_at: string;
};

export function listIncidents(params: {
  status?: string;
  limit?: number;
  offset?: number;
} = {}): Promise<IncidentSummary[]> {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) search.set(key, String(value));
  }
  const query = search.toString();
  return apiFetch<IncidentSummary[]>(
    `/api/v1/incidents${query ? `?${query}` : ""}`,
  );
}
export async function downloadExport(path: string): Promise<Blob> {
  let res = await send(path);
  if (res.status === 401 && (await refreshTokens())) {
    res = await send(path);
  }
  if (!res.ok) throw await toApiError(res);
  return await res.blob();
}

export type ReportSummary = {
  title: string;
  tlp: string;
  generated_at: string;
  total_indicators: number;
  severity_counts: Record<string, number>;
  type_counts: Record<string, number>;
  status_counts: Record<string, number>;
  top_indicators: Array<{
    id: string;
    value: string;
    type: string;
    severity_score: number;
    confidence: number;
    tlp: string;
  }>;
};

export type GeneratedReport = {
  report_id: string;
  title: string;
  report_type: string;
  created_at: string;
  summary: ReportSummary;
};

export function generateReport(
  title: string,
  tlp: string,
): Promise<GeneratedReport> {
  return apiFetch<GeneratedReport>("/api/v1/reports", {
    method: "POST",
    body: JSON.stringify({ title, tlp }),
  });
}