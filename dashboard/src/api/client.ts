/**
 * Typed API client for the Phase 4 FastAPI backend.
 * - Uses HttpOnly, SameSite=Strict session cookies (`credentials: "include"`).
 * - Holds the CSRF token in module memory ONLY (never localStorage/sessionStorage).
 * - Never sends private keys to the backend.
 */

import type {
  ApiSosCiphertextItem,
  AuditEntry,
  AuditVerifyResult,
  DistrictUserRow,
  HealthMetrics,
  IncidentAssignment,
  RescueTeam,
  StaffUser,
} from "../types.ts";

let csrfToken: string | null = null;

export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

export function getCsrfToken(): string | null {
  return csrfToken;
}

export class ApiError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function requestJson<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const method = (init.method ?? "GET").toUpperCase();
  if (method !== "GET" && method !== "HEAD" && csrfToken) {
    headers.set("X-CSRF-Token", csrfToken);
  }

  const res = await fetch(path, {
    ...init,
    credentials: "include",
    headers,
  });

  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const errBody = (await res.json()) as { detail?: string };
      if (typeof errBody.detail === "string") detail = errBody.detail;
    } catch {
      // Keep status text only — never leak internal payloads.
    }
    throw new ApiError(res.status, detail);
  }
  return (await res.json()) as T;
}

export interface AuthResponse {
  user: StaffUser;
  csrf_token: string;
}

export async function login(
  email: string,
  password: string,
  totpCode?: string,
  captchaToken?: string,
): Promise<AuthResponse> {
  const payload: Record<string, string> = { email, password };
  if (totpCode?.trim()) payload.totp_code = totpCode.trim();
  if (captchaToken?.trim()) payload.captcha_token = captchaToken.trim();
  const res = await requestJson<AuthResponse>("/api/v1/auth/login", {
    method: "POST",
    body: JSON.stringify(payload),
  });
  setCsrfToken(res.csrf_token);
  return res;
}

export async function fetchMe(): Promise<AuthResponse> {
  const res = await requestJson<AuthResponse>("/api/v1/auth/me");
  setCsrfToken(res.csrf_token);
  return res;
}

export async function logout(): Promise<void> {
  try {
    await requestJson<{ status: string }>("/api/v1/auth/logout", { method: "POST" });
  } finally {
    setCsrfToken(null);
  }
}

export async function fetchSosPage(
  cursor = 0,
  limit = 100,
): Promise<{ items: ApiSosCiphertextItem[]; next_cursor: number }> {
  return requestJson(`/api/v1/sos?cursor=${cursor}&limit=${limit}`);
}

export async function publishControlFrame(
  frameB64: string,
  reauth?: { totp?: string; password?: string },
): Promise<{ status: string; dedup_hash: string; server_seq: number }> {
  const headers: Record<string, string> = {};
  if (reauth?.totp?.trim()) headers["X-Reauth-TOTP"] = reauth.totp.trim();
  if (reauth?.password) headers["X-Reauth-Password"] = reauth.password;
  return requestJson("/api/v1/control", {
    method: "POST",
    headers,
    body: JSON.stringify({ frame_b64: frameB64 }),
  });
}

export async function fetchHealthMetrics(): Promise<HealthMetrics> {
  return requestJson("/api/v1/health/metrics");
}

export async function fetchDistrictUsers(): Promise<{ items: DistrictUserRow[] }> {
  return requestJson("/api/v1/users");
}

export async function fetchTeams(): Promise<{ items: RescueTeam[] }> {
  return requestJson("/api/v1/teams");
}

export async function createTeam(name: string): Promise<RescueTeam> {
  return requestJson("/api/v1/teams", { method: "POST", body: JSON.stringify({ name }) });
}

export async function fetchAssignments(): Promise<{ items: IncidentAssignment[] }> {
  return requestJson("/api/v1/assignments");
}

export async function assignTeam(
  sosId: string,
  teamId: string,
  status: "TEAM_ASSIGNED" | "RESOLVED",
  note: string,
): Promise<IncidentAssignment & { team_name: string }> {
  return requestJson("/api/v1/assignments", {
    method: "POST",
    body: JSON.stringify({ sos_id: sosId, team_id: teamId, status, note }),
  });
}

export async function enrollMfa(): Promise<{ secret_b32: string; otpauth_uri: string }> {
  return requestJson("/api/v1/auth/mfa/enroll", { method: "POST" });
}

export async function confirmMfa(totpCode: string): Promise<{ mfa_enabled: boolean }> {
  return requestJson("/api/v1/auth/mfa/confirm", {
    method: "POST",
    body: JSON.stringify({ totp_code: totpCode.trim() }),
  });
}

export async function fetchAuditLogs(): Promise<{ items: AuditEntry[] }> {
  return requestJson("/api/v1/audit?limit=50");
}

export async function verifyAuditChain(): Promise<AuditVerifyResult> {
  return requestJson("/api/v1/audit/verify");
}
