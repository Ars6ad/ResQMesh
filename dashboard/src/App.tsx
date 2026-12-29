import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ApiError,
  assignTeam,
  confirmMfa,
  createTeam,
  enrollMfa,
  fetchAuditLogs,
  fetchDistrictUsers,
  fetchHealthMetrics,
  fetchMe,
  fetchSosPage,
  fetchTeams,
  login,
  logout,
  publishControlFrame,
  verifyAuditChain,
} from "./api/client.ts";
import {
  daemonDecryptBatch,
  daemonLock,
  daemonSignAck,
  daemonSignAlert,
  daemonUnlock,
  setDaemonToken,
} from "./api/daemonClient.ts";
import { AlertComposer } from "./components/AlertComposer.tsx";
import { HealthPanel } from "./components/HealthPanel.tsx";
import { IncidentDetail } from "./components/IncidentDetail.tsx";
import { KeyUnlockBar } from "./components/KeyUnlockBar.tsx";
import { LoginScreen } from "./components/LoginScreen.tsx";
import { SosMap } from "./components/SosMap.tsx";
import { SosQueue } from "./components/SosQueue.tsx";
import { TIER_RANK, assessPriority, findDuplicateSuggestions } from "./triage/rules.ts";
import type {
  AckDraft,
  AlertDraft,
  ApiSosCiphertextItem,
  AuditEntry,
  AuditVerifyResult,
  DistrictUserRow,
  HealthMetrics,
  KeyStatus,
  PriorityOverride,
  PriorityTier,
  RescueTeam,
  SosIncident,
  StaffUser,
} from "./types.ts";
import { CryptoWorkerClient } from "./workers/cryptoClient.ts";

const MIN_POW_BITS = Number(import.meta.env.VITE_MIN_POW_BITS ?? "14");
const EMPTY_KEY_STATUS: KeyStatus = {
  decryptionUnlocked: false,
  encKeyIdHex: null,
  signingUnlocked: false,
  signKeyIdHex: null,
};

type TabKey = "ops" | "alerts" | "health";

export function App() {
  const cryptoRef = useRef<CryptoWorkerClient | null>(null);
  if (!cryptoRef.current) {
    cryptoRef.current = new CryptoWorkerClient();
  }

  const [authLoading, setAuthLoading] = useState(true);
  const [user, setUser] = useState<StaffUser | null>(null);
  const [loginError, setLoginError] = useState<string | null>(null);
  const [loginBusy, setLoginBusy] = useState(false);

  const [tab, setTab] = useState<TabKey>("ops");
  const [keyMode, setKeyMode] = useState<"worker" | "daemon">("worker");
  const keyModeRef = useRef<"worker" | "daemon">("worker");
  const [keyStatus, setKeyStatus] = useState<KeyStatus>(EMPTY_KEY_STATUS);
  const [incidentsById, setIncidentsById] = useState<Map<string, SosIncident>>(() => new Map());
  const [cursor, setCursor] = useState(0);
  const cursorRef = useRef(0);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [overrides, setOverrides] = useState<Record<string, PriorityOverride>>({});
  const [sseStatus, setSseStatus] = useState<"connected" | "connecting" | "offline">("offline");
  const [metrics, setMetrics] = useState<HealthMetrics | null>(null);
  const [users, setUsers] = useState<DistrictUserRow[] | null>(null);
  const [teams, setTeams] = useState<RescueTeam[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditEntry[] | null>(null);
  const [auditCheck, setAuditCheck] = useState<AuditVerifyResult | null>(null);
  const [bannerNote, setBannerNote] = useState<string | null>(null);

  // Filters
  const [tierFilter, setTierFilter] = useState<PriorityTier | "ALL">("ALL");
  const [clockSuspectOnly, setClockSuspectOnly] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");

  useEffect(() => {
    let active = true;
    fetchMe()
      .then((res) => {
        if (active) setUser(res.user);
      })
      .catch(() => {
        if (active) setUser(null);
      })
      .finally(() => {
        if (active) setAuthLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const decryptAndMerge = useCallback(
    async (rawItems: ApiSosCiphertextItem[]) => {
      if (rawItems.length === 0) return;
      const reqItems = rawItems.map((i) => ({ id: i.id, frameB64: i.frame_b64 }));
      const outcomes =
        keyModeRef.current === "daemon"
          ? await daemonDecryptBatch(reqItems, MIN_POW_BITS)
          : await cryptoRef.current!.decryptBatch(reqItems, MIN_POW_BITS);
      const outcomeMap = new Map(outcomes.map((o) => [o.id, o]));
      setIncidentsById((prev) => {
        const next = new Map(prev);
        for (const meta of rawItems) {
          const out = outcomeMap.get(meta.id);
          if (out?.ok) {
            next.set(meta.id, {
              meta,
              status: "decrypted",
              payload: out.payload,
              clockSuspectCombined: meta.clock_suspect || out.payload.clockUncertain,
            });
          } else if ("locked" in (out ?? {}) && (out as { locked?: boolean }).locked) {
            next.set(meta.id, {
              meta,
              status: "locked",
              clockSuspectCombined: meta.clock_suspect,
            });
          } else {
            next.set(meta.id, {
              meta,
              status: "error",
              error: out?.error ?? "Decryption error",
              clockSuspectCombined: meta.clock_suspect,
            });
          }
        }
        return next;
      });
    },
    [],
  );

  const loadNewSos = useCallback(
    async (fromCursor: number) => {
      let nextCur = fromCursor;
      let loops = 0;
      while (loops < 20) {
        const page = await fetchSosPage(nextCur, 100);
        if (page.items.length === 0) break;
        await decryptAndMerge(page.items);
        nextCur = page.next_cursor;
        cursorRef.current = nextCur;
        setCursor(nextCur);
        if (page.items.length < 100) break;
        loops += 1;
      }
    },
    [decryptAndMerge],
  );

  const refreshHealth = useCallback(async () => {
    if (!user) return;
    try {
      const m = await fetchHealthMetrics();
      setMetrics(m);
      const t = await fetchTeams();
      setTeams(t.items);
      if (user.role === "DISTRICT_ADMIN") {
        const u = await fetchDistrictUsers();
        setUsers(u.items);
        const a = await fetchAuditLogs();
        setAuditLogs(a.items);
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) setUser(null);
    }
  }, [user]);

  // Initial load + SSE live stream when authenticated
  useEffect(() => {
    if (!user) return;
    let cancelled = false;

    setBannerNote(null);
    loadNewSos(0)
      .then(() => refreshHealth())
      .catch((err) => {
        if (!cancelled) setBannerNote(err instanceof Error ? err.message : "Failed to load SOS queue");
      });

    setSseStatus("connecting");
    const es = new EventSource(`/api/v1/events/stream?last_event_id=0`, { withCredentials: true });
    es.onopen = () => {
      if (!cancelled) setSseStatus("connected");
    };
    es.addEventListener("sos_received", () => {
      if (cancelled) return;
      loadNewSos(cursorRef.current).catch(() => {});
      refreshHealth().catch(() => {});
    });
    es.onerror = () => {
      if (!cancelled) setSseStatus("offline");
    };

    return () => {
      cancelled = true;
      es.close();
      setSseStatus("offline");
    };
  }, [user, loadNewSos, refreshHealth]);

  // Wipe keys on unmount / tab close
  useEffect(() => {
    return () => {
      cryptoRef.current?.lockAndReset().catch(() => {});
    };
  }, []);

  async function handleLogin(email: string, password: string, totpCode?: string) {
    setLoginBusy(true);
    setLoginError(null);
    try {
      const res = await login(email, password, totpCode);
      setUser(res.user);
      cursorRef.current = 0;
      setCursor(0);
      setIncidentsById(new Map());
    } catch (err) {
      setLoginError(err instanceof Error ? err.message : "Sign-in failed");
    } finally {
      setLoginBusy(false);
    }
  }

  async function handleLogout() {
    await logout().catch(() => {});
    if (keyModeRef.current === "daemon") {
      await daemonLock();
      setDaemonToken(null);
    }
    const locked = await cryptoRef.current!.lockAndReset();
    keyModeRef.current = "worker";
    setKeyMode("worker");
    setKeyStatus(locked);
    setIncidentsById(new Map());
    setSelectedId(null);
    setMetrics(null);
    setUsers(null);
    setTeams([]);
    setAuditLogs(null);
    setAuditCheck(null);
    setOverrides({});
    setUser(null);
  }

  async function handleUnlockDecryption(privHex: string) {
    keyModeRef.current = "worker";
    setKeyMode("worker");
    const status = await cryptoRef.current!.unlockDecryption(privHex);
    setKeyStatus(status);
    const existing = Array.from(incidentsById.values()).map((i) => i.meta);
    if (existing.length > 0) await decryptAndMerge(existing);
  }

  async function handleUnlockSigning(seedHex: string) {
    keyModeRef.current = "worker";
    setKeyMode("worker");
    const status = await cryptoRef.current!.unlockSigning(seedHex);
    setKeyStatus(status);
  }

  async function handleUnlockDaemon(token: string, passphrase: string) {
    setDaemonToken(token);
    try {
      const status = await daemonUnlock(passphrase);
      await cryptoRef.current!.lockAndReset();
      keyModeRef.current = "daemon";
      setKeyMode("daemon");
      setKeyStatus(status);
      const existing = Array.from(incidentsById.values()).map((i) => i.meta);
      if (existing.length > 0) await decryptAndMerge(existing);
    } catch (err) {
      setDaemonToken(null);
      throw err;
    }
  }

  async function handleLockAll() {
    if (keyModeRef.current === "daemon") {
      await daemonLock();
      setDaemonToken(null);
    }
    const locked = await cryptoRef.current!.lockAndReset();
    keyModeRef.current = "worker";
    setKeyMode("worker");
    setKeyStatus(locked);
    setIncidentsById((prev) => {
      const next = new Map<string, SosIncident>();
      for (const [id, inc] of prev) {
        next.set(id, {
          meta: inc.meta,
          status: "locked",
          clockSuspectCombined: inc.meta.clock_suspect,
        });
      }
      return next;
    });
  }

  async function handleSendSignedAlert(
    draft: AlertDraft,
    reauth?: { totp?: string; password?: string },
  ) {
    const signed =
      keyModeRef.current === "daemon"
        ? await daemonSignAlert(draft)
        : await cryptoRef.current!.signAlert(draft);
    const res = await publishControlFrame(signed.frameB64, reauth);
    return { dedupHashHex: res.dedup_hash, serverSeq: res.server_seq };
  }

  async function handleSendSignedAck(
    draft: AckDraft,
    reauth?: { totp?: string; password?: string },
  ) {
    const signed =
      keyModeRef.current === "daemon"
        ? await daemonSignAck(draft)
        : await cryptoRef.current!.signAck(draft);
    const res = await publishControlFrame(signed.frameB64, reauth);
    return { dedupHashHex: res.dedup_hash, serverSeq: res.server_seq };
  }

  async function handleConfirmMfa(code: string) {
    const res = await confirmMfa(code);
    if (res.mfa_enabled) {
      setUser((prev) => (prev ? { ...prev, mfa_enabled: true, mfa_enrollment_required: false } : prev));
    }
  }

  async function handleCreateTeam(name: string) {
    await createTeam(name);
    await refreshHealth();
  }

  async function handleAssignTeam(
    sosId: string,
    teamId: string,
    status: "TEAM_ASSIGNED" | "RESOLVED",
    note: string,
  ): Promise<string> {
    const res = await assignTeam(sosId, teamId, status, note);
    await refreshHealth();
    return `Assigned ${res.team_name} (${res.status}).`;
  }

  async function handleVerifyAudit() {
    const res = await verifyAuditChain();
    setAuditCheck(res);
  }

  const allIncidents = useMemo(() => Array.from(incidentsById.values()), [incidentsById]);

  const rankedRows = useMemo(() => {
    const rows = allIncidents.map((incident) => ({
      incident,
      priority: assessPriority(incident, overrides[incident.meta.id]),
      duplicates: findDuplicateSuggestions(incident, allIncidents),
    }));
    rows.sort((a, b) => {
      const rankDiff = TIER_RANK[b.priority.tier] - TIER_RANK[a.priority.tier];
      if (rankDiff !== 0) return rankDiff;
      const scoreDiff = b.priority.score - a.priority.score;
      if (scoreDiff !== 0) return scoreDiff;
      return b.incident.meta.received_at_sec - a.incident.meta.received_at_sec;
    });
    return rows;
  }, [allIncidents, overrides]);

  const filteredRows = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return rankedRows.filter((r) => {
      if (tierFilter !== "ALL" && r.priority.tier !== tierFilter) return false;
      if (clockSuspectOnly && !r.incident.clockSuspectCombined) return false;
      if (q) {
        const hay = [
          r.incident.meta.id,
          r.incident.meta.dedup_hash,
          r.incident.payload?.text ?? "",
          r.priority.reasons.join(" "),
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [rankedRows, tierFilter, clockSuspectOnly, searchQuery]);

  const selectedRow = rankedRows.find((r) => r.incident.meta.id === selectedId) ?? null;

  return (
    <div className="app-shell">
      <div className="test-banner" role="alert">
        <strong>TEST DATA ONLY</strong> — Browser decryption in a Web Worker (Phase 5 MVP). Never
        use real victim data or production private keys here.
      </div>

      {authLoading ? (
        <div className="login-wrap">
          <p className="muted">Checking staff session…</p>
        </div>
      ) : !user ? (
        <LoginScreen onLogin={handleLogin} error={loginError} busy={loginBusy} />
      ) : (
        <>
          <header className="topbar">
            <div>
              <h1>ResQMesh Control Room</h1>
              <span className="tiny muted">
                {user.email} • {user.role} • SSE: {sseStatus} • Cursor: {cursor}
              </span>
            </div>
            <nav className="tabs" aria-label="Dashboard sections">
              <button
                type="button"
                className={`tab-btn ${tab === "ops" ? "active" : ""}`}
                onClick={() => setTab("ops")}
              >
                Map &amp; Queue ({allIncidents.length})
              </button>
              <button
                type="button"
                className={`tab-btn ${tab === "alerts" ? "active" : ""}`}
                onClick={() => setTab("alerts")}
              >
                Alerts
              </button>
              <button
                type="button"
                className={`tab-btn ${tab === "health" ? "active" : ""}`}
                onClick={() => {
                  setTab("health");
                  refreshHealth();
                }}
              >
                Health
              </button>
            </nav>
            <div className="row-actions">
              <button type="button" className="btn btn-secondary" onClick={() => loadNewSos(cursor)}>
                Sync
              </button>
              <button type="button" className="btn btn-secondary" onClick={handleLogout}>
                Sign Out
              </button>
            </div>
          </header>

          <main className="main-content">
            <KeyUnlockBar
              status={keyStatus}
              keyMode={keyMode}
              onUnlockDecryption={handleUnlockDecryption}
              onUnlockSigning={handleUnlockSigning}
              onUnlockDaemon={handleUnlockDaemon}
              onLockAll={handleLockAll}
            />

            {bannerNote && (
              <div className="error-box" role="alert">
                {bannerNote}
              </div>
            )}

            {tab === "ops" && (
              <div className="ops-grid">
                <SosQueue
                  rows={filteredRows}
                  selectedId={selectedId}
                  onSelect={setSelectedId}
                  tierFilter={tierFilter}
                  onTierFilterChange={setTierFilter}
                  clockSuspectOnly={clockSuspectOnly}
                  onClockSuspectToggle={setClockSuspectOnly}
                  searchQuery={searchQuery}
                  onSearchChange={setSearchQuery}
                />
                <div className="ops-right">
                  <SosMap
                    items={filteredRows}
                    selectedId={selectedId}
                    onSelect={setSelectedId}
                  />
                  <IncidentDetail
                    incident={selectedRow?.incident ?? null}
                    priority={selectedRow?.priority ?? null}
                    duplicates={selectedRow?.duplicates ?? []}
                    signingUnlocked={keyStatus.signingUnlocked}
                    teams={teams}
                    onAssignTeam={handleAssignTeam}
                    onOverridePriority={(id, ov) =>
                      setOverrides((prev) => {
                        const next = { ...prev };
                        if (ov) next[id] = ov;
                        else delete next[id];
                        return next;
                      })
                    }
                    onSelectIncident={setSelectedId}
                    onSendSignedAck={handleSendSignedAck}
                  />
                </div>
              </div>
            )}

            {tab === "alerts" && (
              <AlertComposer
                signingUnlocked={keyStatus.signingUnlocked}
                onSendSignedAlert={handleSendSignedAlert}
              />
            )}

            {tab === "health" && (
              <HealthPanel
                user={user}
                sseStatus={sseStatus}
                metrics={metrics}
                users={users}
                teams={teams}
                auditLogs={auditLogs}
                auditCheck={auditCheck}
                onCreateTeam={handleCreateTeam}
                onVerifyAudit={handleVerifyAudit}
                onEnrollMfa={enrollMfa}
                onConfirmMfa={handleConfirmMfa}
                onRefresh={refreshHealth}
              />
            )}
          </main>
        </>
      )}
    </div>
  );
}
