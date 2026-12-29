import { useState, type FormEvent } from "react";
import type { AlertDraft } from "../types.ts";

interface AlertComposerProps {
  signingUnlocked: boolean;
  onSendSignedAlert: (
    draft: AlertDraft,
    reauth?: { totp?: string; password?: string },
  ) => Promise<{ dedupHashHex: string; serverSeq: number }>;
}

const SEVERITY_LABELS: Record<1 | 2 | 3 | 4, string> = {
  1: "INFO",
  2: "ADVISORY",
  3: "WARNING",
  4: "CRITICAL",
};

export function AlertComposer({ signingUnlocked, onSendSignedAlert }: AlertComposerProps) {
  const [severity, setSeverity] = useState<1 | 2 | 3 | 4>(3);
  const [districtCode, setDistrictCode] = useState("COASTAL-EAST");
  const [lang, setLang] = useState("en");
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const [ttlHours, setTtlHours] = useState(6);
  const [alertSeq, setAlertSeq] = useState(1);
  const [reauthTotp, setReauthTotp] = useState("");
  const [previewOpen, setPreviewOpen] = useState(false);
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  function handlePreview(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setResult(null);
    if (!title.trim() || !body.trim() || !districtCode.trim()) {
      setError("District code, title, and body are required.");
      return;
    }
    setConfirmed(false);
    setPreviewOpen(true);
  }

  async function handlePublish() {
    if (!confirmed || !signingUnlocked) return;
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const res = await onSendSignedAlert(
        {
          severity,
          districtCode: districtCode.trim(),
          lang,
          title: title.trim(),
          body: body.trim(),
          ttlHours,
          alertSeq,
        },
        reauthTotp.trim() ? { totp: reauthTotp.trim() } : undefined,
      );
      setReauthTotp("");
      setResult(
        `Signed ALERT published to downlink queue (seq #${res.serverSeq}, hash ${res.dedupHashHex.slice(0, 12)}…).`,
      );
      setAlertSeq((s) => s + 1);
      setPreviewOpen(false);
      setConfirmed(false);
      setTitle("");
      setBody("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to sign or publish alert");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card composer-card" aria-label="Compose signed alert">
      <h2>Compose Verified Official Alert</h2>
      <p className="muted tiny">
        Signed locally inside the Web Worker with the synthetic district Ed25519 key. Phones verify
        the signature before displaying the alert; unverified alerts are never shown.
      </p>

      <form onSubmit={handlePreview} className="stack">
        <div className="form-grid">
          <label className="field">
            <span>Severity</span>
            <select
              value={severity}
              onChange={(e) => setSeverity(Number(e.target.value) as 1 | 2 | 3 | 4)}
            >
              <option value={1}>INFO</option>
              <option value={2}>ADVISORY</option>
              <option value={3}>WARNING</option>
              <option value={4}>CRITICAL</option>
            </select>
          </label>
          <label className="field">
            <span>Target District Code</span>
            <input
              type="text"
              required
              maxLength={32}
              value={districtCode}
              onChange={(e) => setDistrictCode(e.target.value)}
            />
          </label>
          <label className="field">
            <span>Language</span>
            <select value={lang} onChange={(e) => setLang(e.target.value)}>
              <option value="en">English (en)</option>
              <option value="hi">Hindi (hi)</option>
              <option value="te">Telugu (te)</option>
              <option value="ta">Tamil (ta)</option>
              <option value="or">Odia (or)</option>
            </select>
          </label>
          <label className="field">
            <span>Expiry (hours)</span>
            <input
              type="number"
              min={1}
              max={168}
              value={ttlHours}
              onChange={(e) => setTtlHours(Number(e.target.value))}
            />
          </label>
          <label className="field">
            <span>Alert sequence #</span>
            <input
              type="number"
              min={1}
              value={alertSeq}
              onChange={(e) => setAlertSeq(Math.max(1, Number(e.target.value)))}
            />
          </label>
        </div>

        <label className="field">
          <span>Title (max 120 chars)</span>
          <input
            type="text"
            required
            maxLength={120}
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="Cyclone warning (SYNTHETIC TEST)"
          />
        </label>

        <label className="field">
          <span>Message body (max 1000 chars)</span>
          <textarea
            required
            rows={4}
            maxLength={1000}
            value={body}
            onChange={(e) => setBody(e.target.value)}
            placeholder="Move away from low-lying areas. Call 112 in emergencies."
          />
        </label>

        <button type="submit" className="btn btn-secondary">
          Preview Alert Before Signing
        </button>
      </form>

      {previewOpen && (
        <div className="preview-box">
          <h3>Preview (verify before signing)</h3>
          <div className={`alert-preview alert-sev-${severity}`}>
            <strong>
              [{SEVERITY_LABELS[severity]}] {title}
            </strong>
            <div className="tiny muted">
              District: {districtCode} • Lang: {lang} • Seq: {alertSeq} • Expires in {ttlHours}h
            </div>
            <p>{body}</p>
          </div>
          <label className="checkbox-inline">
            <input
              type="checkbox"
              checked={confirmed}
              onChange={(e) => setConfirmed(e.target.checked)}
            />
            I confirm this is a synthetic test alert and want to sign &amp; queue it for downlink.
          </label>
          <label className="field">
            <span>Re-auth TOTP (required if MFA enabled)</span>
            <input
              type="text"
              inputMode="numeric"
              maxLength={6}
              placeholder="Fresh 6-digit code"
              value={reauthTotp}
              onChange={(e) => setReauthTotp(e.target.value)}
            />
          </label>
          <div className="row-actions">
            <button
              type="button"
              className="btn btn-primary"
              disabled={!confirmed || !signingUnlocked || busy}
              onClick={handlePublish}
            >
              {busy
                ? "Signing & publishing…"
                : signingUnlocked
                  ? "Sign & Publish Alert"
                  : "Unlock signing key first"}
            </button>
            <button type="button" className="btn btn-link" onClick={() => setPreviewOpen(false)}>
              Cancel
            </button>
          </div>
        </div>
      )}

      {result && <div className="ok-box">{result}</div>}
      {error && (
        <div className="error-box" role="alert">
          {error}
        </div>
      )}
    </section>
  );
}
