import { useState, type FormEvent } from "react";
import type { KeyStatus } from "../types.ts";

interface KeyUnlockBarProps {
  status: KeyStatus;
  onUnlockDecryption: (privHex: string) => Promise<void>;
  onUnlockSigning: (seedHex: string) => Promise<void>;
  onLockAll: () => Promise<void>;
}

/**
 * Unlocks synthetic district keys ONLY inside the Web Worker's memory.
 * Inputs clear immediately on submit. Never persisted to localStorage, cookies, or backend.
 */
export function KeyUnlockBar({
  status,
  onUnlockDecryption,
  onUnlockSigning,
  onLockAll,
}: KeyUnlockBarProps) {
  const [encInput, setEncInput] = useState("");
  const [signInput, setSignInput] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function handleUnlockDec(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await onUnlockDecryption(encInput);
      setEncInput("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to unlock decryption key");
    } finally {
      setBusy(false);
    }
  }

  async function handleUnlockSign(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await onUnlockSigning(signInput);
      setSignInput("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to unlock signing key");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card key-bar" aria-label="In-memory synthetic key controls">
      <div className="key-bar-row">
        <div className="key-status">
          <span className={`pill ${status.decryptionUnlocked ? "pill-ok" : "pill-warn"}`}>
            Decrypt: {status.decryptionUnlocked ? `Unlocked (${status.encKeyIdHex})` : "Locked"}
          </span>
          <span className={`pill ${status.signingUnlocked ? "pill-ok" : "pill-warn"}`}>
            Sign Alerts/ACKs: {status.signingUnlocked ? `Unlocked (${status.signKeyIdHex})` : "Locked"}
          </span>
        </div>
        {(status.decryptionUnlocked || status.signingUnlocked) && (
          <button type="button" className="btn btn-secondary" onClick={onLockAll}>
            Lock &amp; Wipe Keys
          </button>
        )}
      </div>

      {(!status.decryptionUnlocked || !status.signingUnlocked) && (
        <div className="key-forms">
          {!status.decryptionUnlocked && (
            <form onSubmit={handleUnlockDec} className="inline-form">
              <input
                type="password"
                autoComplete="off"
                spellCheck={false}
                placeholder="Paste synthetic X25519 private key (64 hex chars)"
                value={encInput}
                onChange={(e) => setEncInput(e.target.value)}
                aria-label="Synthetic X25519 decryption private key hex"
              />
              <button type="submit" className="btn btn-primary" disabled={busy || !encInput.trim()}>
                Unlock Decrypt
              </button>
            </form>
          )}
          {!status.signingUnlocked && (
            <form onSubmit={handleUnlockSign} className="inline-form">
              <input
                type="password"
                autoComplete="off"
                spellCheck={false}
                placeholder="Paste synthetic Ed25519 signing seed (64 hex chars)"
                value={signInput}
                onChange={(e) => setSignInput(e.target.value)}
                aria-label="Synthetic Ed25519 signing seed hex"
              />
              <button type="submit" className="btn btn-primary" disabled={busy || !signInput.trim()}>
                Unlock Sign
              </button>
            </form>
          )}
        </div>
      )}

      <p className="tiny muted">
        Keys stay in Web Worker RAM only and are never sent to the backend or stored in browser
        storage. For synthetic testing, see <code>protocol/vectors/phase3_vectors.json</code> and{" "}
        <code>docs/PHASE5_TEST_STEPS.md</code>.
      </p>
      {error && (
        <div className="error-box" role="alert">
          {error}
        </div>
      )}
    </section>
  );
}
