import { useState, type FormEvent } from "react";
import type { KeyStatus } from "../types.ts";

interface KeyUnlockBarProps {
  status: KeyStatus;
  keyMode: "worker" | "daemon";
  onUnlockDecryption: (privHex: string) => Promise<void>;
  onUnlockSigning: (seedHex: string) => Promise<void>;
  onUnlockDaemon: (daemonToken: string, passphrase: string) => Promise<void>;
  onLockAll: () => Promise<void>;
}

/**
 * Unlocks synthetic district keys via either:
 * - Browser Web Worker RAM (MVP, test data only), OR
 * - Local Control-Room Python Daemon (triage/daemon.py; zero private keys in browser).
 */
export function KeyUnlockBar({
  status,
  keyMode,
  onUnlockDecryption,
  onUnlockSigning,
  onUnlockDaemon,
  onLockAll,
}: KeyUnlockBarProps) {
  const [encInput, setEncInput] = useState("");
  const [signInput, setSignInput] = useState("");
  const [daemonToken, setDaemonToken] = useState("");
  const [daemonPass, setDaemonPass] = useState("");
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

  async function handleDaemonUnlock(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await onUnlockDaemon(daemonToken, daemonPass);
      setDaemonPass("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to unlock local daemon");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card key-bar" aria-label="In-memory synthetic key controls">
      <div className="key-bar-row">
        <div className="key-status">
          <span className="pill pill-info">
            Custody: {keyMode === "daemon" ? "Local Daemon (keys off browser)" : "Browser Web Worker (MVP test only)"}
          </span>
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
                placeholder="Web Worker: X25519 priv hex (64 chars)"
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
                placeholder="Web Worker: Ed25519 seed hex (64 chars)"
                value={signInput}
                onChange={(e) => setSignInput(e.target.value)}
                aria-label="Synthetic Ed25519 signing seed hex"
              />
              <button type="submit" className="btn btn-primary" disabled={busy || !signInput.trim()}>
                Unlock Sign
              </button>
            </form>
          )}
          {!status.decryptionUnlocked && !status.signingUnlocked && (
            <form onSubmit={handleDaemonUnlock} className="inline-form">
              <input
                type="password"
                autoComplete="off"
                placeholder="Local daemon token"
                value={daemonToken}
                onChange={(e) => setDaemonToken(e.target.value)}
                aria-label="Local daemon token"
              />
              <input
                type="password"
                autoComplete="off"
                placeholder="Key bundle passphrase"
                value={daemonPass}
                onChange={(e) => setDaemonPass(e.target.value)}
                aria-label="Key bundle passphrase"
              />
              <button
                type="submit"
                className="btn btn-secondary"
                disabled={busy || !daemonToken.trim() || !daemonPass}
              >
                Use Local Daemon
              </button>
            </form>
          )}
        </div>
      )}

      <p className="tiny muted">
        Web Worker mode keeps test keys in RAM only (never persisted). Local Daemon mode keeps keys
        completely off the browser via <code>triage/daemon.py</code>.
      </p>
      {error && (
        <div className="error-box" role="alert">
          {error}
        </div>
      )}
    </section>
  );
}
