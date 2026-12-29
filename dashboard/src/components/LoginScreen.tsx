import { useState, type FormEvent } from "react";

interface LoginScreenProps {
  onLogin: (email: string, password: string, totpCode?: string) => Promise<void>;
  error: string | null;
  busy: boolean;
}

export function LoginScreen({ onLogin, error, busy }: LoginScreenProps) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!email.trim() || !password) return;
    await onLogin(email.trim(), password, totpCode.trim() || undefined);
    setPassword("");
    setTotpCode("");
  }

  return (
    <div className="login-wrap">
      <div className="card login-card">
        <h1>ResQMesh Control Room</h1>
        <p className="muted">
          Staff sign-in required. No public sign-up. No SOS data is publicly reachable.
        </p>
        <div className="notice-box">
          Staff login uses Argon2id + HttpOnly SameSite=Strict cookies + CSRF. When MFA is enabled
          (or <code>REQUIRE_MFA=true</code>), enter your 6-digit TOTP code below.
        </div>
        <form onSubmit={handleSubmit} className="stack">
          <label className="field">
            <span>Staff Email</span>
            <input
              type="email"
              required
              autoComplete="username"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="admin@resqmesh.local"
            />
          </label>
          <label className="field">
            <span>Password</span>
            <input
              type="password"
              required
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Synthetic test account password"
            />
          </label>
          <label className="field">
            <span>TOTP Code (required if MFA enabled)</span>
            <input
              type="text"
              inputMode="numeric"
              autoComplete="one-time-code"
              maxLength={6}
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value)}
              placeholder="6-digit authenticator code (optional in MVP)"
            />
          </label>
          {error && (
            <div className="error-box" role="alert">
              {error}
            </div>
          )}
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? "Signing in…" : "Sign In"}
          </button>
        </form>
      </div>
    </div>
  );
}
