import { useState, type FormEvent } from "react";

interface LoginScreenProps {
  onLogin: (email: string, password: string) => Promise<void>;
  error: string | null;
  busy: boolean;
}

export function LoginScreen({ onLogin, error, busy }: LoginScreenProps) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!email.trim() || !password) return;
    await onLogin(email.trim(), password);
    setPassword("");
  }

  return (
    <div className="login-wrap">
      <div className="card login-card">
        <h1>ResQMesh Control Room</h1>
        <p className="muted">
          Staff sign-in required. No public sign-up. No SOS data is publicly reachable.
        </p>
        <div className="notice-box">
          MVP uses password login (Argon2id + HttpOnly SameSite=Strict cookie + CSRF). Mandatory
          MFA and hash-chained audit logs are deferred to Roadmap R1.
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
