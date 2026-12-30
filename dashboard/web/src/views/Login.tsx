import { useRef, useState } from "react";
import { api, ApiError } from "../api";
import { ErrorBanner } from "../components/Feedback";
import { ShieldMark } from "../components/Icons";
import { MotionToggle } from "../components/MotionToggle";
import { describeError, type Problem } from "../errors";
import { Barrier, type BarrierHandle } from "../scene/Barrier";
import type { Dome } from "../scene/engine";

// Kept in step with .login-page in styles.css, which places the form inside.
const NARROW = 900;

function loginDome(width: number, height: number): Dome {
  if (width < NARROW) {
    const r = Math.max(width * 0.95, 480);
    const top = Math.min(height * 0.3, 230);
    return { x: width / 2, y: top + r, r, down: true };
  }
  const r = Math.max(height * 0.66, 400);
  return { x: width * 0.74, y: height / 2, r, down: false };
}

export function Login({
  expired,
  onSignedIn,
}: {
  expired: boolean;
  onSignedIn: (user: string) => void;
}) {
  const [user, setUser] = useState("");
  const [password, setPassword] = useState("");
  const [reveal, setReveal] = useState(false);
  const [error, setError] = useState<Problem | null>(null);
  const [attempts, setAttempts] = useState(0);
  const [stage, setStage] = useState<"idle" | "busy" | "opening">("idle");
  const barrier = useRef<BarrierHandle>(null);
  const busy = stage !== "idle";

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (busy) return;
    setStage("busy");
    setError(null);
    try {
      const session = await api.login(user, password);
      setStage("opening");
      await barrier.current?.open();
      onSignedIn(session.user);
    } catch (err) {
      setStage("idle");
      setAttempts((n) => n + 1);
      // The API answers the same way for a wrong user and a wrong password, so
      // there is nothing here to distinguish between them either. Only a 401
      // means that, though: a server that is down or timing out must not be
      // reported as a mistyped password.
      if (err instanceof ApiError && err.status === 401) {
        barrier.current?.deny();
        setError({ title: "Usuario o contraseña incorrectos." });
      } else if (err instanceof ApiError && err.status === 429) {
        barrier.current?.deny();
        setError({
          title:
            "Demasiados intentos fallidos. Espera unos minutos antes de volver a probar.",
          detail: `${err.message} (HTTP 429)`,
        });
      } else {
        setError(describeError(err, "No se pudo iniciar sesión."));
      }
    }
  };

  return (
    <div className={`login-page login-${stage}`}>
      <Barrier
        ref={barrier}
        layout={loginDome}
        ambient={9}
        className="login-scene"
        playful
      />

      <header className="login-brand">
        <ShieldMark />
        <h1 aria-label="Open Shield">
          <span>Open</span>
          <span>Shield</span>
        </h1>
        <p>Cada petición se decide en esta línea.</p>
      </header>

      <form className="login-form" onSubmit={submit}>
        {/* The key restarts the shake for every refusal, not just the first. */}
        <div key={attempts} className={error ? "login-fields refused" : "login-fields"}>
          <h2>Panel de administración</h2>

          {expired && !error && (
            <p className="note" role="status">
              Tu sesión expiró. Vuelve a entrar para continuar.
            </p>
          )}

          <label>
            Usuario
            <input
              type="text"
              name="username"
              autoComplete="username"
              autoCapitalize="none"
              spellCheck={false}
              required
              value={user}
              onChange={(e) => setUser(e.target.value)}
            />
          </label>

          <div className="password-field">
            <label htmlFor="login-password">Contraseña</label>
            <input
              id="login-password"
              type={reveal ? "text" : "password"}
              name="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
            <button
              type="button"
              className="quiet"
              aria-pressed={reveal}
              aria-label="Mostrar contraseña"
              onClick={() => setReveal((v) => !v)}
            >
              {reveal ? "Ocultar" : "Mostrar"}
            </button>
          </div>

          {error && <ErrorBanner problem={error} />}

          <button type="submit" className="login-submit" disabled={busy} aria-busy={busy}>
            {stage === "opening" ? (
              "Adelante"
            ) : busy ? (
              <>
                <span className="spinner" aria-hidden="true" />
                Entrando…
              </>
            ) : (
              "Entrar"
            )}
          </button>
        </div>
      </form>

      <MotionToggle className="login-motion" />
    </div>
  );
}
