import { useEffect, useState } from "react";
import { api, setUnauthorizedHandler } from "./api";
import {
  AuditIcon,
  ChainIcon,
  ExitIcon,
  LiveIcon,
  RulesIcon,
  ShieldMark,
} from "./components/Icons";
import { MotionToggle } from "./components/MotionToggle";
import { useDelayedFlag } from "./hooks";
import { Events } from "./views/Events";
import { Forensics } from "./views/Forensics";
import { Live } from "./views/Live";
import { Login } from "./views/Login";
import { Rules } from "./views/Rules";

type Tab = "live" | "events" | "rules" | "forensics";

const TABS: { id: Tab; label: string; Icon: () => JSX.Element }[] = [
  { id: "live", label: "En vivo", Icon: LiveIcon },
  { id: "events", label: "Auditoría", Icon: AuditIcon },
  { id: "rules", label: "Reglas", Icon: RulesIcon },
  { id: "forensics", label: "Forense", Icon: ChainIcon },
];

export function App() {
  const [user, setUser] = useState<string | null>(null);
  const [checking, setChecking] = useState(true);
  const [tab, setTab] = useState<Tab>("live");
  // Views stay mounted once visited. Unmounting on every tab switch threw
  // away the live feed's buffer and the last page of every view, so coming
  // back meant a skeleton and an empty feed for data that was just there.
  const [visited, setVisited] = useState<ReadonlySet<Tab>>(new Set(["live"]));
  const [expired, setExpired] = useState(false);
  const [leaving, setLeaving] = useState(false);
  // The sign-in ends with the shield filling the screen; the shell then picks
  // that colour up and folds it into the navigation. Only then: a reload with
  // a live session goes straight to work.
  const [arriving, setArriving] = useState(false);
  const showBoot = useDelayedFlag(checking);

  useEffect(() => {
    api
      .session()
      .then((s) => setUser(s.user))
      .catch(() => setUser(null))
      .finally(() => setChecking(false));
  }, []);

  // Any signed-in call that answers 401 means the session is gone. The
  // screens would otherwise each show a raw "no session" error; the only
  // useful answer is the sign-in form, saying why it is back.
  useEffect(() => {
    setUnauthorizedHandler(() => {
      setExpired(true);
      setUser(null);
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  if (checking) {
    // Under the indicator delay the check is invisible; past it, the brand
    // mark says what is loading rather than a bare "Cargando…".
    return (
      <div className="boot" aria-busy="true">
        {showBoot && (
          <div className="boot-mark" role="status">
            <ShieldMark />
            <span>Comprobando la sesión…</span>
          </div>
        )}
      </div>
    );
  }

  if (!user) {
    return (
      <Login
        expired={expired}
        onSignedIn={(name) => {
          setExpired(false);
          setArriving(true);
          setUser(name);
        }}
      />
    );
  }

  return (
    <div className={arriving ? "app app-arriving" : "app"}>
      <header className="rail">
        <div className="brand">
          <ShieldMark />
          <span>Open Shield</span>
        </div>

        <nav
          className="tabs"
          aria-label="Secciones"
          style={
            {
              "--active": TABS.findIndex((t) => t.id === tab),
            } as React.CSSProperties
          }
        >
          {TABS.map((t) => (
            <button
              key={t.id}
              type="button"
              className={tab === t.id ? "tab tab-active" : "tab"}
              onClick={() => {
                setTab(t.id);
                setVisited((current) => new Set(current).add(t.id));
              }}
              aria-current={tab === t.id ? "page" : undefined}
            >
              <t.Icon />
              {t.label}
            </button>
          ))}
        </nav>

        <div className="session">
          <MotionToggle />
          <span className="session-user">{user}</span>
          <button
            type="button"
            className="quiet"
            disabled={leaving}
            aria-busy={leaving}
            onClick={async () => {
              setLeaving(true);
              await api.logout().catch(() => undefined);
              setLeaving(false);
              setUser(null);
            }}
          >
            <ExitIcon />
            <span>{leaving ? "Saliendo…" : "Salir"}</span>
          </button>
        </div>
      </header>

      <main>
        {visited.has("live") && (
          <div className="screen" hidden={tab !== "live"}>
            <Live />
          </div>
        )}
        {visited.has("events") && (
          <div className="screen" hidden={tab !== "events"}>
            <Events />
          </div>
        )}
        {visited.has("rules") && (
          <div className="screen" hidden={tab !== "rules"}>
            <Rules />
          </div>
        )}
        {visited.has("forensics") && (
          <div className="screen" hidden={tab !== "forensics"}>
            <Forensics />
          </div>
        )}
      </main>
    </div>
  );
}
