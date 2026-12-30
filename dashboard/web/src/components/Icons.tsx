import type { ReactNode } from "react";

/** One stroke weight and one 24px grid, so the set reads as a family. */
function Icon({ children }: { children: ReactNode }) {
  return (
    <svg
      viewBox="0 0 24 24"
      className="icon"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {children}
    </svg>
  );
}

export const LiveIcon = () => (
  <Icon>
    <path d="M14.5 3.5a11.5 11.5 0 0 0 0 17" />
    <path d="M3 8h5M3 16h5M3 12h3" />
    <circle cx="19" cy="12" r="1.6" fill="currentColor" />
  </Icon>
);
export const AuditIcon = () => (
  <Icon>
    <path d="M5 3.5h10l4 4v13H5z" />
    <path d="M8.5 11h7M8.5 14.5h7M8.5 18h4" />
  </Icon>
);
export const RulesIcon = () => (
  <Icon>
    <path d="M6 3v18M12 3v18M18 3v18" />
    <circle cx="6" cy="9" r="2.4" fill="currentColor" />
    <circle cx="12" cy="15" r="2.4" fill="currentColor" />
    <circle cx="18" cy="8" r="2.4" fill="currentColor" />
  </Icon>
);
export const ChainIcon = () => (
  <Icon>
    <rect x="2.5" y="8.5" width="10.5" height="7" rx="3.5" />
    <rect x="11" y="8.5" width="10.5" height="7" rx="3.5" />
  </Icon>
);
export const PauseIcon = () => (
  <Icon>
    <path d="M9 6v12M15 6v12" strokeWidth="2.6" />
  </Icon>
);
export const PlayIcon = () => (
  <Icon>
    <path d="M8 5.5v13l10.5-6.5z" fill="currentColor" />
  </Icon>
);
export const ExitIcon = () => (
  <Icon>
    <path d="M10 4H5v16h5M14 8l4 4-4 4M9.5 12H18" />
  </Icon>
);

const RULE_PATHS: Record<string, ReactNode> = {
  ipblock: (
    <>
      <circle cx="12" cy="12" r="8.5" />
      <path d="M3.5 12h17M12 3.5c5 5 5 12 0 17M12 3.5c-5 5-5 12 0 17" />
    </>
  ),
  ratelimit: (
    <>
      <path d="M4 17a8.7 8.7 0 1 1 16 0" />
      <path d="m12 14 4-5" />
      <circle cx="12" cy="14.5" r="1.4" fill="currentColor" />
    </>
  ),
  sqli: (
    <>
      <ellipse cx="12" cy="6" rx="7.5" ry="2.8" />
      <path d="M4.5 6v12c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8V6M4.5 12c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8" />
    </>
  ),
  xss: <path d="m8 7-5 5 5 5M16 7l5 5-5 5M13.5 5l-3 14" />,
};

export const RuleIcon = ({ name }: { name: string }) => (
  <Icon>{RULE_PATHS[name] ?? <path d="M12 4v16M4 12h16" />}</Icon>
);

/**
 * The mark: a shield around an open O, and the one way in. The dot is the
 * request that was let through. Keep public/favicon.svg in step.
 */
export const ShieldMark = () => (
  <svg viewBox="0 0 48 48" className="shield" aria-hidden="true">
    <path
      d="M24 2.5C30 6.5 36.5 8.7 43 9.3V22.5C43 33.5 35.5 41.2 24 45.5 13.6 41.6 6.5 35 5.2 25.5H14.3A10 10 0 1 0 14.3 20.5H5V9.3C11.5 8.7 18 6.5 24 2.5Z"
      fill="currentColor"
    />
    <circle className="shield-core" cx="24" cy="23" r="4.6" />
  </svg>
);
