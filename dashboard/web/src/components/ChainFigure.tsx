const LINKS = 13;
const BREAK = 8;

/**
 * The log as the chain it is. Illustration, not measurement: it shows which of
 * the four situations the screen is in, and the figures stay in the text.
 * Nothing past a break is ever painted as verified, because nothing was.
 */
export function ChainFigure({
  state,
}: {
  state: "idle" | "running" | "ok" | "broken";
}) {
  return (
    <div className={`chain chain-${state}`} aria-hidden="true">
      <svg viewBox="0 0 1040 200" preserveAspectRatio="xMidYMid slice">
        {Array.from({ length: LINKS }, (_, i) => {
          const flat = i % 2 === 1;
          const side =
            state !== "broken"
              ? ""
              : i < BREAK
                ? "before"
                : i === BREAK
                  ? "culprit"
                  : "after";
          return (
            <g
              key={i}
              className={`link ${side}`.trim()}
              style={{ "--i": i } as React.CSSProperties}
            >
              <rect
                x={i * 80 - 22}
                y={flat ? 86 : 62}
                width={124}
                height={flat ? 28 : 76}
                rx={flat ? 14 : 38}
              />
            </g>
          );
        })}
      </svg>
    </div>
  );
}
