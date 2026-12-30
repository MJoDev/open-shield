import { useMotion } from "../motion";
import { PauseIcon, PlayIcon } from "./Icons";

/** Nothing here moves for more than a few seconds without a way to stop it. */
export function MotionToggle({ className = "" }: { className?: string }) {
  const { moving, available, toggle } = useMotion();
  // With reduced motion set in the system there is nothing left to pause.
  if (!available) return null;
  return (
    <button type="button" className={`quiet ${className}`.trim()} onClick={toggle}>
      {moving ? <PauseIcon /> : <PlayIcon />}
      <span>{moving ? "Pausar animación" : "Reanudar animación"}</span>
    </button>
  );
}
