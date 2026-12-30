import { useEffect, useRef, useState, useSyncExternalStore } from "react";

const KEY = "open-shield:motion";
const REDUCED = "(prefers-reduced-motion: reduce)";
const listeners = new Set<() => void>();

function readPaused(): boolean {
  try {
    return localStorage.getItem(KEY) === "off";
  } catch {
    return false;
  }
}

let paused = readPaused();

/** Whether the system allows motion at all. No matchMedia counts as no. */
function systemAllows(): boolean {
  return (
    typeof window.matchMedia === "function" &&
    !window.matchMedia(REDUCED).matches
  );
}

const isMoving = () => systemAllows() && !paused;

function publish() {
  // The stylesheet follows the same switch as the canvas.
  document.documentElement.dataset.motion = isMoving() ? "on" : "off";
  listeners.forEach((listener) => listener());
}

publish();

function subscribe(listener: () => void) {
  listeners.add(listener);
  const query = window.matchMedia?.(REDUCED);
  query?.addEventListener("change", publish);
  return () => {
    listeners.delete(listener);
    query?.removeEventListener("change", publish);
  };
}

function setPaused(next: boolean) {
  paused = next;
  try {
    localStorage.setItem(KEY, next ? "off" : "on");
  } catch {
    // Private browsing: the choice lasts until the page is closed.
  }
  publish();
}

/**
 * The single answer to "may things move?": the system preference first, then
 * the operator's own pause, which outlives the session because a monitoring
 * screen stays open for days.
 */
export function useMotion() {
  const moving = useSyncExternalStore(subscribe, isMoving);
  return {
    moving,
    available: systemAllows(),
    toggle: () => setPaused(moving),
  };
}

/** Counts from the number on screen to the new one. */
export function useCountUp(target: number, duration = 700): number {
  const { moving } = useMotion();
  const [value, setValue] = useState(moving ? 0 : target);
  const shown = useRef(value);

  useEffect(() => {
    const from = shown.current;
    if (!moving || document.hidden || from === target) {
      shown.current = target;
      setValue(target);
      return;
    }
    const started = performance.now();
    let frame = requestAnimationFrame(function step(now) {
      const k = Math.min(1, Math.max(0, now - started) / duration);
      shown.current = Math.round(from + (target - from) * (1 - (1 - k) ** 4));
      setValue(shown.current);
      if (k < 1) frame = requestAnimationFrame(step);
    });
    return () => cancelAnimationFrame(frame);
  }, [target, moving, duration]);

  return value;
}
