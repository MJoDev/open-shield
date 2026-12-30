import { forwardRef, useEffect, useImperativeHandle, useRef } from "react";
import { useMotion } from "../motion";
import type { Verdict } from "../types";
import { Scene, type SceneOptions } from "./engine";

export interface BarrierHandle {
  fire: (verdict: Verdict, label?: string) => void;
  deny: () => void;
  open: () => Promise<void>;
}

/**
 * The shield as a picture. Decorative by contract: everything it shows is also
 * on screen as text, so it is hidden from assistive technology and the page
 * works the same where canvas or WebGL is missing.
 */
export const Barrier = forwardRef<
  BarrierHandle,
  SceneOptions & { className?: string; playful?: boolean }
>(function Barrier({ layout, ambient, className = "", playful = false }, ref) {
  const host = useRef<HTMLDivElement>(null);
  const back = useRef<HTMLCanvasElement>(null);
  const front = useRef<HTMLCanvasElement>(null);
  const scene = useRef<Scene | null>(null);
  const { moving } = useMotion();

  useEffect(() => {
    if (typeof ResizeObserver === "undefined") return;
    const box = host.current!;
    const current = new Scene(back.current!, front.current!, {
      layout,
      ambient,
    });
    scene.current = current;

    const size = new ResizeObserver(() =>
      current.resize(box.clientWidth, box.clientHeight),
    );
    size.observe(box);
    const sight = new IntersectionObserver((entries) =>
      current.setOnScreen(entries.at(-1)!.isIntersecting),
    );
    sight.observe(box);

    const local = (event: PointerEvent) => {
      const rect = box.getBoundingClientRect();
      return { x: event.clientX - rect.left, y: event.clientY - rect.top };
    };
    const move = (event: PointerEvent) => {
      const at = local(event);
      current.pointAt(at.x, at.y);
    };
    const press = (event: PointerEvent) => {
      if ((event.target as Element).closest("form, button, input")) return;
      const at = local(event);
      const dome = layout(box.clientWidth, box.clientHeight);
      current.fire("block", "", dome.down ? at.x : at.y);
    };
    window.addEventListener("pointermove", move, { passive: true });
    if (playful) window.addEventListener("pointerdown", press);

    return () => {
      size.disconnect();
      sight.disconnect();
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerdown", press);
      current.destroy();
      scene.current = null;
    };
  }, [layout, ambient, playful]);

  useEffect(() => {
    scene.current?.setPlaying(moving);
  }, [moving, layout, ambient, playful]);

  useImperativeHandle(ref, () => ({
    fire: (verdict, label) => scene.current?.fire(verdict, label),
    deny: () => scene.current?.deny(),
    open: () => scene.current?.open() ?? Promise.resolve(),
  }));

  return (
    <div ref={host} className={`barrier ${className}`.trim()} aria-hidden="true">
      <canvas ref={back} />
      <canvas ref={front} />
    </div>
  );
});
