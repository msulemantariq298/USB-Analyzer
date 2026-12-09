import { type RefObject, useLayoutEffect } from "react";

/**
 * Keeps a `.seg-glider` highlight element aligned over the currently active
 * button inside a `role="tablist"` or `role="group"` container so clicking any
 * option smoothly slides and resizes the pill.
 */
export function useSegmentedGlider(
  containerRef: RefObject<HTMLElement | null>,
  gliderRef: RefObject<HTMLSpanElement | null>,
  activeSelector: string,
  enabled = true,
): void {
  useLayoutEffect(() => {
    if (!enabled) return;
    const container = containerRef.current;
    const glider = gliderRef.current;
    if (!container || !glider) return;

    const syncGlider = () => {
      const activeBtn = container.querySelector<HTMLElement>(activeSelector);
      if (!activeBtn) {
        glider.style.opacity = "0";
        return;
      }

      const cRect = container.getBoundingClientRect();
      const bRect = activeBtn.getBoundingClientRect();
      const width = bRect.width > 0 ? bRect.width : activeBtn.offsetWidth;
      if (width <= 0) {
        glider.style.opacity = "0";
        return;
      }

      const x =
        cRect.width > 0 && bRect.width > 0
          ? bRect.left - cRect.left - container.clientLeft + container.scrollLeft
          : activeBtn.offsetLeft;

      glider.style.opacity = "1";
      glider.style.width = `${width}px`;
      glider.style.transform = `translate3d(${x}px, 0, 0)`;
    };

    syncGlider();
    const frame = window.requestAnimationFrame(syncGlider);
    window.addEventListener("resize", syncGlider);

    let observer: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      observer = new ResizeObserver(syncGlider);
      observer.observe(container);
      for (const btn of container.querySelectorAll("button")) {
        observer.observe(btn);
      }
    }

    return () => {
      window.cancelAnimationFrame(frame);
      window.removeEventListener("resize", syncGlider);
      observer?.disconnect();
    };
  }, [containerRef, gliderRef, activeSelector, enabled]);
}
