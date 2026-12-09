import type { ReactNode } from "react";

interface ScrollRegionProps {
  label: string;
  className?: string;
  id?: string;
  children: ReactNode;
}

/**
 * Horizontally scrollable table wrapper. Keyboard users can only scroll a region
 * that can receive focus (WCAG 2.1.1 / axe `scrollable-region-focusable`), so it is
 * a named, focusable region. Renders the same `.table-responsive` box as before.
 */
export function ScrollRegion({
  label,
  className = "table-responsive",
  id,
  children,
}: ScrollRegionProps) {
  return (
    // biome-ignore lint/a11y/noNoninteractiveTabindex: scrollable regions must be keyboard-focusable.
    <section className={className} id={id} aria-label={label} tabIndex={0}>
      {children}
    </section>
  );
}
