/**
 * jsdom lacks the native <dialog> modal API, the Popover API and matchMedia.
 * These minimal polyfills model the behaviour the app relies on: `showModal()`
 * sets `open` and joins a top-layer list; `close()` clears it and fires "close";
 * `showPopover()` appends to the same top-layer list (so tests can assert order).
 */
import { cleanup } from "@testing-library/react";
import { afterEach } from "vitest";

type TopLayerEl = HTMLElement;
const topLayer: TopLayerEl[] = [];

afterEach(() => {
  cleanup();
  topLayer.length = 0;
});
(globalThis as unknown as { __topLayer: TopLayerEl[] }).__topLayer = topLayer;

function removeFromTopLayer(el: TopLayerEl): void {
  const idx = topLayer.indexOf(el);
  if (idx >= 0) topLayer.splice(idx, 1);
}

const dialogProto = HTMLDialogElement.prototype as HTMLDialogElement & {
  __polyfilled?: boolean;
};
if (typeof dialogProto.showModal !== "function" || !dialogProto.__polyfilled) {
  Object.defineProperty(dialogProto, "__polyfilled", { value: true });
  dialogProto.showModal = function showModal(this: HTMLDialogElement) {
    if (this.open) throw new DOMException("already open", "InvalidStateError");
    this.setAttribute("open", "");
    topLayer.push(this);
  };
  dialogProto.show = function show(this: HTMLDialogElement) {
    this.setAttribute("open", "");
  };
  dialogProto.close = function close(this: HTMLDialogElement, returnValue?: string) {
    if (!this.open) return;
    this.removeAttribute("open");
    removeFromTopLayer(this);
    if (returnValue !== undefined) this.returnValue = returnValue;
    this.dispatchEvent(new Event("close"));
  };
}

const elementProto = HTMLElement.prototype as HTMLElement & {
  showPopover?: () => void;
  hidePopover?: () => void;
};
const popoverOpen = new WeakSet<HTMLElement>();
if (typeof elementProto.showPopover !== "function") {
  elementProto.showPopover = function showPopover(this: HTMLElement) {
    popoverOpen.add(this);
    topLayer.push(this);
  };
  elementProto.hidePopover = function hidePopover(this: HTMLElement) {
    popoverOpen.delete(this);
    removeFromTopLayer(this);
  };
  const originalMatches = Element.prototype.matches;
  Element.prototype.matches = function matches(this: Element, selector: string): boolean {
    if (selector === ":popover-open") return popoverOpen.has(this as HTMLElement);
    return originalMatches.call(this, selector);
  };
}

if (typeof window.matchMedia !== "function") {
  window.matchMedia = (query: string) =>
    ({
      matches: false,
      media: query,
      onchange: null,
      addListener: () => {},
      removeListener: () => {},
      addEventListener: () => {},
      removeEventListener: () => {},
      dispatchEvent: () => false,
    }) as MediaQueryList;
}

if (typeof Element.prototype.scrollIntoView !== "function") {
  Element.prototype.scrollIntoView = () => {};
}
