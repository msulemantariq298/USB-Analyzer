import { Check, ChevronDown } from "lucide-react";
import { type ReactNode, useEffect, useId, useRef, useState } from "react";

export interface MenuOptionItem {
  value: string;
  title: string;
  subtitle?: string;
  icon?: ReactNode;
}

interface CustomMenuProps {
  id?: string;
  triggerLabel: ReactNode;
  triggerClassName?: string;
  fullWidth?: boolean;
  items: MenuOptionItem[];
  selectedValue?: string;
  roleType?: "menuitemradio" | "menuitem";
  onSelect: (value: string) => void;
  ariaLabel?: string;
}

export function CustomMenu({
  id,
  triggerLabel,
  triggerClassName = "btn-secondary btn-sm custom-menu-trigger",
  fullWidth = false,
  items,
  selectedValue,
  roleType = "menuitemradio",
  onSelect,
  ariaLabel,
}: CustomMenuProps) {
  const [open, setOpen] = useState(false);
  const [openUp, setOpenUp] = useState(false);
  const [openLeft, setOpenLeft] = useState(false);
  const wrapRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);
  const generatedId = useId();
  const triggerId = id ? `${id}-btn` : `menu-trigger-${generatedId}`;
  const panelId = id ? `${id}-panel` : `menu-panel-${generatedId}`;
  const selectedItem =
    roleType === "menuitemradio" ? items.find((item) => item.value === selectedValue) : undefined;

  useEffect(() => {
    if (!open) return;

    const handleDocClick = (event: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    const handleDocFocusIn = (event: FocusEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    const handleKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        // Close only the menu: without preventDefault the same Escape also fired the
        // enclosing <dialog> cancel and closed Settings.
        event.preventDefault();
        event.stopPropagation();
        setOpen(false);
        triggerRef.current?.focus();
      }
    };

    document.addEventListener("mousedown", handleDocClick);
    document.addEventListener("focusin", handleDocFocusIn);
    document.addEventListener("keydown", handleKey, true);
    return () => {
      document.removeEventListener("mousedown", handleDocClick);
      document.removeEventListener("focusin", handleDocFocusIn);
      document.removeEventListener("keydown", handleKey, true);
    };
  }, [open]);

  const focusItem = (index: number) => {
    const buttons = panelRef.current?.querySelectorAll<HTMLButtonElement>("button");
    if (!buttons || buttons.length === 0) return;
    const clamped = ((index % buttons.length) + buttons.length) % buttons.length;
    buttons[clamped]?.focus();
  };

  const openMenu = (focusFirst = false) => {
    if (triggerRef.current && !fullWidth) {
      const rect = triggerRef.current.getBoundingClientRect();
      const spaceBelow = window.innerHeight - rect.bottom;
      setOpenUp(spaceBelow < 220 && rect.top > spaceBelow);
      setOpenLeft(rect.right < 260);
    }
    setOpen(true);
    if (focusFirst) {
      window.requestAnimationFrame(() => focusItem(0));
    }
  };

  return (
    <div
      ref={wrapRef}
      id={id}
      className={`custom-menu-wrap ${fullWidth ? "custom-menu-full" : ""}`.trim()}
    >
      <button
        ref={triggerRef}
        id={triggerId}
        type="button"
        className={triggerClassName}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={panelId}
        aria-label={ariaLabel && selectedItem ? `${ariaLabel}: ${selectedItem.title}` : ariaLabel}
        onClick={(event) => {
          if (open) {
            setOpen(false);
          } else {
            // Keyboard activation (Enter/Space => detail 0) moves focus into the menu.
            openMenu(event.detail === 0);
          }
        }}
        onKeyDown={(event) => {
          if (event.key === "ArrowDown") {
            event.preventDefault();
            if (!open) {
              openMenu(true);
            } else {
              focusItem(0);
            }
          } else if (event.key === "ArrowUp") {
            event.preventDefault();
            if (!open) {
              openMenu(false);
              window.requestAnimationFrame(() => focusItem(items.length - 1));
            }
          }
        }}
      >
        {triggerLabel}
        <ChevronDown size={13} className="menu-chevron" aria-hidden="true" />
      </button>

      <div
        ref={panelRef}
        id={panelId}
        role="menu"
        aria-labelledby={triggerId}
        className={[
          "custom-menu-panel",
          fullWidth ? "custom-menu-block" : "",
          openUp ? "menu-up" : "",
          openLeft ? "menu-left" : "",
          open ? "" : "hidden",
        ]
          .filter(Boolean)
          .join(" ")}
        onKeyDown={(event) => {
          const buttons = Array.from(
            panelRef.current?.querySelectorAll<HTMLButtonElement>("button") ?? [],
          );
          const currentIdx = buttons.indexOf(document.activeElement as HTMLButtonElement);
          if (event.key === "ArrowDown") {
            event.preventDefault();
            focusItem(currentIdx + 1);
          } else if (event.key === "ArrowUp") {
            event.preventDefault();
            focusItem(currentIdx - 1);
          } else if (event.key === "Home") {
            event.preventDefault();
            focusItem(0);
          } else if (event.key === "End") {
            event.preventDefault();
            focusItem(buttons.length - 1);
          } else if (event.key === "Tab") {
            setOpen(false);
          }
        }}
      >
        {items.map((item) => {
          const active = roleType === "menuitemradio" && item.value === selectedValue;
          return (
            <button
              key={item.value}
              type="button"
              role={roleType}
              aria-checked={roleType === "menuitemradio" ? active : undefined}
              className={`custom-menu-item ${active ? "active" : ""}`.trim()}
              tabIndex={-1}
              onClick={() => {
                setOpen(false);
                onSelect(item.value);
                triggerRef.current?.focus();
              }}
            >
              {item.icon}
              <div className="menu-item-text">
                <span className="menu-item-title">{item.title}</span>
                {item.subtitle ? <span className="menu-item-sub">{item.subtitle}</span> : null}
              </div>
              {roleType === "menuitemradio" ? (
                <Check size={14} className="menu-item-check" aria-hidden="true" />
              ) : null}
            </button>
          );
        })}
      </div>
    </div>
  );
}
