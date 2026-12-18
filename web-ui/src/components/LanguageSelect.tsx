import { useEffect, useRef, useState } from "react";
import { cx } from "../lib/format";
import { LANG_LABELS, LANG_OPTIONS, type Lang } from "../lib/i18n";
import { useWorkspace } from "../lib/workspace";
import { Icon } from "./Icon";

export function LanguageSelect({
  direction = "down",
  className,
}: {
  direction?: "up" | "down";
  className?: string;
}) {
  const { lang, setLang, t } = useWorkspace();
  const [open, setOpen] = useState(false);
  const wrapRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [open]);

  return (
    <div ref={wrapRef} className={cx("lang-select", `dir-${direction}`, className)}>
      <button
        type="button"
        className={cx("lang-trigger", open && "open")}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-label={t("显示语言", "Display language")}
        title={t("切换显示语言", "Switch display language")}
        onClick={() => setOpen((v) => !v)}
      >
        <Icon name="globe" size={14} />
        <span className="lang-trigger-label">{LANG_LABELS[lang]}</span>
        <Icon name="chevronDown" size={12} className={cx("lang-chevron", open && "open")} />
      </button>
      {open && (
        <div className="lang-menu" role="listbox" aria-label={t("选择语言", "Select language")}>
          {LANG_OPTIONS.map((opt) => {
            const active = opt.value === lang;
            return (
              <button
                key={opt.value}
                type="button"
                role="option"
                aria-selected={active}
                className={cx("lang-option", active && "active")}
                onClick={() => {
                  setLang(opt.value as Lang);
                  setOpen(false);
                }}
              >
                <span>{opt.label}</span>
                {active && <Icon name="check" size={13} />}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
