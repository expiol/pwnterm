import { createContext, useCallback, useContext, useMemo, useRef, useState } from "react";
import { Icon } from "./Icon";

type Tone = "success" | "error" | "info";
interface ToastItem {
  id: number;
  tone: Tone;
  text: string;
}
interface ToastApi {
  success: (text: string) => void;
  error: (text: string) => void;
  info: (text: string) => void;
}

const Ctx = createContext<ToastApi | null>(null);

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);
  const seq = useRef(0);

  const dismiss = useCallback((id: number) => setItems((xs) => xs.filter((x) => x.id !== id)), []);
  const push = useCallback(
    (tone: Tone, text: string) => {
      const id = ++seq.current;
      setItems((xs) => [...xs.slice(-3), { id, tone, text }]);
      window.setTimeout(() => dismiss(id), tone === "error" ? 6000 : 3000);
    },
    [dismiss]
  );

  const api = useMemo<ToastApi>(
    () => ({
      success: (s) => push("success", s),
      error: (s) => push("error", s),
      info: (s) => push("info", s),
    }),
    [push]
  );

  return (
    <Ctx.Provider value={api}>
      {children}
      <div className="toasts" role="region" aria-live="polite" aria-label="Notifications">
        {items.map((it) => (
          <div key={it.id} className={`toast toast-${it.tone}`} role={it.tone === "error" ? "alert" : "status"}>
            <Icon name={it.tone === "error" ? "alert" : "check"} size={14} />
            <span className="toast-text">{it.text}</span>
            <button className="icon-btn sm" aria-label="Dismiss" onClick={() => dismiss(it.id)}>
              <Icon name="x" size={13} />
            </button>
          </div>
        ))}
      </div>
    </Ctx.Provider>
  );
}

export function useToast(): ToastApi {
  const v = useContext(Ctx);
  if (!v) throw new Error("useToast outside ToastProvider");
  return v;
}
