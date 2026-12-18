import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { getCurrentWindow } from "@tauri-apps/api/window";

export type Locale = "zh" | "en";

export const LOCALE_STORAGE_KEY = "fe.locale";

function readInitialLocale(): Locale {
  if (typeof window === "undefined") return "zh";
  try {
    const saved = window.localStorage.getItem(LOCALE_STORAGE_KEY);
    if (saved === "en" || saved === "zh") return saved;
  } catch {
    // Ignore storage access errors in restricted webviews/tests
  }
  return "zh";
}

let currentLocale: Locale = readInitialLocale();
const listeners = new Set<(locale: Locale) => void>();

export function getLocale(): Locale {
  return currentLocale;
}

export function setGlobalLocale(next: Locale): void {
  if (next !== "zh" && next !== "en") return;
  currentLocale = next;
  if (typeof window !== "undefined") {
    try {
      window.localStorage.setItem(LOCALE_STORAGE_KEY, next);
    } catch {
      // Ignore storage write errors
    }
  }
  applyDocumentLocale(next);
  listeners.forEach((fn) => fn(next));
}

export function toggleGlobalLocale(): Locale {
  const next: Locale = currentLocale === "zh" ? "en" : "zh";
  setGlobalLocale(next);
  return next;
}

export function biStatic<T = string>(zh: T, en: T): T {
  return currentLocale === "en" ? en : zh;
}

function applyDocumentLocale(locale: Locale): void {
  if (typeof document === "undefined") return;
  document.documentElement.lang = locale === "en" ? "en" : "zh-CN";
  const title =
    locale === "en"
      ? "FE — Android APK Static Reverse Engineering Workbench"
      : "FE — APK 二进制静态逆向工作台";
  document.title = title;
  if (
    typeof window !== "undefined" &&
    Boolean((window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__)
  ) {
    getCurrentWindow()
      .setTitle(title)
      .catch(() => {
        // Ignore if native window title permission is unavailable
      });
  }
}

interface I18nContextValue {
  locale: Locale;
  isEn: boolean;
  setLocale: (next: Locale) => void;
  toggleLocale: () => void;
  bi: <T = string>(zh: T, en: T) => T;
}

const I18nContext = createContext<I18nContextValue>({
  locale: currentLocale,
  isEn: currentLocale === "en",
  setLocale: setGlobalLocale,
  toggleLocale: () => {
    toggleGlobalLocale();
  },
  bi: biStatic,
});

export function I18nProvider({ children }: { children: ReactNode }) {
  const [locale, setLocaleState] = useState<Locale>(() => currentLocale);

  useEffect(() => {
    applyDocumentLocale(locale);
    const onChange = (next: Locale) => setLocaleState(next);
    listeners.add(onChange);
    return () => {
      listeners.delete(onChange);
    };
  }, [locale]);

  const setLocale = useCallback((next: Locale) => {
    setGlobalLocale(next);
  }, []);

  const toggleLocale = useCallback(() => {
    toggleGlobalLocale();
  }, []);

  const bi = useCallback(
    <T = string,>(zh: T, en: T): T => (locale === "en" ? en : zh),
    [locale],
  );

  const value = useMemo<I18nContextValue>(
    () => ({
      locale,
      isEn: locale === "en",
      setLocale,
      toggleLocale,
      bi,
    }),
    [locale, setLocale, toggleLocale, bi],
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  return useContext(I18nContext);
}
