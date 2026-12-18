/** Cross-platform OS detection helpers for macOS, Windows, and Linux UI copy & shortcut labels. */
import { biStatic } from "../i18n";

const ua = typeof navigator !== "undefined" ? `${navigator.platform ?? ""} ${navigator.userAgent ?? ""}` : "";

export const IS_MAC = /mac|iphone|ipad|ipod/i.test(ua);
export const IS_WINDOWS = /win/i.test(ua) && !IS_MAC;

/** Primary modifier key prefix (`⌘` on macOS, `Ctrl+` on Windows/Linux). */
export const MOD = IS_MAC ? "⌘" : "Ctrl+";

/** Shift modifier combined with primary modifier (`⌘⇧` on macOS, `Ctrl+Shift+` on Windows/Linux). */
export const MOD_SHIFT = IS_MAC ? "⌘⇧" : "Ctrl+Shift+";

/** Native OS file manager display name (legacy constant; prefer `getFileManagerLabel()`). */
export const FILE_MANAGER_LABEL = IS_MAC ? "访达" : IS_WINDOWS ? "资源管理器" : "文件管理器";

/** Native OS file manager display name localized for the active GUI language. */
export function getFileManagerLabel(): string {
  return IS_MAC
    ? biStatic("访达", "Finder")
    : IS_WINDOWS
      ? biStatic("资源管理器", "Explorer")
      : biStatic("文件管理器", "File Manager");
}

/** Formats a primary shortcut such as `modKey("K")` -> `⌘K` (macOS) or `Ctrl+K` (Windows). */
export function modKey(key: string): string {
  return `${MOD}${key}`;
}
