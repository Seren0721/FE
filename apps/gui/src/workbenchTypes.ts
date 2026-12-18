import { biStatic } from "./i18n";
import type { ElfMetadata, ResourceFileResponse } from "./types";

export type ActiveTab = "overview" | "code" | "audit" | "diagnostics" | "diff" | "tools" | "build";
export type CodeMode = "java" | "smali" | "split" | "cfg";

export interface WorkbenchTab {
  id: string;
  kind: "class" | "manifest" | "arsc" | "signatures" | "file" | "native";
  label: string;
  tooltip: string;
  target: string;
  treeKind?: string;
}

export type WorkbenchPane =
  | { kind: "empty" }
  | { kind: "class"; className: string }
  | {
      kind: "text";
      path: string;
      content: string;
      language: "xml" | "smali";
      loading: boolean;
    }
  | {
      kind: "binary";
      path: string;
      data: ResourceFileResponse | null;
      loading: boolean;
    }
  | { kind: "arsc" }
  | {
      kind: "native";
      member: string;
      metadata: ElfMetadata | null;
      strings: { offset: number; value: string }[];
      loading: boolean;
    }
  | { kind: "signatures" };

export const CODE_MODE_LABELS: Record<CodeMode, string> = {
  java: "Java",
  smali: "Smali",
  split: "双栏对照",
  cfg: "控制流图",
};

export function getCodeModeLabel(mode: CodeMode): string {
  switch (mode) {
    case "java":
      return "Java";
    case "smali":
      return "Smali";
    case "split":
      return biStatic("双栏对照", "Split View");
    case "cfg":
      return biStatic("控制流图", "CFG");
  }
}
