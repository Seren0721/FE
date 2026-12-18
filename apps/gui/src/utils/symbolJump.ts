import { biStatic } from "../i18n";

export type SymbolJumpTarget =
  | {
      kind: "class";
      className: string;
      member?: string;
      from: number;
      to: number;
    }
  | {
      kind: "local_member";
      member: string;
      isMethod: boolean;
      from: number;
      to: number;
    }
  | {
      kind: "resource";
      query: string;
      resType?: string;
      resName?: string;
      from: number;
      to: number;
    };

const JAVA_KEYWORDS = new Set([
  "abstract",
  "assert",
  "boolean",
  "break",
  "byte",
  "case",
  "catch",
  "char",
  "class",
  "const",
  "continue",
  "default",
  "do",
  "double",
  "else",
  "enum",
  "extends",
  "false",
  "final",
  "finally",
  "float",
  "for",
  "goto",
  "if",
  "implements",
  "import",
  "instanceof",
  "int",
  "interface",
  "long",
  "native",
  "new",
  "null",
  "package",
  "private",
  "protected",
  "public",
  "return",
  "short",
  "static",
  "strictfp",
  "super",
  "switch",
  "synchronized",
  "this",
  "throw",
  "throws",
  "transient",
  "true",
  "try",
  "void",
  "volatile",
  "while",
]);

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function resolveJavaTypeName(docText: string, simpleOrFqn: string): string | null {
  if (!simpleOrFqn || JAVA_KEYWORDS.has(simpleOrFqn)) return null;
  if (simpleOrFqn.includes(".")) {
    return simpleOrFqn;
  }
  const importRegex = new RegExp(
    `^import\\s+([A-Za-z0-9_$.]+\\.${escapeRegExp(simpleOrFqn)});`,
    "m",
  );
  const impMatch = docText.match(importRegex);
  if (impMatch?.[1]) {
    return impMatch[1];
  }
  if (/^[A-Z]/.test(simpleOrFqn)) {
    const pkgMatch = docText.match(/^package\s+([A-Za-z0-9_.]+);/m);
    if (pkgMatch?.[1]) {
      return `${pkgMatch[1]}.${simpleOrFqn}`;
    }
  }
  return null;
}

function inferLocalVarType(docText: string, varName: string): string | null {
  if (!varName || JAVA_KEYWORDS.has(varName)) return null;
  // Matches field declarations, local variable declarations, catch params, and method params:
  // e.g. `private OrderManager mMgr;`, `TextView tv = ...`, `(ApiClient client, int x)`
  const declRe = new RegExp(
    `(?:^|[\\s(,;])([A-Za-z_][A-Za-z0-9_$.]*)(?:<[^\\n>]{1,80}>)?(?:\\[\\])?\\s+${escapeRegExp(varName)}(?:\\s*[=;,)])`,
    "gm",
  );
  let match: RegExpExecArray | null;
  while ((match = declRe.exec(docText)) !== null) {
    const ty = match[1];
    if (!JAVA_KEYWORDS.has(ty)) {
      return ty;
    }
  }
  return null;
}

export function extractSuperClassName(docText: string): string | null {
  const m = docText.match(/\bextends\s+([A-Za-z0-9_$.]+)/);
  if (!m?.[1]) return null;
  return resolveJavaTypeName(docText, m[1]) ?? m[1];
}

function resolveXmlTarget(
  docText: string,
  lineText: string,
  col: number,
  lineFrom: number,
): SymbolJumpTarget | null {
  // 1. Android XML resource reference: `@layout/foo`, `@+id/bar`, `@string/app_name`
  const resRe = /@\+?([a-z]+)\/([A-Za-z0-9_.]+)/g;
  let m: RegExpExecArray | null;
  while ((m = resRe.exec(lineText)) !== null) {
    const start = m.index;
    const end = start + m[0].length;
    if (col >= start && col <= end) {
      return {
        kind: "resource",
        query: `${m[1]}/${m[2]}`,
        resType: m[1],
        resName: m[2],
        from: lineFrom + start,
        to: lineFrom + end,
      };
    }
  }

  // 2. Hex resource ID
  const hexRe = /0x7f[0-9a-fA-F]{6}/gi;
  while ((m = hexRe.exec(lineText)) !== null) {
    if (col >= m.index && col <= m.index + m[0].length) {
      return {
        kind: "resource",
        query: m[0].toLowerCase(),
        from: lineFrom + m.index,
        to: lineFrom + m.index + m[0].length,
      };
    }
  }

  // 3. Component/class FQN or relative `.ui.MainActivity` / `.MainActivity` inside XML attributes or tags
  const tokenRe = /(?:[a-z][a-z0-9_]*\.){2,}[A-Za-z_][A-Za-z0-9_$]*|(?<=["'])\.[A-Za-z_][A-Za-z0-9_$.]*(?=["'])/g;
  while ((m = tokenRe.exec(lineText)) !== null) {
    const start = m.index;
    const end = start + m[0].length;
    if (col >= start && col <= end) {
      const raw = m[0];
      if (raw.startsWith(".")) {
        const pkgMatch = docText.match(/\bpackage="([A-Za-z0-9_.]+)"/);
        if (pkgMatch?.[1]) {
          return {
            kind: "class",
            className: `${pkgMatch[1]}${raw}`,
            from: lineFrom + start,
            to: lineFrom + end,
          };
        }
      } else {
        return {
          kind: "class",
          className: raw,
          from: lineFrom + start,
          to: lineFrom + end,
        };
      }
    }
  }

  return null;
}

function resolveSmaliTarget(
  lineText: string,
  col: number,
  lineFrom: number,
): SymbolJumpTarget | null {
  // 1. Dalvik method or field reference: `Lcom/foo/Bar;->baz(...)` or `Lcom/foo/Bar;->field:I`
  const memberRe = /L([A-Za-z0-9_$/]+);->([A-Za-z0-9_$<>]+)/g;
  let m: RegExpExecArray | null;
  while ((m = memberRe.exec(lineText)) !== null) {
    const start = m.index;
    const end = start + m[0].length;
    if (col >= start && col <= end) {
      const cls = m[1].replace(/\//g, ".");
      const member = m[2] === "<init>" || m[2] === "<clinit>" ? undefined : m[2];
      return {
        kind: "class",
        className: cls,
        member,
        from: lineFrom + start,
        to: lineFrom + end,
      };
    }
  }

  // 2. Dalvik type descriptor: `Lcom/foo/Bar;`
  const typeRe = /L([A-Za-z0-9_$/]+);/g;
  while ((m = typeRe.exec(lineText)) !== null) {
    const start = m.index;
    const end = start + m[0].length;
    if (col >= start && col <= end) {
      return {
        kind: "class",
        className: m[1].replace(/\//g, "."),
        from: lineFrom + start,
        to: lineFrom + end,
      };
    }
  }

  // 3. Hex resource ID
  const hexRe = /0x7f[0-9a-fA-F]{6}/gi;
  while ((m = hexRe.exec(lineText)) !== null) {
    if (col >= m.index && col <= m.index + m[0].length) {
      return {
        kind: "resource",
        query: m[0].toLowerCase(),
        from: lineFrom + m.index,
        to: lineFrom + m.index + m[0].length,
      };
    }
  }

  return null;
}

/**
 * Resolves the jumpable target (class, cross-class method/field, local method/field,
 * or Android resource) under `(lineFrom, col)` in Java, XML, or Smali source code.
 */
export function resolveSymbolAtPosition(
  docText: string,
  lineText: string,
  col: number,
  lineFrom: number,
  language: "java" | "xml" | "smali",
): SymbolJumpTarget | null {
  if (!lineText || col < 0 || col > lineText.length) return null;

  if (language === "xml") {
    return resolveXmlTarget(docText, lineText, col, lineFrom);
  }
  if (language === "smali") {
    return resolveSmaliTarget(lineText, col, lineFrom);
  }

  // Java language resolution:
  const isDotChar = (ch: string) => /[A-Za-z0-9_$.]/.test(ch);
  let dotStart = col;
  let dotEnd = col;
  while (dotStart > 0 && isDotChar(lineText[dotStart - 1])) dotStart--;
  while (dotEnd < lineText.length && isDotChar(lineText[dotEnd])) dotEnd++;
  const dottedRaw = lineText.slice(dotStart, dotEnd).replace(/^\.+|\.+$/g, "");
  if (!dottedRaw) return null;

  // 1. Hex Android resource ID: `0x7fxxxxxx`
  if (/^0x7f[0-9a-fA-F]{6}$/i.test(dottedRaw)) {
    return {
      kind: "resource",
      query: dottedRaw.toLowerCase(),
      from: lineFrom + dotStart,
      to: lineFrom + dotEnd,
    };
  }

  // 2. Inlined Android R.<type>.<entry> reference (`R.layout.activity_main`, `pkg.R.id.tv`)
  const rMatch = dottedRaw.match(/(?:^|\.)R\.([a-z]+)\.([A-Za-z0-9_]+)$/);
  if (rMatch) {
    return {
      kind: "resource",
      query: `${rMatch[1]}/${rMatch[2]}`,
      resType: rMatch[1],
      resName: rMatch[2],
      from: lineFrom + dotStart,
      to: lineFrom + dotEnd,
    };
  }

  // Isolate simple identifier directly under cursor
  const isIdent = (ch: string) => /[A-Za-z0-9_$]/.test(ch);
  let tokStart = col;
  let tokEnd = col;
  while (tokStart > 0 && isIdent(lineText[tokStart - 1])) tokStart--;
  while (tokEnd < lineText.length && isIdent(lineText[tokEnd])) tokEnd++;
  const token = lineText.slice(tokStart, tokEnd);
  if (!token || JAVA_KEYWORDS.has(token)) return null;

  // 3. Full qualified class name (e.g. `import com.example.Foo;` or inline `com.example.Foo`)
  if (dottedRaw.includes(".")) {
    const parts = dottedRaw.split(".");
    const looksFqn =
      parts.length >= 3 &&
      parts.slice(0, -1).every((seg) => /^[a-z0-9_]+$/.test(seg)) &&
      /^[A-Za-z_][A-Za-z0-9_$]*$/.test(parts[parts.length - 1]);
    if (looksFqn) {
      return {
        kind: "class",
        className: dottedRaw,
        from: lineFrom + dotStart,
        to: lineFrom + dotEnd,
      };
    }
  }

  const isCall = lineText[tokEnd] === "(";

  // 4. Member access preceded by `.` (e.g. `this.initView()`, `Helper.run()`, `mgr.save()`, `Outer.Inner`)
  if (tokStart > 0 && lineText[tokStart - 1] === ".") {
    let recvEnd = tokStart - 1;
    let recvStart = recvEnd;
    while (recvStart > 0 && isIdent(lineText[recvStart - 1])) recvStart--;
    const recv = lineText.slice(recvStart, recvEnd);

    if (recv === "this") {
      return {
        kind: "local_member",
        member: token,
        isMethod: isCall,
        from: lineFrom + tokStart,
        to: lineFrom + tokEnd,
      };
    }

    if (recv === "super") {
      const sup = extractSuperClassName(docText);
      if (sup) {
        return {
          kind: "class",
          className: sup,
          member: token,
          from: lineFrom + tokStart,
          to: lineFrom + tokEnd,
        };
      }
    }

    if (recv) {
      // Case A: Receiver is a class name (imported or Capitalized)
      const directType = resolveJavaTypeName(docText, recv);
      if (directType) {
        // Nested class `Outer.Inner`
        if (/^[A-Z]/.test(token) && !isCall) {
          return {
            kind: "class",
            className: `${directType}$${token}`,
            from: lineFrom + recvStart,
            to: lineFrom + tokEnd,
          };
        }
        return {
          kind: "class",
          className: directType,
          member: token,
          from: lineFrom + tokStart,
          to: lineFrom + tokEnd,
        };
      }

      // Case B: Receiver is a local variable / parameter / field (`mgr.fetch()`)
      const varType = inferLocalVarType(docText, recv);
      if (varType) {
        const resolvedVarType = resolveJavaTypeName(docText, varType);
        if (resolvedVarType) {
          return {
            kind: "class",
            className: resolvedVarType,
            member: token,
            from: lineFrom + tokStart,
            to: lineFrom + tokEnd,
          };
        }
      }
    }
  }

  // 5. Bare call: `new Foo(...)` -> jump to class `Foo`; otherwise local method `initView(...)`
  if (isCall) {
    const before = lineText.slice(0, tokStart).trimEnd();
    if (/\bnew$/.test(before)) {
      const cls = resolveJavaTypeName(docText, token);
      if (cls) {
        return {
          kind: "class",
          className: cls,
          from: lineFrom + tokStart,
          to: lineFrom + tokEnd,
        };
      }
    }
    return {
      kind: "local_member",
      member: token,
      isMethod: true,
      from: lineFrom + tokStart,
      to: lineFrom + tokEnd,
    };
  }

  // 6. Simple class type reference (imported or capitalized same-package)
  const resolvedClass = resolveJavaTypeName(docText, token);
  if (resolvedClass) {
    return {
      kind: "class",
      className: resolvedClass,
      from: lineFrom + tokStart,
      to: lineFrom + tokEnd,
    };
  }

  // 7. Local field reference inside the same class
  if (findMemberLineInJava(docText, token, false) !== null) {
    return {
      kind: "local_member",
      member: token,
      isMethod: false,
      from: lineFrom + tokStart,
      to: lineFrom + tokEnd,
    };
  }

  return null;
}

/**
 * Finds the 1-based line number of a method or field declaration inside decompiled Java source.
 */
export function findMemberLineInJava(
  docText: string,
  memberName: string,
  preferMethod = true,
): number | null {
  if (!memberName || memberName === "<init>" || memberName === "<clinit>") return null;
  const escaped = escapeRegExp(memberName);
  const lines = docText.split("\n");

  const methodRe = new RegExp(
    `^\\s+(?:(?:public|private|protected|static|final|abstract|synchronized|native|default)\\s+)*(?:[A-Za-z0-9_$.<>\\[\\]]+\\s+)?${escaped}\\s*\\(`,
  );
  const fieldRe = new RegExp(
    `^\\s+(?:(?:public|private|protected|static|final|volatile|transient)\\s+)+[A-Za-z0-9_$.<>\\[\\]]+\\s+${escaped}\\s*(?:=|;)`,
  );

  const searchOrder = preferMethod ? [methodRe, fieldRe] : [fieldRe, methodRe];
  for (const re of searchOrder) {
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/^\s*(?:if|for|while|switch|catch|return|throw|new)\b/.test(line)) continue;
      if (re.test(line)) {
        return i + 1;
      }
    }
  }
  return null;
}

/**
 * Extracts a simple symbol identifier under the cursor for XRef ("Find Usages" / `X`) lookup.
 */
export function extractWordAtColumn(lineText: string, col: number): string | null {
  if (!lineText || col < 0 || col > lineText.length) return null;
  const isIdent = (ch: string) => /[A-Za-z0-9_$]/.test(ch);
  let start = col;
  let end = col;
  while (start > 0 && isIdent(lineText[start - 1])) start--;
  while (end < lineText.length && isIdent(lineText[end])) end++;
  const word = lineText.slice(start, end);
  if (!word || JAVA_KEYWORDS.has(word)) return null;
  return word;
}

export type AnnotateTargetKind = "class" | "method" | "field" | "param" | "local" | "line";

export interface CursorAnnotateTarget {
  targetKind: AnnotateTargetKind;
  canonicalId: string;
  label: string;
  currentName: string;
  lineNumber: number;
  enclosingMethodId?: string;
  enclosingMethodLabel?: string;
}

export interface OutlineLookupInput {
  fields: { canonical_id: string; name: string }[];
  methods: { canonical_id: string; name: string; params: string[] }[];
}

function parseJavaParamNames(paramListRaw: string): string[] {
  const trimmed = paramListRaw.trim();
  if (!trimmed) return [];
  // Split top-level commas (skip commas inside `@Ann(...)` or generics `<K, V>`)
  const segments: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i];
    if (ch === "(" || ch === "<" || ch === "{") depth++;
    else if (ch === ")" || ch === ">" || ch === "}") depth = Math.max(0, depth - 1);
    else if (ch === "," && depth === 0) {
      segments.push(trimmed.slice(start, i));
      start = i + 1;
    }
  }
  segments.push(trimmed.slice(start));

  return segments.map((seg) => {
    const m = seg.trim().match(/([A-Za-z_$][A-Za-z0-9_$]*)$/);
    return m ? m[1] : "";
  });
}

/**
 * Inspects the cursor position in decompiled Java source to determine the exact
 * renamable / commentable entity: parameter, local variable, method, field, or class.
 */
export function inspectCursorContext(
  docText: string,
  lineNumber: number,
  col: number,
  className: string,
  outline?: OutlineLookupInput | null,
  existingRenames?: Record<string, string>,
): CursorAnnotateTarget {
  const lines = docText.split("\n");
  const idx = Math.max(0, Math.min(lineNumber - 1, lines.length - 1));
  const curLine = lines[idx] ?? "";
  const word = extractWordAtColumn(curLine, col);
  const simpleClass = className.split(".").pop() || className;

  const classFallback: CursorAnnotateTarget = {
    targetKind: "class",
    canonicalId: `class:${className}`,
    label: biStatic(`类 ${simpleClass}`, `Class ${simpleClass}`),
    currentName: existingRenames?.[`class:${className}`] || simpleClass,
    lineNumber,
  };

  if (!outline) {
    return classFallback;
  }

  // 1. Check if cursor is on class header line
  if (/\b(?:class|interface|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)/.test(curLine)) {
    return classFallback;
  }

  // 2. Check if cursor is on a field declaration (4-space indent, ends with `;`, no `(` before `;`)
  const fieldDeclMatch = curLine.match(
    /^\s{4}(?:(?:public|private|protected|static|final|volatile|transient)\s+)*[A-Za-z0-9_$.<>[\]]+\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:=|;)/,
  );
  if (fieldDeclMatch) {
    const dispField = fieldDeclMatch[1];
    const matchedField = outline.fields.find(
      (f) => f.name === dispField || existingRenames?.[f.canonical_id] === dispField,
    );
    if (matchedField) {
      return {
        targetKind: "field",
        canonicalId: matchedField.canonical_id,
        label: biStatic(`字段 ${dispField}`, `Field ${dispField}`),
        currentName: dispField,
        lineNumber,
      };
    }
  }

  // 3. Scan upward from `idx` to find enclosing method header (4-space indented declaration)
  const methodHeaderRe =
    /^\s{4}(?:(?:public|private|protected|static|final|abstract|synchronized|native|default)\s+)*(?:([A-Za-z0-9_$.<>[\]]+)\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]*)\)\s*(?:\{|;)/;

  let enclosingMethod: {
    canonical_id: string;
    name: string;
    displayName: string;
    headerLineIdx: number;
    paramNames: string[];
  } | null = null;

  for (let i = idx; i >= 0; i--) {
    const ln = lines[i];
    // Stop if we hit a closing brace of a previous method before reaching a header
    if (i < idx && /^\s{4}\}\s*(?:\/\/.*)?$/.test(ln)) {
      break;
    }
    const mh = ln.match(methodHeaderRe);
    if (mh) {
      const dispName = mh[2];
      const paramNames = parseJavaParamNames(mh[3] ?? "");
      const isCtor = dispName === simpleClass || dispName === existingRenames?.[`class:${className}`];
      const matchedMethod = outline.methods.find((m) => {
        const nameMatch =
          (isCtor && m.name === "<init>") ||
          m.name === dispName ||
          existingRenames?.[m.canonical_id] === dispName;
        return nameMatch && m.params.length === paramNames.length;
      }) ??
        outline.methods.find(
          (m) =>
            (isCtor && m.name === "<init>") ||
            m.name === dispName ||
            existingRenames?.[m.canonical_id] === dispName,
        );

      if (matchedMethod) {
        enclosingMethod = {
          canonical_id: matchedMethod.canonical_id,
          name: matchedMethod.name,
          displayName: dispName,
          headerLineIdx: i,
          paramNames,
        };
      }
      break;
    }
  }

  if (enclosingMethod) {
    // 3a. Cursor directly on the method name on its header line
    if (idx === enclosingMethod.headerLineIdx && word === enclosingMethod.displayName) {
      return {
        targetKind: "method",
        canonicalId: enclosingMethod.canonical_id,
        label: biStatic(`方法 ${enclosingMethod.displayName}()`, `Method ${enclosingMethod.displayName}()`),
        currentName: enclosingMethod.displayName,
        lineNumber,
        enclosingMethodId: enclosingMethod.canonical_id,
        enclosingMethodLabel: enclosingMethod.displayName,
      };
    }

    // 3b. Cursor on one of the method's parameter names (either in signature or body!)
    if (word) {
      const pIdx = enclosingMethod.paramNames.indexOf(word);
      if (pIdx !== -1) {
        return {
          targetKind: "param",
          canonicalId: `param:${enclosingMethod.canonical_id}#${pIdx}`,
          label: biStatic(
            `参数 #${pIdx} (${word}) · ${enclosingMethod.displayName}()`,
            `Param #${pIdx} (${word}) · ${enclosingMethod.displayName}()`,
          ),
          currentName: word,
          lineNumber,
          enclosingMethodId: enclosingMethod.canonical_id,
          enclosingMethodLabel: enclosingMethod.displayName,
        };
      }

      // 3c. Cursor on a field reference `this.foo` or known field name inside method body
      const matchedField = outline.fields.find(
        (f) => f.name === word || existingRenames?.[f.canonical_id] === word,
      );
      if (matchedField && !/^[A-Z]/.test(word)) {
        return {
          targetKind: "field",
          canonicalId: matchedField.canonical_id,
          label: biStatic(`字段 ${word}`, `Field ${word}`),
          currentName: word,
          lineNumber,
          enclosingMethodId: enclosingMethod.canonical_id,
          enclosingMethodLabel: enclosingMethod.displayName,
        };
      }

      // 3d. Cursor on a local variable inside the method body (not a method call, not a Capitalized type)
      const wordEnd = curLine.indexOf(word, Math.max(0, col - word.length)) + word.length;
      const isCall = curLine[wordEnd] === "(";
      const isMemberAccess =
        col >= word.length && curLine[Math.max(0, curLine.lastIndexOf(word, col) - 1)] === ".";
      if (idx > enclosingMethod.headerLineIdx && !isCall && !isMemberAccess && !/^[A-Z]/.test(word)) {
        // Resolve original variable key if this local var was already renamed once before
        const localPrefix = `local:${enclosingMethod.canonical_id}#`;
        let origVarKey = word;
        if (existingRenames) {
          for (const [k, v] of Object.entries(existingRenames)) {
            if (k.startsWith(localPrefix) && v === word) {
              origVarKey = k.slice(localPrefix.length);
              break;
            }
          }
        }
        return {
          targetKind: "local",
          canonicalId: `${localPrefix}${origVarKey}`,
          label: biStatic(
            `局部变量 ${word} · ${enclosingMethod.displayName}()`,
            `Local ${word} · ${enclosingMethod.displayName}()`,
          ),
          currentName: word,
          lineNumber,
          enclosingMethodId: enclosingMethod.canonical_id,
          enclosingMethodLabel: enclosingMethod.displayName,
        };
      }
    }

    return {
      targetKind: "method",
      canonicalId: enclosingMethod.canonical_id,
      label: biStatic(`方法 ${enclosingMethod.displayName}()`, `Method ${enclosingMethod.displayName}()`),
      currentName: enclosingMethod.displayName,
      lineNumber,
      enclosingMethodId: enclosingMethod.canonical_id,
      enclosingMethodLabel: enclosingMethod.displayName,
    };
  }

  return classFallback;
}
