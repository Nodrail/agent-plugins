#!/usr/bin/env node

// src/client/hooks.ts
import { createHash as createHash5 } from "node:crypto";
import { homedir as homedir4 } from "node:os";

// src/secrets.ts
var SECRET_PLACES = [
  ".env",
  ".envrc",
  ".ssh",
  ".aws",
  ".gnupg",
  ".kube",
  ".docker",
  "gcloud",
  ".netrc",
  ".npmrc",
  ".pypirc",
  ".git-credentials",
  ".pgpass",
  ".vault-token",
  "id_rsa",
  "id_ecdsa",
  "id_ed25519",
  // Agents' and Nodrail's own credentials, and a process's environment.
  ".credentials.json",
  ".nodrail",
  "environ",
  // Key files, by extension.
  "*.pem",
  "*.key",
  "*.p12",
  "*.pfx"
], secretSet = new Set(SECRET_PLACES), SECRET_PAIRS = [
  { label: "GitHub CLI tokens", parts: [".config", "gh"] },
  { label: "Codex sign-in", parts: [".codex", "auth.json"] },
  // A remote URL in git's config can carry a token.
  { label: "git config", parts: [".git", "config"] }
];
function reachesSecret(params) {
  if (params.reaches_secrets === !0) return !0;
  let parts = Array.isArray(params.path_parts) ? params.path_parts.filter(
    (part) => typeof part == "string"
  ) : [];
  return parts.some(isSecretName) || SECRET_PAIRS.some(
    (pair) => pair.parts.every((part) => parts.includes(part))
  );
}
var KEY_EXTENSIONS = /* @__PURE__ */ new Set(["pem", "key", "p12", "pfx"]);
function nameForms(part) {
  let lower = part.toLowerCase(), forms = /* @__PURE__ */ new Set([part, lower]), second = lower.startsWith(".") ? lower.indexOf(".", 1) : -1;
  second > 1 && forms.add(lower.slice(0, second)), (/^\.env[._-]/.test(lower) || /.\.env$/.test(lower)) && forms.add(".env");
  let extension = lower.slice(lower.lastIndexOf(".") + 1);
  return lower.includes(".") && KEY_EXTENSIONS.has(extension) && forms.add(`*.${extension}`), [...forms];
}
var isSecretName = (part) => nameForms(part).some((form) => secretSet.has(form)), MAX_GLOB = 256, MAX_ALTERNATIVES = 64;
function expandBraces(pattern, start = 0) {
  let open = pattern.indexOf("{", start);
  if (open < 0) return [pattern];
  let close = pattern.indexOf("}", open);
  if (close < 0) return [pattern];
  let inner = pattern.slice(open + 1, close);
  if (inner.includes("{")) return null;
  if (!inner.includes(","))
    return inner.includes("..") ? null : expandBraces(pattern, close + 1);
  let results = [];
  for (let choice of inner.split(",")) {
    let rest = expandBraces(
      pattern.slice(0, open) + choice + pattern.slice(close + 1),
      open + choice.length
    );
    if (!rest || (results.push(...rest), results.length > MAX_ALTERNATIVES)) return null;
  }
  return results;
}
function tokens(pattern) {
  let result = [];
  for (let at = 0; at < pattern.length; at += 1) {
    let char = pattern[at] ?? "";
    if (char === "*")
      "any" in (result.at(-1) ?? {}) || result.push({ any: !0 });
    else if (char === "?") result.push({ one: !0 });
    else if (char === "[") {
      let end = pattern.indexOf("]", at + 2);
      if (end < 0) result.push({ char });
      else {
        let body = pattern.slice(at + 1, end), negate = body.startsWith("!") || body.startsWith("^");
        result.push({ set: negate ? body.slice(1) : body, negate }), at = end;
      }
    } else result.push({ char });
  }
  return result;
}
function inSet(set, char) {
  for (let at = 0; at < set.length; at += 1) {
    let low = set[at] ?? "";
    if (set[at + 1] === "-" && at + 2 < set.length) {
      let high = set[at + 2] ?? "";
      if (char >= low && char <= high) return !0;
      at += 2;
    } else if (char === low) return !0;
  }
  return !1;
}
function fits(token, char) {
  return "one" in token ? !0 : "set" in token ? inSet(token.set, char) !== token.negate : "char" in token && token.char === char;
}
function matchesPart(pattern, name) {
  let row = Array.from({ length: name.length + 1 }, (_, at) => at === 0);
  for (let token of pattern) {
    let next = Array.from({ length: name.length + 1 }, () => !1);
    if ("any" in token)
      for (let at = 0; at <= name.length; at += 1)
        next[at] = (row[at] ?? !1) || at > 0 && (next[at - 1] ?? !1);
    else
      for (let at = 1; at <= name.length; at += 1)
        next[at] = (row[at - 1] ?? !1) && fits(token, name[at - 1] ?? "");
    row = next;
  }
  return row[name.length] ?? !1;
}
var secretExamples = SECRET_PLACES.flatMap((place) => place.startsWith("*.") ? [`server${place.slice(1)}`] : place === ".env" ? [".env", ".env.local", ".env-prod", "prod.env"] : place.startsWith(".") ? [place, `${place}.local`] : [place]);
function globCouldReachSecret(glob) {
  if (glob.length > MAX_GLOB) return !0;
  let alternatives = expandBraces(glob);
  return alternatives ? alternatives.some(
    (alternative) => alternative.split(/[\\/]/).filter(Boolean).some((part) => {
      if (part === "**") return !1;
      if (!/[*?[]/.test(part)) return isSecretName(part);
      let pattern = tokens(part.toLowerCase());
      return secretExamples.some((name) => matchesPart(pattern, name));
    })
  ) : !0;
}

// src/commands.ts
var rtkPrograms = new Set(
  `git gh glab aws psql pnpm docker kubectl oc curl wget cargo go deno bun bunx
   npx dotnet tsc jest vitest playwright prisma prettier ruff mypy pytest rspec
   rubocop rake ls tree find grep rg ast-grep wc gt`.split(/\s+/)
), rtkRunners = /* @__PURE__ */ new Set([
  "bypass",
  "proxy",
  "err",
  "test",
  "summary",
  "run"
]), rtkOwn = new Set(
  `gain discover session cc-economics hook-audit methods pipeline plugins tasks
   telemetry config init trust untrust verify read smart json deps env log learn
   recall rewrite help -h --help -V --version`.split(/\s+/)
);
function unwrapRtk(words) {
  let at = 1;
  for (; /^(?:-v{1,3}|--verbose|--skip-env)$/.test(words[at] ?? ""); ) at += 1;
  let sub = words[at] ?? "";
  if (rtkOwn.has(sub)) return { words, via: [] };
  if (rtkPrograms.has(sub))
    return { words: words.slice(at), via: words.slice(0, at) };
  if (!rtkRunners.has(sub)) return null;
  for (at += 1; words[at] === "--skip-env"; ) at += 1;
  return words[at]?.startsWith("-") ? null : { words: words.slice(at), via: words.slice(0, at) };
}
function prefixLength(words) {
  let [program, ...args] = words, flags = (pattern) => {
    let at = 0;
    for (; pattern.test(args[at] ?? ""); ) at += 1;
    return at + 1;
  };
  switch (program) {
    case "nohup":
      return 1;
    case "time":
      return flags(/^-p$/);
    case "caffeinate":
      return flags(/^-[dimsu]+$/);
    case "nice":
      return /^-\d{1,2}$/.test(args[0] ?? "") ? 2 : args[0] === "-n" && /^-?\d{1,2}$/.test(args[1] ?? "") ? 3 : 1;
    case "timeout": {
      let at = flags(/^--(?:preserve-status|foreground)$/) - 1;
      return /^\d{1,6}(?:\.\d{1,3})?[smhd]?$/.test(args[at] ?? "") ? at + 2 : null;
    }
    default:
      return 0;
  }
}
var MAX_WRAPPERS = 4;
function unwrap(words) {
  let rest = words, via = [];
  for (let depth = 0; depth <= MAX_WRAPPERS; depth += 1) {
    let next;
    if (rest[0] === "rtk") next = unwrapRtk(rest);
    else {
      let taken = prefixLength(rest);
      if (taken === null) return null;
      next = { words: rest.slice(taken), via: rest.slice(0, taken) };
    }
    if (!next) return null;
    if (!next.via.length) return { words: rest, via };
    if (!next.words.length || next.words[0]?.startsWith("-")) return null;
    via.push(...next.via), rest = next.words;
  }
  return null;
}
var shellSyntax = /[;&|`$<>(){}\n\r\\]/, unusualWhitespace = /[^\S \t]/, assignment = /^[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=/, computedProgram = /^=|[*?[\]]/, wrappers = new Set(
  `sudo doas su env xargs eval exec command builtin source . time nohup nice
   ionice timeout watch setsid stdbuf chroot flock parallel script taskset
   unshare nsenter caffeinate arch open at batch strace ltrace gdb lldb expect
   tmux screen busybox sh bash zsh dash fish ksh pwsh powershell cmd awk gawk
   mawk nawk sed node deno bun tsx ts-node npx pnpx bunx perl ruby php lua
   tclsh rscript osascript pypy pypy3 vi vim nvim emacs ssh scp sftp docker
   podman kubectl pkexec runuser sg`.split(/\s+/)
), python = /^python[0-9.]*$/, riskyArgument = /^(?:-c|-e|-exec|-execdir|-ok|-okdir|-delete|-fprint.*|-fls|--eval|--expression(?:=.*)?|--(?:exec|output|rsh|to-command|checkpoint-action|use-compress-program|upload-pack|receive-pack|open-files-in-pager|pre|config-env|compress-program|unzip-command|pager)(?:=.*)?)$/, packageManagerFlags = /^--(?:script-shell|shell|config\..+|prefix|dir|userconfig|globalconfig|node-options|call|workspace-root)(?:=.*)?$/, riskyByProgram = new Map(
  Object.entries({
    // -u is clone's --upload-pack; --config and --template can set a command or
    // install hooks that run on the next git command.
    git: /^(?:-x|-O.*|-u.*|--config(?:=.*)?|--template(?:=.*)?)$/,
    zip: /^(?:-TT.*|--unzip-command(?:=.*)?)$/,
    man: /^(?:-P.*|--pager(?:=.*)?|-H.*|--html(?:=.*)?)$/,
    tar: /^(?:-I.*|-[a-zA-Z]*I)$/,
    rsync: /^-e.*$/,
    curl: /^(?:-[oOKTdF].*|--(?:output|remote-name|config|upload-file|data.*|form.*|json)(?:=.*)?)$/,
    wget: /^(?:-[oO].*|--(?:output-document|output-file|post-file)(?:=.*)?)$/,
    dd: /^of=/,
    make: /^(?:-[fC].*|--(?:file|makefile|directory|eval)(?:=.*)?)$/,
    // Settings that swap the shell scripts run in, or where config comes from.
    npm: packageManagerFlags,
    pnpm: packageManagerFlags,
    yarn: packageManagerFlags
  })
), riskySubcommands = new Map(
  Object.entries({
    git: /^(?:bisect|submodule|filter-branch|difftool|mergetool|config|alias|credential|hook)$/,
    npm: /^(?:exec|x)$/,
    pnpm: /^(?:exec|dlx)$/,
    yarn: /^(?:exec|dlx)$/
  })
), namesASecret = (words) => words.slice(1).some((word2) => word2.split(/[:=]/).some(fragmentReachesSecret));
function fragmentReachesSecret(fragment) {
  return fragment.length <= 256 ? globCouldReachSecret(fragment) : fragment.split(/[\\/]/).some(isSecretName);
}
var hidesItsProgram = (words) => assignment.test(words[0] ?? "") || runsAnotherCommand(words);
function runsAnotherCommand(words) {
  if (namesASecret(words)) return !0;
  let first = words[0] ?? "";
  if (computedProgram.test(first)) return !0;
  let program = (first.split("/").pop() ?? "").toLowerCase();
  if (wrappers.has(program) || python.test(program)) return !0;
  let args = words.slice(1);
  if (program === "git" && args[0]?.startsWith("-") || riskySubcommands.get(program)?.test(args[0] ?? "")) return !0;
  let specific = riskyByProgram.get(program);
  return args.some(
    (word2) => riskyArgument.test(word2) || specific?.test(word2) === !0
  );
}
function splitWords(line, breaks = " 	") {
  let words = [], word2 = "", started = !1, quote = null;
  for (let char of line)
    quote ? char === quote ? quote = null : word2 += char : char === '"' || char === "'" ? (quote = char, started = !0) : breaks.includes(char) ? (started && words.push(word2), word2 = "", started = !1) : (word2 += char, started = !0);
  return quote ? null : (started && words.push(word2), words);
}
var render = (words) => words.map((word2) => /^[^\s"']+$/.test(word2) ? word2 : JSON.stringify(word2)).join(" ");
var MAX_CHAIN_PARTS = 20;
function separatorLength(text, index) {
  let char = text[index] ?? "", doubled = text[index + 1] === char;
  return char === "&" && !doubled || doubled && (char === ";" || char === `
`) ? null : doubled ? 2 : 1;
}
function splitChain(text) {
  let parts = [], part = "", quote = null;
  for (let index = 0; index < text.length; index += 1) {
    let char = text[index] ?? "";
    if (quote ? char === quote && (quote = null) : (char === '"' || char === "'") && (quote = char), quote || !`;&|
`.includes(char)) {
      part += char;
      continue;
    }
    let length = separatorLength(text, index);
    if (length === null) return null;
    index += length - 1, parts.push(part), part = "";
  }
  return quote ? null : (parts.push(part), parts.at(-1)?.trim() === "" && parts.pop(), parts);
}
function judgeSimple(text) {
  let compound = { operation: "command.compound", text };
  if (shellSyntax.test(text) || unusualWhitespace.test(text)) return compound;
  let split = splitWords(text);
  if (!split?.length || assignment.test(split[0] ?? "")) return compound;
  let inner = unwrap(split);
  return !inner || hidesItsProgram(inner.words) ? compound : simpleShape(inner);
}
var simpleShape = ({ words, via }) => ({
  operation: "command.run",
  text: render(words),
  ...via.length ? { via: render(via) } : {}
});
function chainParts(text) {
  let split = splitChain(text);
  if (!split || split.length < 2 || split.length > MAX_CHAIN_PARTS) return null;
  let shapes = split.map(
    (part) => judgeSimple(part.replace(/^[ \t]+|[ \t]+$/g, ""))
  );
  return shapes.every((shape) => shape.operation === "command.run") ? shapes.map((shape) => shape.text) : null;
}
var isShellSpace = (char) => char === " " || char === "	" || char === "\r" || char === `
`;
function trimShellSpace(line) {
  let start = 0, end = line.length;
  for (; start < end && isShellSpace(line[start]); ) start += 1;
  for (; end > start && isShellSpace(line[end - 1]); ) end -= 1;
  return line.slice(start, end);
}
var shellWords = (line) => splitWords(line, " 	\r\n;&|<>()`");
function programWords(line) {
  let text = trimShellSpace(line);
  return (splitChain(text) ?? text.split(/[;&|\n]+/)).flatMap((part) => {
    let words = shellWords(part) ?? part.split(/[\s'"]+/).filter(Boolean);
    return words.length ? [unwrap(words)?.words ?? words] : [];
  });
}
var hasOption = (args, letters, long) => args.some(
  (word2) => /^-[^-]/.test(word2) && letters.test(word2.slice(1)) || long.some((name) => word2 === name || word2.startsWith(`${name}=`))
);
function makesLink(words) {
  let program = (words[0] ?? "").split("/").pop() ?? "";
  return program === "ln" || program === "link" ? !0 : program === "cp" && hasOption(words.slice(1), /s/, ["--symbolic-link"]);
}
function classifyCommand(line) {
  let text = trimShellSpace(line), parts = chainParts(text);
  return parts && programWords(text).some(makesLink) ? { operation: "command.compound", text } : parts ? { operation: "command.compound", text, parts } : judgeSimple(text);
}

// src/protocol.ts
import { createHash } from "node:crypto";

// ../../node_modules/.pnpm/canonicalize@5.1.0/node_modules/canonicalize/lib/canonicalize.js
function serializeString(value) {
  if (!value.isWellFormed())
    throw new Error("Lone surrogate is not allowed");
  return JSON.stringify(value);
}
function serializePrimitive(value) {
  switch (typeof value) {
    case "number":
      if (isNaN(value))
        throw new Error("NaN is not allowed");
      if (!isFinite(value))
        throw new Error("Infinity is not allowed");
      return JSON.stringify(value);
    case "string":
      return serializeString(value);
    case "boolean":
      return value ? "true" : "false";
    default:
      return JSON.stringify(value);
  }
}
function enterValue(value, seen) {
  let wrappers2 = null;
  for (; value !== null && typeof value == "object" && typeof value.toJSON == "function"; ) {
    if (seen.has(value))
      throw new Error("Circular reference detected");
    seen.add(value), (wrappers2 ??= []).push(value), value = value.toJSON();
  }
  if ((value instanceof Number || value instanceof String || value instanceof Boolean) && (value = value.valueOf()), value === null || typeof value != "object") {
    if (wrappers2 !== null)
      for (let wrapper of wrappers2) seen.delete(wrapper);
    return serializePrimitive(value);
  }
  if (seen.has(value))
    throw new Error("Circular reference detected");
  return seen.add(value), {
    container: value,
    // null marks an array frame; object frames carry their sorted keys.
    // `sort()`'s default comparator orders by UTF-16 code unit, which is the
    // order JCS requires.
    keys: Array.isArray(value) ? null : Object.keys(value).sort(),
    // Next child to serialize; the frame resumes here after a nested
    // container's subtree completes.
    index: 0,
    // Whether no member has been emitted yet (controls comma placement).
    first: !0,
    // toJSON wrappers to release from `seen` when this frame completes.
    wrappers: wrappers2
  };
}
function canonicalize(object) {
  if (object === null || typeof object != "object")
    return serializePrimitive(object);
  let seen = /* @__PURE__ */ new Set(), root = enterValue(object, seen);
  if (typeof root != "object")
    return root;
  let result = root.keys === null ? "[" : "{", stack = [root];
  outer:
    for (; stack.length > 0; ) {
      let frame = stack[stack.length - 1], container = frame.container;
      if (frame.keys === null) {
        for (; frame.index < container.length; ) {
          let i = frame.index++;
          i > 0 && (result += ",");
          let element = container[i], value = element === void 0 || typeof element == "symbol" || typeof element == "function" ? null : element;
          if (value === null || typeof value != "object") {
            result += serializePrimitive(value);
            continue;
          }
          let child = enterValue(value, seen);
          if (typeof child != "object") {
            result += child === void 0 ? "null" : child;
            continue;
          }
          result += child.keys === null ? "[" : "{", stack.push(child);
          continue outer;
        }
        result += "]";
      } else {
        let keys = frame.keys;
        for (; frame.index < keys.length; ) {
          let key = keys[frame.index++], value = container[key];
          if (value === void 0 || typeof value == "symbol" || typeof value == "function")
            continue;
          if (value === null || typeof value != "object") {
            frame.first ? frame.first = !1 : result += ",", result += serializeString(key) + ":" + serializePrimitive(value);
            continue;
          }
          let child = enterValue(value, seen);
          if (child !== void 0) {
            if (frame.first ? frame.first = !1 : result += ",", result += serializeString(key) + ":", typeof child != "object") {
              result += child;
              continue;
            }
            result += child.keys === null ? "[" : "{", stack.push(child);
            continue outer;
          }
        }
        result += "}";
      }
      if (seen.delete(container), frame.wrappers !== null)
        for (let wrapper of frame.wrappers) seen.delete(wrapper);
      stack.pop();
    }
  return result;
}

// src/json.ts
function isPlainJson(value) {
  return isPlainJsonValue(value, /* @__PURE__ */ new WeakSet());
}
function isPlainJsonValue(value, ancestors) {
  if (value === null || typeof value == "string" || typeof value == "boolean") return !0;
  if (typeof value == "number") return Number.isFinite(value);
  if (typeof value != "object" || ancestors.has(value)) return !1;
  if (ancestors.add(value), Array.isArray(value)) {
    let valid2 = value.every((item) => isPlainJsonValue(item, ancestors));
    return ancestors.delete(value), valid2;
  }
  let prototype = Object.getPrototypeOf(value), valid = (prototype === Object.prototype || prototype === null) && Object.values(value).every((item) => isPlainJsonValue(item, ancestors));
  return ancestors.delete(value), valid;
}

// src/protocol.ts
var SCHEMA_VERSION = 1, CANONICALIZER_VERSION = 1;
var sha256 = (text) => `sha256:${createHash("sha256").update(text).digest("hex")}`;
function fingerprint(value) {
  let canonical = typeof value == "string" ? value : canonicalize(value ?? null);
  if (canonical === void 0) throw new Error("Value is not serialisable");
  return sha256(canonical);
}
function descriptorDigest(installationId, descriptor) {
  let canonical = canonicalize({
    canonicalizer: CANONICALIZER_VERSION,
    installation: installationId,
    operation: descriptor.operation,
    params: descriptor.params,
    resource: descriptor.resource,
    schema: SCHEMA_VERSION,
    tool: descriptor.tool
  });
  if (canonical === void 0)
    throw new Error("Descriptor is not serialisable");
  return sha256(canonical);
}
var actionDigest = (actionId, digest) => sha256(`nodrail:action:v1
${actionId}
${digest}`);

// src/names.ts
function agentName(text) {
  return text.trim().toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^[-_]+/, "").slice(0, 63) || "unnamed";
}

// src/text.ts
var nonEmptyText = (value) => typeof value == "string" && value ? value : null;

// src/codex-namespace.ts
var CODEX_NAMESPACE = "(?:collaboration|multi_agent_v[0-9]+)?";

// src/codex-actions.ts
function codexSubagentCall(input) {
  let name = agentName(nonEmptyText(input.agent_type) ?? "default");
  return {
    tool: "codex",
    operation: "agent",
    resource: { kind: "agent", id: name },
    params: { agent_type: name, input_sha256: fingerprint(input) }
  };
}
function codexCollaborationCall(name, input) {
  return {
    tool: "codex",
    operation: name.replace(/^collaboration/, ""),
    resource: { kind: "tool", id: name },
    params: { input_sha256: fingerprint(input) }
  };
}
var CODEX_COLLABORATION = [
  "wait_agent",
  "send_input",
  "send_message",
  "followup_task",
  "resume_agent",
  "interrupt_agent",
  "close_agent",
  "list_agents"
], AGENT_TOOL = new RegExp(
  `^${CODEX_NAMESPACE}(spawn_agent|${CODEX_COLLABORATION.join("|")})$`
);
function codexDescriber(name, host) {
  if (host !== "codex" || name.startsWith("mcp__")) return;
  let tool = AGENT_TOOL.exec(name)?.[1];
  if (tool !== void 0)
    return tool === "spawn_agent" ? codexSubagentCall : (input) => codexCollaborationCall(tool, input);
}

// src/redact.ts
var REDACTED = "[redacted]", sensitiveWord = /token|secret|passw(?:or)?d|pwd|api[_-]?key|[_-]keys?$|credential|authorization/i, secretValue = `"(?![^"]*[$\`])[^"]*"|'[^']*'|(?![^\\s&;|]*[$\`])[^\\s&;|]+`;
function basicValue(found, scheme, value) {
  try {
    let bytes = Uint8Array.from(atob(value), (char) => char.charCodeAt(0)), text = new TextDecoder("utf-8", { fatal: !0 }).decode(bytes);
    if (text.includes(":") && !/[\u0000-\u001f\u007f]/.test(text))
      return `${scheme} ${REDACTED}`;
  } catch {
  }
  return found;
}
var secretPatterns = [
  // A whole header value, whatever scheme it uses.
  [
    /\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key)(\s*:\s*)[^'"\n]+/gi,
    `$1$2${REDACTED}`
  ],
  [/\b(Bearer)\s+[A-Za-z0-9._~+/=-]+/gi, `$1 ${REDACTED}`],
  // Basic credentials: the scheme, in any case, then base64 of
  // user:password. A word of prose after "basic" isn't that, so a value is
  // hidden only when it decodes to text holding a colon (see basicValue).
  // After `Authorization:` the header pattern above has already hidden any
  // scheme's value.
  [/\b(basic)[ \t]+([A-Za-z0-9+/=]+)/gi, basicValue],
  [/([?&](?:key|sig|signature|auth|code)=)[^&\s'"]+/gi, `$1${REDACTED}`],
  [/(\s-u\s+)[^\s:]+:\S+/g, `$1${REDACTED}`],
  [/\b(mysql|mysqldump|mariadb)\b([^|;&\n]*\s-p)[^\s]+/g, `$1$2${REDACTED}`],
  [/(\/\/)[^/\s:@]+:[^/\s@]+@/g, `$1${REDACTED}@`],
  // Known token shapes, found anywhere: a shell joins 0'ghp_…'_ into one word,
  // and the token must still be found inside it.
  [
    /(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+)/g,
    REDACTED
  ],
  // sk- and sk_ are common inside ordinary words (task-…), so they need no
  // letter or digit just before them.
  [/(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{20,}/g, REDACTED],
  // Stripe, GitLab, Google and npm.
  [/(?<![A-Za-z0-9])[sr]k_(?:live|test)_[A-Za-z0-9]{10,}/g, REDACTED],
  [
    /glpat-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|npm_[A-Za-z0-9]{36}/g,
    REDACTED
  ]
], nameChars = /[A-Za-z0-9_-]+/g, assignmentAt = /=|:\s*/y, spaceAt = /\s+/y, valueAt = new RegExp(`(?:${secretValue})`, "y");
function redactNamedValues(text) {
  let shown = "", copied = 0;
  for (let word2 of text.matchAll(nameChars)) {
    let start = word2.index;
    if (start < copied || !sensitiveWord.test(word2[0])) continue;
    let at = start + word2[0].length;
    assignmentAt.lastIndex = at;
    let assignment2 = assignmentAt.exec(text);
    if (assignment2) at += assignment2[0].length;
    else {
      let isFlag = word2[0].startsWith("-") && (start === 0 || /\s/.test(text[start - 1] ?? ""));
      spaceAt.lastIndex = at;
      let space = isFlag ? spaceAt.exec(text) : null;
      if (!space) continue;
      at += space[0].length;
    }
    valueAt.lastIndex = at;
    let value = valueAt.exec(text);
    value && (shown += text.slice(copied, at) + REDACTED, copied = at + value[0].length);
  }
  return shown + text.slice(copied);
}
var MAX_REDACTED = 16384;
function bounded(value) {
  if (value.length <= MAX_REDACTED) return value;
  let head = value.slice(0, MAX_REDACTED), space = head.search(/\s\S*$/);
  return `${space > 0 ? head.slice(0, space) : ""} \u2026 [shortened]`;
}
var redact = (value) => secretPatterns.reduce(
  (current, [pattern, replacement]) => current.replace(pattern, replacement),
  redactNamedValues(bounded(value))
);
function redactCommand(line) {
  let shown = "", part = "", quote = null;
  for (let char of line)
    quote ? char === quote && (quote = null) : (char === '"' || char === "'") && (quote = char), !quote && `;&|
`.includes(char) ? (shown += redact(part) + char, part = "") : part += char;
  return shown + redact(part);
}
var isSensitiveKey = (key) => /^[A-Za-z0-9_-]+$/.test(key) && sensitiveWord.test(key);
function redactJson(value) {
  return typeof value == "string" ? redact(value) : Array.isArray(value) ? value.map(redactJson) : typeof value == "object" && value !== null ? Object.fromEntries(
    Object.entries(value).map(([key, item]) => [
      key,
      isSensitiveKey(key) ? REDACTED : redactJson(item)
    ])
  ) : value;
}

// src/paths.ts
import { lstatSync, readlinkSync, realpathSync, statSync } from "node:fs";
import { homedir } from "node:os";
import native, {
  basename,
  dirname,
  isAbsolute,
  join,
  resolve,
  win32
} from "node:path";
function canonicalPath(path, hops = 0) {
  let missing = [], existing = path;
  for (; ; )
    try {
      return join(realpathSync.native(existing), ...[...missing].reverse());
    } catch {
      let target = linkTarget(existing);
      if (target !== null && hops < MAX_LINKS)
        return canonicalPath(
          join(resolve(dirname(existing), target), ...[...missing].reverse()),
          hops + 1
        );
      let parent = dirname(existing);
      if (parent === existing) return path;
      missing.push(basename(existing)), existing = parent;
    }
}
var MAX_LINKS = 40;
function linkTarget(path) {
  try {
    return lstatSync(path).isSymbolicLink() ? readlinkSync(path) : null;
  } catch {
    return null;
  }
}
var partsOf = (path) => [
  ...new Set(path.split(/[\\/]/).filter(Boolean).flatMap(nameForms))
], fileName = (path) => path.split(/[\\/]/).pop() ?? "", MAX_PATH = 4096, MAX_DEPTH = 256, separator = native === win32 ? /[\\/]/ : /\//, pathWithinLimits = (path) => path.length <= MAX_PATH && path.split(separator).filter(Boolean).length <= MAX_DEPTH;
function fullPath(raw, cwd) {
  if (!pathWithinLimits(raw)) return null;
  let expanded = (native === win32 ? /^~(?=$|[\\/])/ : /^~(?=$|\/)/).test(raw) ? `${homedir()}${raw.slice(1)}` : raw;
  if (!isAbsolute(expanded) && !cwd) return null;
  let absolute = resolve(cwd ?? "/", expanded);
  return pathWithinLimits(absolute) ? canonicalPath(absolute) : null;
}
function insideCwd(path, cwd) {
  let root = cwd ? fullPath(cwd, null) : null;
  return root ? { inside_cwd: isWithinOnDisk(path, root) } : {};
}
function withoutNamespace(path) {
  return path.replace(/^[\\/]{2}\?[\\/]UNC[\\/]/i, "\\\\").replace(/^[\\/]{2}\?[\\/](?=[a-z]:[\\/])/i, "");
}
function relativePath(root, path, flavor = native) {
  flavor === win32 && (root = withoutNamespace(root), path = withoutNamespace(path));
  let result = flavor.relative(root, path);
  return result === ".." || result.startsWith(`..${flavor.sep}`) || flavor.isAbsolute(result) ? null : result;
}
function isWithin(path, root, flavor = native) {
  return relativePath(root, path, flavor) !== null;
}
function isWithinOnDisk(path, root, flavor = native) {
  let relative2 = relativePath(root, path, flavor);
  if (relative2 === null) return !1;
  if (flavor !== win32) return !0;
  let ancestor = win32.normalize(withoutNamespace(path));
  for (let _ of relative2.split("\\").filter(Boolean))
    ancestor = win32.dirname(ancestor);
  try {
    let candidate = statSync(ancestor, { bigint: !0 }), project = statSync(withoutNamespace(root), { bigint: !0 });
    return candidate.isDirectory() && project.isDirectory() && project.ino !== 0n && candidate.dev === project.dev && candidate.ino === project.ino;
  } catch {
    return !1;
  }
}
function insideAll(paths, cwd) {
  let root = cwd ? fullPath(cwd, null) : null;
  return root ? { inside_cwd: paths.every((path) => isWithinOnDisk(path, root)) } : {};
}
function containsHome(path) {
  let home = canonicalPath(homedir());
  return isWithin(home, path);
}

// src/hook-answer.ts
var allowQuietly = { stdout: "", stderr: "", exitCode: 0 }, answer = (permissionDecision, reason) => ({
  stdout: JSON.stringify({
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision,
      permissionDecisionReason: reason
    }
  }),
  stderr: "",
  exitCode: 0
}), deny = (reason) => answer("deny", reason);

// src/control-plane-origin.ts
var loopback = /* @__PURE__ */ new Set(["localhost", "127.0.0.1", "[::1]"]);
function canonicalOrigin(value) {
  let url;
  try {
    if (!/^https?:\/\//i.test(value)) throw new Error();
    url = new URL(value);
  } catch {
    throw new Error(`"${value}" is not a URL.`);
  }
  if (url.username || url.password || url.pathname !== "/" || url.search || url.hash)
    throw new Error(
      `Use a Nodrail origin without a path or sign-in details (${url.origin}).`
    );
  if (url.protocol === "http:" && !loopback.has(url.hostname))
    throw new Error(
      `Nodrail must be reached over https (${url.origin}); only localhost may use http.`
    );
  return url.origin;
}

// src/actions.ts
var MAX_RESOURCE = 512, MAX_COMMAND_ID = MAX_RESOURCE - 42, clip = (value, max) => value.length <= max ? value : `${value.slice(0, max)}\u2026 [shortened]`;
function commandAction(shape, original, extra) {
  let visible = bounded(shape.text), shown = redactCommand(visible), hidden = shown !== visible, shortened = shape.text.length > MAX_COMMAND_ID, operation = shape.operation;
  hidden ? operation = "command.redacted" : shortened && (operation = "command.compound");
  let commandSha = fingerprint(original), id = clip(shown, MAX_COMMAND_ID);
  return {
    tool: "shell",
    operation,
    resource: {
      kind: "command",
      id: hidden || shortened ? `${id} #${commandSha.slice(7, 19)}` : id
    },
    params: {
      // Reviewers read this; the fingerprint binds the exact original.
      command: clip(shown, 16384),
      command_sha256: commandSha,
      // A hidden part can't be judged by what is visible, so never split one.
      ...shape.parts && !hidden ? { parts: shape.parts } : {},
      // Reviewers see what ran it; rules judge the command itself.
      ...shape.via ? { via: shape.via } : {},
      ...extra
    }
  };
}
function shellCall(name, input) {
  let command = nonEmptyText(input.command);
  return command?.trim() ? commandAction(classifyCommand(command), command, {
    shell: name,
    background: input.run_in_background === !0
  }) : null;
}
var MAX_PATCH_FILES = 1e3;
function fileCall({ operation, pathField, content }, input, cwd) {
  let raw = nonEmptyText(input[pathField]);
  if (!raw) return null;
  let path = fullPath(raw, cwd);
  return path ? {
    tool: "files",
    operation,
    resource: { kind: "file", id: path },
    // What is written can hold secrets, so reviewers get its fingerprint.
    params: {
      path,
      path_parts: partsOf(path),
      file_name: fileName(path),
      ...insideCwd(path, cwd),
      content_sha256: fingerprint(content(input))
    }
  } : null;
}
function globRoot(pattern) {
  let fixed2 = [];
  for (let part of pattern.split(/[\\/]/)) {
    if (/[*?[\]{}]/.test(part)) break;
    fixed2.push(part);
  }
  return fixed2.join("/");
}
function searchCall(input, cwd, filePattern) {
  let within2 = nonEmptyText(input.path) ?? cwd, base = within2 ? fullPath(within2, cwd) : null;
  if (!base) return null;
  let glob = nonEmptyText(filePattern), root = glob ? globRoot(glob) : "", path = root ? fullPath(root, base) : base;
  return path ? {
    tool: "files",
    operation: "file.search",
    resource: { kind: "file", id: path },
    params: {
      path,
      path_parts: [.../* @__PURE__ */ new Set([...partsOf(path), ...partsOf(glob ?? "")])],
      ...insideCwd(path, cwd),
      // A wildcard such as .env* can pick out a secret without naming it, and a
      // search of the home folder, or above it, reaches every secret there.
      reaches_secrets: (glob ? globCouldReachSecret(glob) : !1) || containsHome(path),
      pattern: redact(nonEmptyText(input.pattern) ?? ""),
      input_sha256: fingerprint(input)
    }
  } : null;
}
function ruleKey(value, max) {
  let plain = /^[a-z0-9_-]+$/.test(value) && !/-[0-9a-f]{8}$/.test(value);
  if (value.length > 0 && value.length <= max && plain) return value;
  let tag = fingerprint(value).slice(7, 15);
  return `${value.toLowerCase().replace(/[^a-z0-9_-]/g, "-").slice(0, max - tag.length - 1)}-${tag}`;
}
function inputParams(input) {
  return {
    ...Buffer.byteLength(JSON.stringify(input)) <= 16384 ? { input: redactJson(input) } : {},
    input_sha256: fingerprint(input)
  };
}
function mcpCall(name, input) {
  let [, server, ...rest] = name.split("__"), tool = rest.join("__");
  return !server || !tool ? null : {
    tool: ruleKey(server, 64),
    operation: ruleKey(tool, 128),
    resource: { kind: "mcp_tool", id: `${server}.${tool}` },
    params: inputParams(input)
  };
}
var patchOperations = {
  Add: "file.write",
  Update: "file.edit",
  Delete: "file.delete"
}, PATCH_VERBS = ["Add", "Update", "Delete"];
function patchHeaders(patch) {
  let changes = [], moves = [];
  for (let line of patch.split(/\r\n|[\n\r\u2028\u2029]/)) {
    if (!line.startsWith("*** ")) continue;
    let rest = line.slice(4), verb = PATCH_VERBS.find((name) => rest.startsWith(`${name} File: `));
    verb ? changes.push({ verb, path: rest.slice(verb.length + 7).trimEnd() }) : rest.startsWith("Move to: ") && moves.push(rest.slice(9).trimEnd());
  }
  return { changes, moves };
}
function patchCall(input, cwd) {
  let patch = nonEmptyText(input.command) ?? nonEmptyText(input.patch);
  if (!patch) return null;
  let { changes, moves } = patchHeaders(patch);
  if (changes.length + moves.length > MAX_PATCH_FILES) return null;
  let paths = [...changes.map((change) => change.path), ...moves].map(
    (raw) => raw ? fullPath(raw, cwd) : null
  );
  if (paths.length === 0 || paths.some((path) => !path)) return null;
  let known = paths, content_sha256 = fingerprint(patch), [only] = known, operation = patchOperations[changes[0]?.verb ?? ""];
  return known.length === 1 && only && operation ? {
    tool: "files",
    operation,
    resource: { kind: "file", id: only },
    params: {
      path: only,
      path_parts: partsOf(only),
      file_name: fileName(only),
      ...insideCwd(only, cwd),
      content_sha256
    }
  } : {
    tool: "files",
    operation: "file.patch",
    resource: { kind: "file", id: `patch:${content_sha256}` },
    params: {
      paths: known,
      path_parts: [...new Set(known.flatMap(partsOf))],
      ...insideAll(known, cwd),
      content_sha256
    }
  };
}
function webFetchCall(input) {
  let url = nonEmptyText(input.url);
  if (!url || !URL.canParse(url)) return null;
  let { protocol, host, pathname, search } = new URL(url), normal = `${protocol}//${host}${pathname}${search}`, shown = redact(normal);
  return {
    tool: "web",
    operation: shown === normal ? "fetch" : "fetch.redacted",
    resource: { kind: "url", id: shown },
    params: { url: shown, url_sha256: fingerprint(url) }
  };
}
function webSearchCall(input) {
  let query = nonEmptyText(input.query);
  if (!query) return null;
  let shown = redact(query);
  return {
    tool: "web",
    operation: shown === query ? "search" : "search.redacted",
    resource: { kind: "query", id: shown },
    params: { query: shown, query_sha256: fingerprint(query) }
  };
}
function otherToolCall(name, input) {
  return name.startsWith("mcp__") ? mcpCall(name, input) : {
    tool: "claude-code",
    // Claude Code's own names, which differ by more than their case.
    operation: /^[A-Za-z0-9_-]{1,128}$/.test(name) ? name.toLowerCase() : ruleKey(name, 128),
    resource: { kind: "tool", id: name },
    params: { input_sha256: fingerprint(input) }
  };
}
function subagentCall(input) {
  let name = agentName(
    nonEmptyText(input.subagent_type) ?? "general-purpose"
  );
  return {
    tool: "claude-code",
    operation: "agent",
    resource: { kind: "agent", id: name },
    params: { subagent_type: name, input_sha256: fingerprint(input) }
  };
}
function skillCall(input) {
  let name = (nonEmptyText(input.skill) ?? "unnamed").split(":").map(agentName).join(":");
  return {
    tool: "claude-code",
    operation: "skill",
    resource: { kind: "skill", id: name },
    params: { skill: name, input_sha256: fingerprint(input) }
  };
}
var whatIsWritten = (input) => input.content, wholeInput = (input) => input, describers = /* @__PURE__ */ new Map([
  ["Bash", (input, _cwd, name) => shellCall(name, input)],
  ["Agent", (input) => subagentCall(input)],
  // Claude Code's earlier name for Agent, with the same subagent_type.
  ["Task", (input) => subagentCall(input)],
  ["Skill", (input) => skillCall(input)],
  ["PowerShell", (input, _cwd, name) => shellCall(name, input)],
  [
    "Write",
    (input, cwd) => fileCall(
      {
        operation: "file.write",
        pathField: "file_path",
        content: whatIsWritten
      },
      input,
      cwd
    )
  ],
  [
    "Edit",
    (input, cwd) => fileCall(
      { operation: "file.edit", pathField: "file_path", content: wholeInput },
      input,
      cwd
    )
  ],
  [
    "MultiEdit",
    (input, cwd) => fileCall(
      { operation: "file.edit", pathField: "file_path", content: wholeInput },
      input,
      cwd
    )
  ],
  [
    "Read",
    (input, cwd) => fileCall(
      { operation: "file.read", pathField: "file_path", content: wholeInput },
      input,
      cwd
    )
  ],
  [
    "NotebookEdit",
    (input, cwd) => fileCall(
      {
        operation: "notebook.edit",
        pathField: "notebook_path",
        content: wholeInput
      },
      input,
      cwd
    )
  ],
  ["Grep", (input, cwd) => searchCall(input, cwd, input.glob)],
  ["Glob", (input, cwd) => searchCall(input, cwd, input.pattern)],
  ["apply_patch", (input, cwd) => patchCall(input, cwd)],
  ["WebFetch", (input) => webFetchCall(input)],
  ["WebSearch", (input) => webSearchCall(input)]
]);
function describeToolCall(name, input, cwd = null, host) {
  let describe = describers.get(name) ?? codexDescriber(name, host), described = describe ? describe(input, cwd, name) : otherToolCall(name, input);
  return described && described.resource.id.length <= MAX_RESOURCE ? described : null;
}

// package.json
var version = "0.16.1";

// src/client/version.ts
var PACKAGE_VERSION = version;

// src/receipt-block.ts
var DEFAULT_RECEIPT = {
  verdict: { holds: "word", role: "verdict" },
  findings: { holds: "words", role: "findings" },
  tokens: { holds: "amount", role: "usage" },
  usd: { holds: "amount", role: "usage" }
}, MAX_FINDINGS = 50, MAX_RECEIPT_TEXT = 8192, SCAN = 16 * 1024, openings = {
  "nodrail-receipt": /(?:^|\n)(`{3,}|~{3,})[ \t]*nodrail-receipt[ \t]*\n/g,
  "nodrail-brief": /(?:^|\n)(`{3,}|~{3,})[ \t]*nodrail-brief[ \t]*\n/g
};
function lastOpening(message, kind, scan) {
  let from = Math.max(0, message.length - scan), tail = message.slice(from), cutMidLine = from > 0 && message[from - 1] !== `
`, last;
  for (let match of tail.matchAll(openings[kind]))
    (match.index > 0 || match[0].startsWith(`
`) || !cutMidLine) && (last = match);
  if (!last) return null;
  let newline = last[0].startsWith(`
`) ? 1 : 0;
  return {
    start: from + last.index + newline,
    after: from + last.index + last[0].length,
    fence: last[1] ?? "```"
  };
}
function readReceiptBlock(message, max = MAX_RECEIPT_TEXT) {
  return readLastBlock(message, "nodrail-receipt", max, SCAN);
}
function readLastBlock(message, kind, max, scan) {
  let opening = lastOpening(message, kind, scan);
  if (!opening) return null;
  let text = message.slice(opening.start);
  if (text.length > max) return null;
  let rest = message.slice(opening.after).trimEnd();
  if (!rest.endsWith(opening.fence)) return null;
  let body = rest.slice(0, rest.length - opening.fence.length);
  return { text, body: body.endsWith(`
`) ? body.slice(0, -1) : body };
}
function receiptBlock(message) {
  return readReceiptBlock(message)?.text ?? null;
}

// src/shapes/receipt-header.ts
var SCAN2 = 16 * 1024, ENTRY = /^([a-z][a-z0-9_-]*):/, LINE_BREAK = /[\r\n\u2028\u2029]/;
function readEntry(line) {
  let content = line.trimStart().replace(BULLET_MARK, ""), head = ENTRY.exec(content);
  if (!head) return null;
  let value = content.slice(head[0].length).trimStart();
  return LINE_BREAK.test(value) ? null : [head[1], value.trimEnd()];
}
function hasColon(line) {
  let colon = line.lastIndexOf(":");
  return colon !== -1 && !LINE_BREAK.test(line.slice(colon + 1));
}
var BULLET = /^\s*[-*]\s+\S/, BULLET_MARK = /^\s*[-*]\s+/, FENCE = /^\s*(?:`{3,}|~{3,})/;
var AGENT = "([A-Za-z0-9_-]{1,64})", matcher = (pattern) => (line) => pattern.exec(line)?.[1] ?? null;
var anyHeader = matcher(
  new RegExp(
    `^\\s*\\**\\s*[A-Z][A-Z0-9_-]*(?:[ \\t]+[A-Z][A-Z0-9_-]*)*[ \\t]+${AGENT}\\s*\\**\\s*$`
  )
), BOLD = /^\s*\**\s*(.*?)\s*\**\s*$/, TITLE_HEAD = /^[A-Z][A-Z0-9 \t_-]*$/, AGENT_TEXT = /^[A-Za-z0-9_-]{1,64}$/, MAX_HEADER_LINE = 128;
function headerNaming(agent) {
  let wanted = agentName(agent);
  return (line) => {
    if (line.length > MAX_HEADER_LINE) return null;
    let inner = BOLD.exec(line)?.[1] ?? "";
    for (let cut = inner.length - 1; cut > 0; cut -= 1) {
      let said = inner.slice(cut);
      if (!AGENT_TEXT.test(said)) break;
      let head = inner.slice(0, cut);
      if (TITLE_HEAD.test(head) && agentName(said) === wanted) return said;
    }
    return null;
  };
}
function nextTexts(lines2) {
  let next = Array.from({ length: lines2.length }, () => ""), found = "";
  for (let index = lines2.length - 1; index >= 0; index -= 1)
    next[index] = found, lines2[index].trim() && (found = lines2[index]);
  return next;
}
function consume(line, index, next, scan) {
  if (FENCE.test(line)) return !0;
  if (!line.trim())
    return readEntry(next) !== null || hasColon(next) || FENCE.test(next);
  let entry = readEntry(line);
  if (entry)
    scan.entries.push(entry), scan.open = entry[1] ? null : scan.entries.length - 1;
  else if (hasColon(line)) scan.open = null;
  else if (scan.open !== null && BULLET.test(line)) {
    let held = scan.entries[scan.open], item = line.replace(BULLET_MARK, "").trim();
    held[1] = held[1] ? `${held[1]}; ${item}` : item;
  } else return !1;
  return scan.last = index, !0;
}
function blockAt({ lines: lines2, next, match }, head, agent) {
  let scan = { entries: [], open: null, last: head };
  for (let index = head + 1; index < lines2.length && consume(lines2[index], index, next[index], scan); index += 1)
    ;
  for (let rest of lines2.slice(scan.last + 1)) {
    let text = rest.trim();
    if (!(!text || FENCE.test(text)) && match(rest) !== agent)
      return null;
  }
  return scan.entries;
}
function readHeaderBlock(message, match, max = MAX_RECEIPT_TEXT) {
  let from = Math.max(0, message.length - SCAN2), lines2 = message.slice(from).split(`
`);
  from > 0 && message[from - 1] !== `
` && (lines2[0] = "");
  let view = { lines: lines2, next: nextTexts(lines2), match };
  for (let head = lines2.length - 1; head >= 0; head -= 1) {
    let agent = match(lines2[head]);
    if (agent === null) continue;
    let entries2 = blockAt(view, head, agent);
    if (!entries2?.length) continue;
    let text = lines2.slice(head).join(`
`).trimEnd();
    return text.length > max ? null : { agent, text, entries: entries2 };
  }
  return null;
}

// src/hook-caller.ts
function callerCandidate(event) {
  let name = [event.agent_type, event.agent_name, event.session_agent].find(
    (value) => typeof value == "string" && value.trim().length > 0
  );
  return name === void 0 ? void 0 : agentName(name);
}
function resolveHookCaller(event, host, resolved) {
  let agent = resolved ?? callerCandidate(event) ?? host, id = typeof event.agent_id == "string" ? event.agent_id.slice(0, 200) : "";
  return { agent, step: id ? { id, agent } : void 0 };
}

// src/run-key.ts
import { spawnSync } from "node:child_process";
import { createHash as createHash2 } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir as homedir2 } from "node:os";
import { basename as basename2, isAbsolute as isAbsolute2, join as join2, resolve as resolve2 } from "node:path";
var MAX_KEY = 200, GIT_TIMEOUT_MS = 5e3;
function git(cwd, args) {
  let result = spawnSync("git", args, {
    cwd,
    encoding: "utf8",
    timeout: GIT_TIMEOUT_MS
  });
  if (result.error?.code === "ETIMEDOUT")
    throw new Error(
      `git didn't answer within ${GIT_TIMEOUT_MS / 1e3} s, so the run's history can't be found.`
    );
  return result.status === 0 ? result.stdout.trim() : "";
}
function nodrailDirectory(cwd, env = process.env) {
  let common = git(cwd, ["rev-parse", "--git-common-dir"]);
  return common ? join2(isAbsolute2(common) ? common : resolve2(cwd, common), "nodrail") : join2(env.HOME || homedir2(), ".nodrail");
}
function sessionsDirectory(cwd, env) {
  return env.NODRAIL_LEDGER ? join2(resolve2(cwd, env.NODRAIL_LEDGER), "sessions") : join2(nodrailDirectory(cwd, env), "sessions");
}
function repositoryName(remote) {
  let text = remote.trim();
  if (/^[a-z]:[\\/]/i.test(text)) return null;
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
    let scp = /^(?:[^@/]+@)?([^/:]+):(?!\/)(.+)$/.exec(text);
    if (!scp) return null;
    text = `ssh://${scp[1]}/${scp[2]}`;
  }
  if (!URL.canParse(text)) return null;
  let { hostname, pathname } = new URL(text), path = pathname.split("/").filter(Boolean).join("/").replace(/\.git$/, "");
  return !hostname || !path ? null : `${hostname.toLowerCase()}/${path}`;
}
function isDefaultBranch(cwd, branch) {
  let head = git(cwd, [
    "symbolic-ref",
    "--quiet",
    "refs/remotes/origin/HEAD"
  ]);
  return head ? head === `refs/remotes/origin/${branch}` : branch === "main" || branch === "master";
}
function computeKey(cwd, sessionId) {
  let session = sessionId ? `session:${sessionId}` : null, branch = git(cwd, ["branch", "--show-current"]);
  if (!branch || isDefaultBranch(cwd, branch)) return session;
  let repo = repositoryName(git(cwd, ["remote", "get-url", "origin"])) ?? basename2(git(cwd, ["rev-parse", "--show-toplevel"]));
  return repo ? `${repo}/${branch}` : branch;
}
function pinned(file, key, write) {
  try {
    let kept = readFileSync(file, "utf8").trim();
    if (kept) return kept.slice(0, MAX_KEY);
  } catch {
  }
  let computed = key()?.slice(0, MAX_KEY) ?? null;
  if (!computed || !write) return computed;
  try {
    return writeFileSync(file, computed, { flag: "wx" }), computed;
  } catch {
    try {
      return readFileSync(file, "utf8").trim().slice(0, MAX_KEY) || computed;
    } catch {
      return computed;
    }
  }
}
function runKey(cwd, sessionId, env = process.env, { pin = !0 } = {}) {
  let named = env.NODRAIL_RUN?.trim();
  if (named) return named.slice(0, MAX_KEY);
  if (!sessionId) return computeKey(cwd, null)?.slice(0, MAX_KEY) ?? null;
  let directory = sessionsDirectory(cwd, env);
  try {
    pin && mkdirSync(directory, { recursive: !0 });
  } catch {
  }
  let name = createHash2("sha256").update(sessionId).digest("hex");
  return pinned(
    join2(directory, name.slice(0, 32)),
    () => computeKey(cwd, sessionId),
    pin
  );
}

// src/applied-hook.ts
import { createHash as createHash3, randomUUID } from "node:crypto";
import {
  lstatSync as lstatSync2,
  mkdirSync as mkdirSync2,
  readFileSync as readFileSync2,
  realpathSync as realpathSync2,
  renameSync,
  rmSync,
  writeFileSync as writeFileSync2
} from "node:fs";
import { isAbsolute as isAbsolute3, join as join3, relative } from "node:path";
var settingsFile = ".claude/settings.json", inputs = [
  "nodrail.yaml",
  "nodrail.lock.yaml",
  ".nodrail/connect.json",
  ".nodrail/effective.yaml",
  ".nodrail/protected.txt",
  ".nodrail/connections.json",
  ".nodrail/telemetry.json",
  ".nodrail/evidence.json",
  ".nodrail/revisions.json"
], hash = (value) => createHash3("sha256").update(value).digest("hex");
function snapshot(root) {
  return inputs.map((file) => {
    try {
      return hash(readFileSync2(join3(root, file)));
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
      return null;
    }
  });
}
var folderOf = (home) => join3(home, ".nodrail", "applied-hooks"), recordOf = (home, root) => join3(folderOf(home), `${hash(realpathSync2(root))}.json`), nativeOwner = { getuid: process.getuid };
function privatePath(path, directory, owner, writable = 63) {
  let stat = lstatSync2(path, { throwIfNoEntry: !1 });
  return stat ? (directory ? stat.isDirectory() : stat.isFile()) && (owner.getuid === void 0 || stat.uid === owner.getuid() && (stat.mode & writable) === 0) : !1;
}
function sameFiles(recorded, now) {
  return !Array.isArray(recorded) || recorded.length > now.length ? !1 : JSON.stringify(recorded) === JSON.stringify(now.slice(0, recorded.length)) && now.slice(recorded.length).every((file) => file === null);
}
function writePrivateRecord(file, value) {
  let temporary = `${file}.${randomUUID()}.tmp`;
  try {
    writeFileSync2(temporary, value, { mode: 384, flag: "wx" }), renameSync(temporary, file);
  } finally {
    rmSync(temporary, { force: !0 });
  }
}
function readSettings(root, file) {
  return JSON.parse(readFileSync2(join3(root, file), "utf8"));
}
function localHooksAllowed(root) {
  try {
    let local = readSettings(root, ".claude/settings.local.json");
    return !local.disableAllHooks && !local.allowManagedHooksOnly;
  } catch (error) {
    return error.code === "ENOENT";
  }
}
function appliedHook(home, root, cwd, owner) {
  try {
    let location = relative(realpathSync2(root), realpathSync2(cwd));
    if (isAbsolute3(location) || location.split(/[\\/]/)[0] === "..")
      return null;
    let file = recordOf(home, root);
    if (!privatePath(join3(home, ".nodrail"), !0, owner, 18) || !privatePath(folderOf(home), !0, owner) || !privatePath(file, !1, owner))
      return null;
    let record = JSON.parse(readFileSync2(file, "utf8")), settings = readSettings(root, settingsFile);
    return !!record.requiredHooks.PreToolUse && !settings.disableAllHooks && !settings.allowManagedHooksOnly && localHooksAllowed(root) && Object.entries(record.requiredHooks).every(
      ([event, group]) => settings.hooks?.[event]?.some(
        (actual) => JSON.stringify(actual) === JSON.stringify(group)
      )
    ) && sameFiles(record.files, snapshot(root)) && typeof record.generation == "string" ? record.generation : null;
  } catch {
    return null;
  }
}
function deferToAppliedHook(home, root, cwd, session) {
  let owner = session.owner ?? nativeOwner, installed = appliedHook(home, root, cwd, owner);
  if (!installed) return !1;
  let sessionFile = join3(
    folderOf(home),
    `session-${hash(JSON.stringify([realpathSync2(root), session.id]))}.json`
  );
  try {
    return session.starting ? (writePrivateRecord(sessionFile, installed), !0) : privatePath(sessionFile, !1, owner) && readFileSync2(sessionFile, "utf8") === installed;
  } catch {
    return !1;
  }
}

// src/hook-runs.ts
var HANDBACK_TOOL = "SubagentHandback";
function receiptText(message, agent) {
  let fenced = receiptBlock(message);
  return fenced !== null ? fenced : readHeaderBlock(message, headerNaming(agent))?.text ?? null;
}

// src/client/blocked-text.ts
var why = {
  gate: " A gate in your rules holds it until the steps it waits for, such as QA or review, have finished with an accepted verdict after the last change. Run those steps, then try again.",
  budget: " A budget in your rules for this run or step is used up.",
  no_rule: " No rule covers this call. If it should run, add a rule that allows it, then try again.",
  agent_paused: " This agent is paused in Nodrail.",
  guard: " A loop guard in your rules denies this call: the same call, with the same input, ran or failed too many times in a row. Change the approach or the input, then try again.",
  run_stopped: " This run is stopped in Nodrail: every call in it is denied until a person resumes it in the console."
}, fixed = {
  NOT_CONFIGURED: "Nodrail: not configured, so this action is blocked. Pair NODRAIL_URL with NODRAIL_CREDENTIAL, or save the Cloud credential to ~/.nodrail/credential.",
  INSECURE_URL: "Nodrail: its address must use https (plain http only for this machine), so the credential isn't sent and this action is blocked.",
  UNAUTHENTICATED: "Nodrail: the credential was refused, so this action is blocked.",
  QUOTA_EXCEEDED: "Nodrail: this workspace has used its agent actions for the month, so this action is blocked.",
  RATE_LIMITED: "Nodrail: too many calls in a short time, so this action is blocked. Try again in a minute.",
  CONTRACT_REFUSED: "Nodrail: this call doesn't follow its declared contract, so it is blocked."
};
function blockedText(decision) {
  if (decision.code === "CONTRACT_REFUSED" && decision.reason)
    return decision.reason;
  if (decision.code === "NOT_CONFIGURED" && decision.reason)
    return `Nodrail: ${decision.reason}`;
  let constant = fixed[decision.code];
  if (constant) return constant;
  let reference = decision.reference ? ` Request ${decision.reference}.` : "", because = (decision.reason && why[decision.reason]) ?? "";
  switch (decision.code) {
    case "DENIED":
      return `Nodrail: this action is denied.${reference}${because}`;
    case "EXPIRED":
      return `Nodrail: the request expired before it was used.${reference} Try again.`;
    case "INVALIDATED":
      return `Nodrail: the request was closed because something changed.${reference} Try again to ask for a new decision.`;
    default:
      return `Nodrail: could not confirm this action is allowed (${decision.code}), so it is denied.${reference}${because}`;
  }
}

// src/client/connection.ts
import { readFileSync as readFileSync3 } from "node:fs";
import { homedir as homedir3 } from "node:os";
import { join as join4 } from "node:path";
var DEFAULT_URL = "https://app.nodrail.com", pairError = "Pair NODRAIL_URL with NODRAIL_CREDENTIAL, or CLAUDE_PLUGIN_OPTION_URL with CLAUDE_PLUGIN_OPTION_CREDENTIAL. Remove conflicting settings. Use https, or http on localhost.", unpaired = {
  url: DEFAULT_URL,
  credential: null,
  error: pairError
};
function savedConnection(env) {
  let home = env.NODRAIL_HOME ?? join4(homedir3(), ".nodrail"), credential;
  try {
    credential = readFileSync3(join4(home, "credential"), "utf8").trim();
  } catch {
    return { url: DEFAULT_URL, credential: null };
  }
  if (!credential) return { url: DEFAULT_URL, credential: null };
  try {
    return { url: canonicalOrigin(readFileSync3(join4(home, "url"), "utf8").trim()), credential };
  } catch (error) {
    return error.code === "ENOENT" ? { url: DEFAULT_URL, credential } : unpaired;
  }
}
function resolveConnection(env) {
  let pairs = [
    [env.NODRAIL_URL, env.NODRAIL_CREDENTIAL],
    [env.CLAUDE_PLUGIN_OPTION_URL, env.CLAUDE_PLUGIN_OPTION_CREDENTIAL]
  ].filter(([url, credential]) => url || credential);
  if (!pairs.length) return savedConnection(env);
  try {
    let [first, second] = pairs.map(([url, credential]) => {
      if (!url || !credential) throw new Error(pairError);
      return { url: canonicalOrigin(url), credential };
    });
    if (!second || first.url === second.url && first.credential === second.credential)
      return first;
  } catch {
    return unpaired;
  }
  return unpaired;
}

// src/client/setup.ts
var localReadTools = ["Read", "Glob", "Grep"], localReadMatcher = `^(${localReadTools.join("|")})$`;
var codexGovernedTools = `^(Bash|apply_patch|mcp__.*)$|^${CODEX_NAMESPACE}(spawn_agent|send_input|send_message|followup_task|resume_agent)$`;

// src/revision.ts
import { spawn, spawnSync as spawnSync2 } from "node:child_process";
import { createHash as createHash4 } from "node:crypto";
import { lstatSync as lstatSync3, readlinkSync as readlinkSync2 } from "node:fs";
import { join as join5 } from "node:path";

// src/git-config.ts
var PROBE = "nodrail.probe", NOTHING = "/dev/null", DIFF_FLAGS = [
  "--no-ext-diff",
  "--no-textconv",
  "--no-color",
  "--ignore-submodules=none"
];
function gitEnvironment(env = process.env, emptied = []) {
  let kept = Object.entries(env).filter(
    (entry) => entry[1] !== void 0 && !entry[0].toUpperCase().startsWith("GIT_")
  ), hardened = {
    ...Object.fromEntries(kept),
    GIT_NO_REPLACE_OBJECTS: "1",
    GIT_TERMINAL_PROMPT: "0",
    GIT_OPTIONAL_LOCKS: "0"
  }, set = [
    [PROBE, "1"],
    ...emptied.flatMap(
      (name) => ["clean", "smudge", "process", "required"].map((key) => [
        `filter.${name}.${key}`,
        key === "required" ? "false" : ""
      ])
    )
  ];
  return set.forEach(([key, value], index) => {
    hardened[`GIT_CONFIG_KEY_${index}`] = key, hardened[`GIT_CONFIG_VALUE_${index}`] = value;
  }), hardened.GIT_CONFIG_COUNT = String(set.length), hardened;
}
var HARDENED_ARGS = [
  "-c",
  "core.fsmonitor=false",
  "-c",
  `core.hooksPath=${NOTHING}`,
  "-c",
  "core.untrackedCache=false"
], UNTRUSTED = /* @__PURE__ */ new Set(["local", "worktree"]), PROBLEMS = {
  repository: "this folder isn't in a git work tree with a commit git trusts (check safe.directory)",
  config: "git couldn't list its config here; Nodrail needs git 2.31 or later",
  include: "the repository's own git config includes other files; move the include to your global git config",
  index: "git couldn't read the index",
  diff: "git couldn't diff the work tree against HEAD, or the changes are over 32 MB; commit some of them",
  untracked: "there are more than 2000 untracked files, or one with a newline in its name; ignore, commit or rename them",
  hashing: "git couldn't read the untracked or hidden files",
  time: "git took more than its time to read the work tree"
}, GIT_LFS_FILTERS = [
  {
    clean: "git-lfs clean -- %f",
    smudge: "git-lfs smudge -- %f",
    process: "git-lfs filter-process",
    required: "true"
  },
  {
    clean: "git-lfs clean -- %f",
    smudge: "git-lfs smudge --skip -- %f",
    process: "git-lfs filter-process --skip",
    required: "true"
  }
], filterProblem = (name) => `tracked files use the git filter driver "${name}", and Nodrail trusts only the standard Git LFS filter as \`git lfs install\` writes it; remove the driver or restore Git LFS's`;
function repositoryConfig(listed) {
  let items = listed.toString().split("\0"), defined = /* @__PURE__ */ new Map(), problem = null, probed = !1;
  for (let at = 0; at + 1 < items.length; at += 2) {
    let item = items[at + 1], newline = item.indexOf(`
`), key = newline < 0 ? item : item.slice(0, newline), value = newline < 0 ? "" : item.slice(newline + 1);
    UNTRUSTED.has(items[at]) && /^include(?:if\..*)?\.path$/i.test(key) && (problem ??= PROBLEMS.include), probed ||= items[at] === "command" && key === PROBE;
    let filter = /^filter\.(.+)\.([^.]+)$/i.exec(key);
    if (!filter) continue;
    let keys = defined.get(filter[1]) ?? /* @__PURE__ */ new Map();
    defined.set(filter[1], keys.set(filter[2].toLowerCase(), value));
  }
  let filters = [], drivers = [];
  for (let [name, keys] of defined)
    (keys.size === 4 && GIT_LFS_FILTERS.some(
      (lfs) => Object.entries(lfs).every(([key, value]) => keys.get(key) === value)
    ) ? drivers : filters).push(name);
  return { filters, drivers, problem: probed ? problem : PROBLEMS.config };
}

// src/revision.ts
var TOTAL_MS = 5e3, MAX_OUTPUT = 32 * 1024 * 1024, MAX_UNTRACKED = 2e3;
function hiddenEntries(listed) {
  return /(?:^|\0)(?:[a-z]|S) /.test(listed.toString());
}
var unknown = (problem) => ({
  digest: null,
  problem,
  root: null,
  head: null,
  filters: [],
  drivers: [],
  hidden: { changed: [], removed: [] }
}), lines = (output) => output.toString("utf8").trim().split(`
`).filter(Boolean), entries = (output) => output.toString("utf8").split("\0").filter(Boolean);
function* usedFilter(root, filters) {
  if (!filters.length) return null;
  let tracked = yield {
    cwd: root,
    args: [...HARDENED_ARGS, "ls-files", "-z"],
    filters
  };
  if (!tracked) return;
  if (!tracked.length) return null;
  let attributes = yield {
    cwd: root,
    args: [...HARDENED_ARGS, "check-attr", "--stdin", "-z", "filter"],
    filters,
    input: tracked.toString("utf8")
  };
  if (!attributes) return;
  let answer2 = entries(attributes);
  for (let at = 2; at < answer2.length; at += 3)
    if (filters.includes(answer2[at])) return answer2[at];
  return null;
}
function* hiddenPart(root, ask) {
  let hidden = { changed: [], removed: [] }, flags = yield ask(["ls-files", "-v", "-z"]);
  if (!flags) return null;
  if (!hiddenEntries(flags)) return { part: "", hidden };
  let staged = yield ask(["ls-files", "-s", "-v", "-z"]);
  if (!staged) return null;
  let { marks, files } = flagged(root, staged, hidden);
  if (files.some(({ path }) => path.includes(`
`))) return null;
  if (files.length) {
    let hashed = yield ask(
      ["hash-object", "--stdin-paths"],
      `${files.map(({ path }) => path).join(`
`)}
`
    );
    if (!hashed) return null;
    let oids = lines(hashed);
    files.forEach(({ path, oid }, index) => {
      oids[index] !== oid && (hidden.changed.push(path), marks.push(`${path}\0${oids[index]}`));
    });
  }
  return { part: marks.length ? `hidden\0${marks.join("\0")}` : "", hidden };
}
function flagged(root, staged, hidden) {
  let marks = [], files = [];
  for (let entry of entries(staged)) {
    let [tag = "", mode = "", oid = ""] = entry.split(" ", 3), path = entry.slice(entry.indexOf("	") + 1);
    if (!/^(?:[a-z]|S)$/.test(tag)) continue;
    let stat;
    try {
      stat = lstatSync3(join5(root, path));
    } catch {
      tag !== "s" && tag !== "S" && (hidden.removed.push(path), marks.push(`${path}\0removed`));
      continue;
    }
    stat.isFile() && mode !== "120000" ? files.push({ path, oid }) : (hidden.changed.push(path), marks.push(
      `${path}\0${stat.isSymbolicLink() ? `link ${readlinkSync2(join5(root, path))}` : "other"}`
    ));
  }
  return { marks, files };
}
function* untracked(ask) {
  let others = yield ask([
    "ls-files",
    "--others",
    "--exclude-standard",
    "-z"
  ]);
  if (!others) return PROBLEMS.index;
  let names = entries(others);
  if (names.length > MAX_UNTRACKED || names.some((name) => name.includes(`
`)))
    return PROBLEMS.untracked;
  if (!names.length) return [others];
  let contents = yield ask(
    ["hash-object", "--stdin-paths", "--no-filters"],
    `${names.join(`
`)}
`
  );
  return contents ? [others, contents] : PROBLEMS.hashing;
}
function* reading(cwd) {
  let text = (yield {
    cwd,
    args: [
      ...HARDENED_ARGS,
      "rev-parse",
      "--show-toplevel",
      "--verify",
      "-q",
      "HEAD"
    ]
  })?.toString("utf8").replace(/\r?\n$/, "") ?? "", cut = text.lastIndexOf(`
`), root = text.slice(0, Math.max(cut, 0)), head = text.slice(cut + 1);
  if (cut < 0 || !root) return unknown(PROBLEMS.repository);
  let config = yield {
    cwd: root,
    args: ["config", "--list", "-z", "--show-scope"]
  };
  if (!config) return unknown(PROBLEMS.config);
  let { filters, drivers, problem } = repositoryConfig(config);
  if (problem) return unknown(problem);
  let ask = (args, input) => ({
    cwd: root,
    args: [...HARDENED_ARGS, ...args],
    input,
    filters
  }), used = yield* usedFilter(root, filters);
  if (used === void 0) return unknown(PROBLEMS.index);
  if (used) return unknown(filterProblem(used));
  let hidden = yield* hiddenPart(root, ask);
  if (!hidden) return unknown(PROBLEMS.hashing);
  let diff = yield ask(["diff", "HEAD", "--binary", ...DIFF_FLAGS]);
  if (!diff) return unknown(PROBLEMS.diff);
  let others = yield* untracked(ask);
  if (typeof others == "string") return unknown(others);
  let parts = [Buffer.from(`${head}
`), diff, ...others];
  return hidden.part && parts.push(Buffer.from(hidden.part, "utf8")), {
    digest: digestOf(parts),
    problem: null,
    root,
    head,
    filters,
    drivers,
    hidden: hidden.hidden
  };
}
function readWorkRevision(cwd, options = {}) {
  let deadline = Date.now() + (options.budgetMs ?? TOTAL_MS), steps = reading(cwd), next = steps.next();
  for (; !next.done; ) {
    let { cwd: at, args, input, filters } = next.value, left = deadline - Date.now();
    if (left <= 0) return unknown(PROBLEMS.time);
    let result = spawnSync2("git", args, {
      cwd: at,
      env: gitEnvironment(process.env, filters),
      encoding: "buffer",
      timeout: left,
      maxBuffer: MAX_OUTPUT,
      windowsHide: !0,
      // A Buffer: Node encodes string input with `encoding`, and "buffer"
      // isn't one, so a string here would make every untracked file unknown.
      ...input === void 0 ? {} : { input: Buffer.from(input, "utf8") }
    }), output = result.error || result.status !== 0 ? null : result.stdout;
    if (output === null && Date.now() >= deadline)
      return unknown(PROBLEMS.time);
    next = steps.next(output);
  }
  return next.value;
}
var COPY_COMMANDS = {
  tree: ["ls-tree", "-r", "-z", "--full-tree", "HEAD"],
  changes: [
    "diff",
    "HEAD",
    "--name-status",
    "-z",
    "--no-renames",
    ...DIFF_FLAGS
  ],
  untracked: ["ls-files", "--others", "--exclude-standard", "-z"],
  filters: ["check-attr", "--stdin", "-z", "filter"],
  rawHashes: ["hash-object", "--no-filters", "--stdin-paths"],
  objects: ["cat-file", "--batch"]
};
function workRevision(cwd) {
  return readWorkRevision(cwd).digest;
}
function digestOf(parts) {
  let hash2 = createHash4("sha256");
  for (let part of parts) hash2.update(`${part.length}
`).update(part);
  return `sha256:${hash2.digest("hex")}`;
}

// src/client/subject.ts
var REVISION = /^sha256:[0-9a-f]{64}$/;
function readSubject(reader) {
  if (!reader) return null;
  try {
    let read = reader();
    return typeof read == "string" && REVISION.test(read) ? read : null;
  } catch {
    return null;
  }
}
var revisionAt = (cwd) => () => workRevision(cwd), MAX_MEASURED = 20, RESULT_PATH = /^result(?:\.[a-z][a-z0-9_]{0,62}){1,6}$/;
function checkMeasured(measured) {
  if (measured.length > MAX_MEASURED) return null;
  let seen = /* @__PURE__ */ new Set(), checked = [];
  for (let item of measured) {
    if (typeof item != "object" || item === null) return null;
    let { path, value } = item;
    if (typeof path != "string" || !RESULT_PATH.test(path) || seen.has(path) || typeof value != "number" || !Number.isSafeInteger(value) || value < 0)
      return null;
    seen.add(path), checked.push({ path, value });
  }
  return checked;
}

// src/client/hook-contracts.ts
import {
  existsSync,
  mkdirSync as mkdirSync3,
  readFileSync as readFileSync4,
  rmSync as rmSync2,
  writeFileSync as writeFileSync3
} from "node:fs";
import { dirname as dirname2, join as join6, resolve as resolve3 } from "node:path";

// src/client/fixed-receipt.ts
var WORD = /^[a-z0-9][a-z0-9_-]{0,31}$/, SPECIAL = /^[\s&*!|>%@`{[\]"',#?:-]|: | #|\\|^(?:true|false|null|~)$/i, NUMBERISH = /^[-+.]?\d|^\.(?:inf|nan)$/i, AMOUNT = /^\d+(?:\.\d+)?$/;
function scalar(text) {
  let value = text.trim(), quoted = /^(["'])([^"'\\]*)\1$/.exec(value);
  return quoted ? { text: quoted[2], quoted: !0 } : SPECIAL.test(value) ? null : { text: value, quoted: !1 };
}
var word = (text) => {
  let found = text.trim().toLowerCase().replace(/\s+/g, "_");
  return WORD.test(found) ? found : null;
};
function finding(text) {
  let item = scalar(text);
  if (item)
    return !item.quoted && NUMBERISH.test(item.text) ? null : word(item.text);
}
function findingsOf(inline, items) {
  let listed = /^\[([^[\]{}]*)\]$/.exec(inline.trim());
  if (inline.trim() && !listed) return null;
  let inside = listed?.[1] ?? "", raw = listed ? inside.trim() ? inside.split(",") : [] : items;
  if (raw.length > MAX_FINDINGS) return null;
  let kept = [];
  for (let item of raw) {
    if (!item.trim()) return null;
    let found = finding(item);
    if (found === void 0) return null;
    found && kept.push(found);
  }
  return kept;
}
function readKey(read, key, value, items) {
  let holds = Object.hasOwn(DEFAULT_RECEIPT, key) ? DEFAULT_RECEIPT[key].holds : null;
  if (holds === "words") {
    let found = findingsOf(value, items);
    return found ? (read.findings = found, !0) : !1;
  }
  if (items.length) return !1;
  if (holds === "amount")
    return AMOUNT.test(value.trim()) ? (read.usage[key] = Number(value.trim()), !0) : !1;
  let plain = scalar(value);
  return !plain || !value.trim() && holds === "word" ? !1 : (holds === "word" && (read.verdict = !plain.quoted && NUMBERISH.test(plain.text) ? null : word(plain.text)), !0);
}
function readFixedReceipt(message) {
  let body = readReceiptBlock(message)?.body, read = { verdict: null, findings: [], usage: {} };
  if (body === void 0) return read;
  let lines2 = body.split(`
`), seen = /* @__PURE__ */ new Set();
  for (let index = 0; index < lines2.length; index += 1) {
    let line = lines2[index];
    if (!line.trim()) continue;
    let pair = /^([a-z][a-z0-9_]*):(?: (.*)|)$/.exec(line);
    if (!pair || seen.has(pair[1])) return null;
    seen.add(pair[1]);
    let items = [];
    for (; /^\s+-\s/.test(lines2[index + 1] ?? ""); )
      items.push(lines2[index + 1].replace(/^\s+-\s+/, "")), index += 1;
    if (!readKey(read, pair[1], pair[2] ?? "", items)) return null;
  }
  return read;
}

// src/client/hook-contracts.ts
var CONTRACTS_FILE = ".nodrail/contracts.json", MAX_BYTES = 1024 * 1024, MAX_DEPTH2 = 32, loadChecker = () => import(import.meta.url.endsWith(".ts") ? "./contract-fields.ts" : "./nodrail-hook-contracts.mjs"), findContractsFile = (cwd, env) => findProjectFile(cwd, env, CONTRACTS_FILE);
function findProjectFile(cwd, env, name) {
  let project = env.CLAUDE_PROJECT_DIR?.trim();
  if (project) {
    let file = join6(resolve3(project), name);
    return existsSync(file) ? file : null;
  }
  let folder = resolve3(cwd);
  for (let depth = 0; depth < MAX_DEPTH2; depth += 1) {
    let file = join6(folder, name);
    if (existsSync(file)) return file;
    let parent = dirname2(folder);
    if (parent === folder) return null;
    folder = parent;
  }
  return null;
}
var isRecord = (value) => typeof value == "object" && value !== null && !Array.isArray(value);
function readContracts(file) {
  let raw;
  try {
    let text = readFileSync4(file, "utf8");
    if (Buffer.byteLength(text) > MAX_BYTES) return "it is too large";
    raw = JSON.parse(text);
  } catch (error) {
    return error.message;
  }
  if (!isRecord(raw) || raw.version !== 1) return "it isn't version 1";
  let { briefs, inputs: inputs2, receipts } = raw;
  return briefs !== void 0 && !isRecord(briefs) || inputs2 !== void 0 && !isRecord(inputs2) || receipts !== void 0 && !isRecord(receipts) ? "its briefs, inputs or receipts aren't objects" : {
    ...briefs ? { briefs } : {},
    ...inputs2 ? { inputs: inputs2 } : {},
    ...receipts ? { receipts } : {}
  };
}
function covers(contracts, action) {
  return (action.tool === "claude-code" || action.tool === "codex") && action.operation === "agent" && action.resource.kind === "agent" && Object.hasOwn(contracts.briefs ?? {}, action.resource.id) ? !0 : Object.hasOwn(
    contracts.inputs ?? {},
    `${action.tool}.${action.operation}`
  );
}
var refused = (why2) => ({
  refusal: `Nodrail: ${why2}, so this action is blocked.`
});
async function hookContractFields(action, input, where, load = loadChecker) {
  let file = findContractsFile(where.cwd, where.env);
  if (!file) return { action };
  let contracts = readContracts(file);
  if (typeof contracts == "string")
    return refused(
      `${CONTRACTS_FILE} can't be read (${contracts}); run nodrail apply`
    );
  if (!covers(contracts, action)) return { action };
  let checker;
  try {
    checker = await load();
  } catch {
    return refused(
      "this call has a declared contract and the hook couldn't load its checker"
    );
  }
  return checker.withContractFields(action, input, contracts);
}
var UNREAD = { verdict: null, findings: [], usage: {} }, cacheFile = (where, key, name) => join6(
  nodrailDirectory(where.cwd, where.env),
  "receipt-contracts",
  key,
  `${name}.json`
);
function cached(where, key, name) {
  try {
    return JSON.parse(readFileSync4(cacheFile(where, key, name), "utf8"));
  } catch {
    return;
  }
}
function keep(where, key, name, contract) {
  try {
    let file = cacheFile(where, key, name);
    if (!contract) return rmSync2(file, { force: !0 });
    mkdirSync3(dirname2(file), { recursive: !0 }), writeFileSync3(file, JSON.stringify(contract));
  } catch {
  }
}
async function contractOf(where, name, contracts, sources) {
  let key = sources.cache ?? "default";
  if (!sources.fresh) {
    if (Object.hasOwn(contracts?.receipts ?? {}, name))
      return { raw: contracts.receipts[name], note: null, source: "file" };
    let copy = cached(where, key, name);
    if (copy !== void 0 || !sources.current)
      return { raw: copy, note: null, source: copy ? "copy" : null };
  }
  if (!sources.current) return { raw: void 0, note: null, source: null };
  try {
    let { contract } = await sources.current();
    return keep(where, key, name, contract), { raw: contract, note: null, source: "cloud" };
  } catch {
    return {
      raw: void 0,
      note: `Nodrail: can't get ${name}'s receipt contract. Run nodrail apply.`,
      source: null
    };
  }
}
function withoutChecker(message, name, raw, note) {
  let fixed2 = raw ? null : readFixedReceipt(message);
  return fixed2 ? { receipt: fixed2, note } : { receipt: UNREAD, note: `Nodrail: can't read ${name}'s receipt.` };
}
async function hookReceipt(message, agent, where, sources = {}) {
  let file = findContractsFile(where.cwd, where.env), read = file && readContracts(file), contracts = typeof read == "object" ? read : null, name = agentName(agent), { raw, note, source } = await contractOf(
    where,
    name,
    contracts,
    sources
  );
  if (!raw && receiptText(message, agent) === null)
    return { receipt: null, note };
  let chunk = await (sources.load ?? loadChecker)().catch(() => null);
  if (!chunk) return withoutChecker(message, name, raw, note);
  let contract = raw ? chunk.contractFrom(raw) ?? void 0 : void 0;
  return raw && !contract && sources.current && !sources.fresh ? hookReceipt(message, agent, where, { ...sources, fresh: !0 }) : { receipt: chunk.receiptFor(message, contract, agent), note, source };
}

// src/client/receipt-answers.ts
function staleNote(answer2, agent) {
  return answer2?.receipt?.stale === !0 ? `Nodrail: ${agent}'s receipt contract is out of date. Run nodrail apply.` : null;
}
function refusedReceipt(answer2) {
  if (typeof answer2 != "object" || answer2 === null) return null;
  let { receipt } = answer2;
  if (typeof receipt != "object" || receipt === null) return null;
  let { state, reason, stale: stale2 } = receipt;
  return stale2 === !0 || state !== "invalid" && state !== "missing" ? null : typeof reason == "string" && reason ? reason.slice(0, 500) : state;
}
function withNote(result, note) {
  if (!note) return result;
  let output = {};
  try {
    output = result.stdout.trim() ? JSON.parse(result.stdout) : {};
  } catch {
    return result;
  }
  return {
    ...result,
    stdout: `${JSON.stringify({ ...output, systemMessage: note })}
`
  };
}

// src/client/receipt-step.ts
var stale = (answer2) => answer2?.receipt?.stale === !0;
async function finishStep(client, body, message, where) {
  let { agent } = body.step, sources = {
    current: () => client.receiptContract(agent),
    cache: where.cache
  }, send = async (receipt) => {
    try {
      return await client.step({ ...body, ...receipt ? { receipt } : {} });
    } catch {
      return null;
    }
  }, read = await hookReceipt(message, agent, where, sources), answer2 = await send(read.receipt);
  if (!stale(answer2)) return { answer: answer2, note: read.note };
  let fromFile = read.source === "file";
  return read = await hookReceipt(message, agent, where, { ...sources, fresh: !0 }), read.note || (answer2 = await send(read.receipt)), {
    answer: answer2,
    note: read.note ?? (fromFile ? `Nodrail: .nodrail/contracts.json is out of date for ${agent}. Run nodrail apply.` : staleNote(answer2, agent))
  };
}

// src/client/errors.ts
var Blocked = class extends Error {
  constructor(code, reference = null, reason = null, status = null) {
    super(code);
    this.code = code;
    this.reference = reference;
    this.reason = reason;
    this.status = status;
  }
  code;
  reference;
  reason;
  status;
}, transient = (error) => error instanceof Blocked && (error.code === "UNAVAILABLE" || error.code === "RATE_LIMITED" || error.status !== null && error.status >= 500), alreadyIn = (error) => error instanceof Blocked && (error.status === 409 || error.code === "IDEMPOTENCY_CONFLICT"), REPORT_RETRY_MS = [200, 800], defaultSleep = (ms) => new Promise((resolve5) => setTimeout(resolve5, ms));

// src/client/authorize.ts
function assertSameCall(status, descriptor) {
  let digest = descriptorDigest(status.installation_id, descriptor);
  if (status.descriptor_digest !== digest || status.action_digest !== actionDigest(status.action_id, digest))
    throw new Blocked("DIGEST_MISMATCH", status.reference);
}
async function resolve4(client, descriptor, key, { run, subject, agent }) {
  if (!isPlainJson(descriptor.params)) throw new Blocked("INVALID_ACTION");
  let read = () => run && subject !== void 0 ? readSubject(subject) : void 0, status = await client.submit(descriptor, key, run, {
    subject: read(),
    agent
  });
  if ((status.code !== "DENIED" || status.reason !== "agent_paused") && assertSameCall(status, descriptor), status.code !== "READY")
    throw new Blocked(status.code, status.reference, status.reason);
  let permit = await client.permit(status, read());
  return {
    allowed: !0,
    actionId: permit.action_id,
    permitId: permit.permit_id
  };
}
async function authorize(client, descriptor, key, options = {}) {
  try {
    return await resolve4(client, descriptor, key, options);
  } catch (error) {
    return error instanceof Blocked ? {
      allowed: !1,
      code: error.code,
      reason: error.reason,
      reference: error.reference
    } : { allowed: !1, code: "CLIENT_ERROR", reason: null, reference: null };
  }
}

// src/client/client.ts
import { randomBytes } from "node:crypto";
var isRecord2 = (value) => typeof value == "object" && value !== null && !Array.isArray(value), stringFields = (value, names) => names.every((name) => typeof value[name] == "string");
function asStatus(body) {
  if (!isRecord2(body) || !stringFields(body, [
    "code",
    "action_id",
    "installation_id",
    "descriptor_digest",
    "action_digest",
    "reference"
  ]))
    throw new Blocked("INVALID_RESPONSE");
  return body;
}
function isSafeUrl(url) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return !1;
  }
  if (parsed.protocol === "https:") return !0;
  if (parsed.protocol !== "http:") return !1;
  let host = parsed.hostname.replace(/^\[|\]$/g, "");
  return host === "localhost" || host.endsWith(".localhost") || host === "::1" || /^127(?:\.\d{1,3}){3}$/.test(host);
}
var subjectOf = (subject) => subject === void 0 ? {} : { subject: subject ?? null }, NodrailClient = class {
  constructor(options) {
    this.options = options;
    this.base = `${options.url.replace(/\/$/, "")}/api/v1/runtime`, this.timeoutMs = options.timeoutMs ?? 1e4, this.send = options.fetch ?? fetch, this.secure = isSafeUrl(options.url);
  }
  options;
  base;
  timeoutMs;
  send;
  secure;
  async response(path, init = {}) {
    if (!this.secure) throw new Blocked("INSECURE_URL");
    try {
      return await this.send(`${this.base}${path}`, {
        method: init.body ? "POST" : "GET",
        headers: {
          authorization: `Bearer ${this.options.credential}`,
          ...init.body ? { "content-type": "application/json" } : {},
          ...init.headers
        },
        body: init.body ? JSON.stringify(init.body) : void 0,
        signal: AbortSignal.timeout(init.timeoutMs ?? this.timeoutMs),
        redirect: "error"
      });
    } catch {
      throw new Blocked("UNAVAILABLE");
    }
  }
  async request(path, init) {
    return this.responseBody(await this.response(path, init));
  }
  async responseBody(response) {
    let body = await response.json().catch(() => null);
    if (response.ok) return body;
    let error = isRecord2(body) && isRecord2(body.error) ? body.error.code : null;
    throw new Blocked(
      typeof error == "string" ? error : "UNAVAILABLE",
      null,
      null,
      response.status
    );
  }
  heartbeat() {
    return this.request("/heartbeat", {
      body: { adapter_version: this.options.adapterVersion }
    });
  }
  /**
   * The receipt contract the live policy reads `agent`'s receipts with:
   * `{ contract }`, null when it has none. The Cloud hook checks a receipt
   * with it when the project has no current copy.
   */
  receiptContract(agent) {
    return this.request(`/receipt-contract?agent=${encodeURIComponent(agent)}`);
  }
  /**
   * The live policy of this credential's environment (`policy:read`): its
   * revision, the project and lock it came from, and the file it was
   * published from with its SHA-256, null when it was made on screen. A
   * host compares the digest with its own lock's.
   */
  async policy() {
    return await this.request("/policy");
  }
  /** Read the live policy conditionally using an ETag from a previous response. */
  async policyIfChanged(etag) {
    let response = await this.response("/policy", {
      headers: etag ? { "if-none-match": etag } : {}
    });
    return response.status === 304 && etag ? { changed: !1, etag } : {
      changed: !0,
      etag: response.headers.get("etag"),
      policy: await this.responseBody(response)
    };
  }
  /**
   * The run is context for the decision; it is not part of the digest. With
   * a run, `subject` is the work revision it is at (null: unknown), which a
   * gate on the revision checks evidence against.
   */
  async submit(descriptor, idempotencyKey, run, context) {
    let { subject, agent } = typeof context == "object" && context !== null ? context : { subject: context, agent: void 0 };
    return asStatus(
      await this.request("/actions", {
        body: {
          ...descriptor,
          ...agent ? { agent } : {},
          ...run ? { run: { ...run, ...subjectOf(subject) } } : {},
          adapter_version: this.options.adapterVersion
        },
        headers: { "idempotency-key": idempotencyKey }
      })
    );
  }
  /**
   * Calls the hook decided on this host (`decisions:write`), for Nodrail to
   * record in their runs and Activity; it never decides them again. At most
   * 100 per call. Each answer, in order, is the row's id or why that item
   * wasn't recorded; a retry with the same keys answers the same rows.
   */
  async decisions(batch) {
    let body = await this.request("/decisions", {
      body: { decisions: batch }
    });
    if (!isRecord2(body) || !Array.isArray(body.results))
      throw new Blocked("INVALID_RESPONSE");
    return body.results;
  }
  /** A step of a run starting or finishing. Grants nothing by itself. */
  step(event) {
    return this.request("/steps", { body: event });
  }
  async findByKey(idempotencyKey) {
    return asStatus(
      await this.request(
        `/actions?idempotency_key=${encodeURIComponent(idempotencyKey)}`
      )
    );
  }
  /**
   * Verifies the answer is fresh and exactly for this call before trusting
   * it. `subject`: the work revision at permit time (null: unknown), sent
   * again because the work may have changed since the call was submitted.
   */
  async permit(action, subject) {
    let nonce = randomBytes(24).toString("hex"), startedAt = Date.now(), body = await this.request(`/actions/${action.action_id}/permit`, {
      body: {
        action_digest: action.action_digest,
        nonce,
        ...subjectOf(subject)
      }
    });
    if (!isRecord2(body) || body.code !== "ALLOW")
      throw new Blocked(
        isRecord2(body) && typeof body.code == "string" ? body.code : "INVALID_RESPONSE",
        action.reference,
        isRecord2(body) && typeof body.reason == "string" ? body.reason : null
      );
    if (!stringFields(body, ["permit_id", "issued_at", "expires_at"]) || body.action_id !== action.action_id || body.action_digest !== action.action_digest || body.installation_id !== action.installation_id || body.claim_nonce !== nonce)
      throw new Blocked("PERMIT_MISMATCH", action.reference);
    let lifetime = Date.parse(body.expires_at) - Date.parse(body.issued_at);
    if (!(lifetime > 0) || lifetime > 6e4 || Date.now() - startedAt >= lifetime)
      throw new Blocked("PERMIT_STALE", action.reference);
    return body;
  }
  /**
   * What happened to an action. `key` makes it idempotent: a transient
   * failure is sent again with the same key a bounded number of times, and
   * a key the server already has means the report is in. `measured`: the
   * amounts the result measured, for budgets that sum them; refused whole
   * when any is unusable (see checkMeasured).
   */
  async report(actionId, report, options = {}) {
    let measured = report.measured === void 0 ? void 0 : checkMeasured(report.measured);
    if (measured === null)
      throw new TypeError(
        "Nodrail: measured takes result. paths with whole, non-negative amounts, each path once."
      );
    let body = {
      report_key: report.key,
      outcome: report.outcome,
      ...report.agent ? { agent: report.agent } : {},
      ...report.permitId ? { permit_id: report.permitId } : {},
      ...report.details ? { details: report.details } : {},
      ...measured?.length ? { measured } : {}
    }, sleep = options.sleep ?? defaultSleep;
    for (let attempt = 0; ; attempt += 1)
      try {
        return await this.request(`/actions/${actionId}/reports`, { body });
      } catch (error) {
        if (alreadyIn(error)) return { recorded: !0 };
        let pause = REPORT_RETRY_MS[attempt];
        if (!transient(error) || pause === void 0) throw error;
        await sleep(pause);
      }
  }
};

// src/client/hooks.ts
var HOOK_VERSION = PACKAGE_VERSION, HOOK_DEADLINE_MS = 25e3;
function clientFrom(env, deps) {
  let { url, credential } = resolveConnection(env);
  return credential ? new NodrailClient({
    url,
    credential,
    adapterVersion: `${deps.agent ?? "claude-code"}-hook/${HOOK_VERSION}`,
    fetch: deps.fetch
  }) : null;
}
function stepOf(event) {
  return resolveHookCaller(event, "unnamed").step;
}
function runOf(event, env) {
  let key = runKey(
    nonEmptyText(event.cwd) ?? process.cwd(),
    nonEmptyText(event.session_id),
    env
  );
  if (!key) return;
  let step = stepOf(event);
  return step ? { key, step } : { key };
}
var readTools = new Set(localReadTools);
function checkReadLocally(name, event) {
  let input = event.tool_input, action = typeof input == "object" && input !== null ? describeToolCall(name, input, nonEmptyText(event.cwd)) : null;
  return action ? reachesSecret(action.params) ? deny(
    "Nodrail: this reads a place where credentials live, so it is blocked."
  ) : { exitCode: 0, stdout: "", stderr: "" } : deny("Nodrail: this read could not be described, so it is blocked.");
}
var timedOut = {
  allowed: !1,
  code: "TIMED_OUT",
  reason: null,
  reference: null
};
async function within(work, ms) {
  let timer;
  try {
    return await Promise.race([
      work,
      new Promise((done) => {
        timer = setTimeout(() => done(null), ms);
      })
    ]);
  } finally {
    clearTimeout(timer);
  }
}
async function decideInTime(ask, deadlineMs) {
  return await within(ask, deadlineMs) ?? timedOut;
}
async function beforeTool(event, env, deps) {
  let toolName = nonEmptyText(event.tool_name);
  if (toolName && readTools.has(toolName))
    return checkReadLocally(toolName, event);
  let client = clientFrom(env, deps);
  if (!client)
    return deny(
      blockedText({
        allowed: !1,
        code: "NOT_CONFIGURED",
        reason: null,
        reference: null
      })
    );
  let name = nonEmptyText(event.tool_name), key = nonEmptyText(event.tool_use_id), input = event.tool_input;
  if (!name || !key || typeof input != "object" || input === null)
    return deny(
      "Nodrail: this call could not be identified, so it is blocked."
    );
  let descriptor = describeToolCall(
    name,
    input,
    nonEmptyText(event.cwd),
    deps.agent
  );
  if (!descriptor)
    return deny("Nodrail: this call could not be described, so it is blocked.");
  let run;
  try {
    run = runOf(event, env);
  } catch (error) {
    return deny(
      `Nodrail: ${error.message} So this action is blocked.`
    );
  }
  let fields = await hookContractFields(descriptor, input, {
    cwd: nonEmptyText(event.cwd) ?? process.cwd(),
    env
  });
  if ("refusal" in fields) return deny(fields.refusal);
  let decision = await decideInTime(
    authorize(client, fields.action, key, {
      run,
      agent: callerCandidate(event),
      // The work the agent's session is in, as the runtime reads it.
      subject: revisionAt(nonEmptyText(event.cwd) ?? process.cwd())
    }),
    deps.deadlineMs ?? HOOK_DEADLINE_MS
  );
  return decision.allowed ? allowQuietly : deny(blockedText(decision));
}
function toolFailed(event) {
  if (event.hook_event_name === "PostToolUseFailure") return !0;
  let response = event.tool_response;
  if (typeof response != "object" || response === null) return !1;
  let { exit_code: exitCode } = response;
  return typeof exitCode == "number" && exitCode !== 0;
}
async function afterTool(event, env, deps) {
  let client = clientFrom(env, deps), key = nonEmptyText(event.tool_use_id);
  if (!client || !key) return allowQuietly;
  let failed = toolFailed(event), interrupted = event.hook_event_name === "PostToolUseFailure" && event.is_interrupt === !0;
  try {
    let action = await client.findByKey(key);
    await client.report(action.action_id, {
      key,
      agent: callerCandidate(event),
      outcome: interrupted ? "unknown" : failed ? "failure" : "success",
      permitId: action.permit_id,
      details: {
        ...typeof event.duration_ms == "number" ? { duration_ms: event.duration_ms } : {},
        ...event.hook_event_name === "PostToolUseFailure" ? { interrupted: event.is_interrupt === !0 } : {}
      }
    });
  } catch {
  }
  return allowQuietly;
}
async function onStep(event, env, deps) {
  let client = clientFrom(env, deps), run;
  try {
    run = runOf(event, env);
  } catch {
    return allowQuietly;
  }
  let step = run?.step;
  if (!client || !run || !step) return allowQuietly;
  let body = {
    run: { key: run.key },
    step,
    agent: callerCandidate(event),
    event: "started"
  };
  if (event.hook_event_name !== "SubagentStop") {
    try {
      await client.step(body);
    } catch {
    }
    return allowQuietly;
  }
  let { note } = await finishStep(
    client,
    { ...body, event: "finished" },
    nonEmptyText(event.last_assistant_message) ?? "",
    whereOf(event, env)
  );
  return withNote(allowQuietly, note);
}
var whereOf = (event, env) => {
  let { url, credential } = resolveConnection(env);
  return {
    cwd: nonEmptyText(event.cwd) ?? process.cwd(),
    env,
    cache: createHash5("sha256").update(`${url}
${credential ?? ""}`).digest("hex").slice(0, 16)
  };
};
async function onHandback(event, env, deps) {
  let started = Date.now(), client = clientFrom(env, deps), note = null, run;
  try {
    run = runOf(event, env);
  } catch {
    run = void 0;
  }
  let step = run?.step;
  if (client && run && step) {
    let input = event.tool_input, message = typeof input?.message == "string" ? input.message : "", finished = await finishStep(
      client,
      {
        run: { key: run.key },
        step,
        agent: callerCandidate(event),
        event: "finished"
      },
      message,
      whereOf(event, env)
    ), { answer: answer2 } = finished, refused2 = refusedReceipt(answer2);
    if (refused2)
      return deny(
        `Nodrail: your receipt can't be accepted: ${refused2}. Hand back again with the same report, ending with a receipt that follows your contract.`
      );
    note = finished.note;
  }
  let deadlineMs = (deps.deadlineMs ?? HOOK_DEADLINE_MS) - (Date.now() - started), decided = await beforeTool(event, env, {
    ...deps,
    deadlineMs: Math.max(0, deadlineMs)
  });
  return withNote(decided, note);
}
var notice = (message) => ({
  stdout: `${JSON.stringify({ systemMessage: message })}
`,
  stderr: "",
  exitCode: 0
});
async function onSessionStart(env, deps) {
  let client = clientFrom(env, deps);
  if (!client)
    return notice(
      "Nodrail is not connected, so governed actions will be blocked. Set NODRAIL_URL and NODRAIL_CREDENTIAL together, or save the Cloud credential to ~/.nodrail/credential."
    );
  try {
    await client.heartbeat();
  } catch (error) {
    if (error instanceof Error && error.message === "UNAUTHENTICATED")
      return notice(
        "Nodrail refused this credential, so governed actions will be blocked. Create a new one under Agents in Nodrail."
      );
  }
  return allowQuietly;
}
function projectOwnsSession(event, env, agent) {
  let session = nonEmptyText(event.session_id), root = env.CLAUDE_PROJECT_DIR;
  return !session || !root || agent === "codex" || env.NODRAIL_REQUIRE_STANDALONE === "1" ? !1 : deferToAppliedHook(homedir4(), root, nonEmptyText(event.cwd) ?? process.cwd(), {
    id: session,
    starting: event.hook_event_name === "SessionStart" && (event.source === "startup" || event.source === "resume")
  });
}
function connectionFailure(event, error) {
  return event.hook_event_name === "SessionStart" ? notice(`Nodrail: ${error}`) : event.hook_event_name === "PreToolUse" ? deny(`Nodrail: ${error}`) : allowQuietly;
}
async function runHook(stdin, env, deps = {}) {
  let event;
  try {
    event = JSON.parse(stdin);
  } catch {
    return deny(
      "Nodrail: the hook received an unreadable event, so this action is blocked."
    );
  }
  if (projectOwnsSession(event, env, deps.agent)) return allowQuietly;
  let { error } = resolveConnection(env);
  if (error) return connectionFailure(event, error);
  switch (event.hook_event_name) {
    case "PreToolUse":
      return event.tool_name === HANDBACK_TOOL && nonEmptyText(event.agent_id) ? onHandback(event, env, deps) : beforeTool(event, env, deps);
    case "PostToolUse":
    case "PostToolUseFailure":
      return afterTool(event, env, deps);
    case "SessionStart":
      return onSessionStart(env, deps);
    case "SubagentStart":
    case "SubagentStop":
      return onStep(event, env, deps);
    default:
      return deny(
        "Nodrail: unsupported hook event, so this action is blocked."
      );
  }
}

// src/client/hook-main.ts
var failure = 2, fail = () => {
  process.stderr.write(
    failure ? `Nodrail: the hook failed, so this action is blocked.
` : `Nodrail: the hook failed; nothing was recorded.
`
  ), process.exit(failure);
};
process.on("uncaughtException", fail);
process.on("unhandledRejection", fail);
function isToolCall(stdin) {
  try {
    return JSON.parse(stdin).hook_event_name === "PreToolUse";
  } catch {
    return !0;
  }
}
async function main() {
  let agent = process.argv[2] === "codex" ? "codex" : "claude-code", stdin = "";
  for await (let chunk of process.stdin) stdin += String(chunk);
  isToolCall(stdin) || (failure = 0);
  let result = await runHook(stdin, process.env, { agent });
  result.stderr && process.stderr.write(result.stderr), result.stdout ? process.stdout.write(result.stdout, () => process.exit(result.exitCode)) : process.exit(result.exitCode);
}
main().catch(fail);
