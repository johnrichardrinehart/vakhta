import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const DEFAULT_ENV_REL_PATH = join(
  ".local",
  "share",
  "vakhta-vm",
  "client-pki",
  "env.sh",
);

/**
 * Parse shell `export KEY=VALUE` assignments from a vakhta env.sh file.
 */
export function parseEnvShellFile(contents, homeDir = homedir()) {
  const parsed = {};
  for (const rawLine of String(contents ?? "").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;

    const stripped = line.startsWith("export ")
      ? line.slice("export ".length).trim()
      : line;
    const eqIndex = stripped.indexOf("=");
    if (eqIndex <= 0) continue;

    const key = stripped.slice(0, eqIndex).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;

    let value = stripped.slice(eqIndex + 1).trim();
    if (value.startsWith("'") && value.endsWith("'") && value.length >= 2) {
      value = value.slice(1, -1);
    } else if (
      value.startsWith('"') &&
      value.endsWith('"') &&
      value.length >= 2
    ) {
      value = value
        .slice(1, -1)
        .replace(/\\(["\\$`])/g, "$1")
        .replace(/\$\{HOME\}|\$HOME/g, homeDir);
    } else {
      const commentIdx = value.indexOf(" #");
      if (commentIdx !== -1) value = value.slice(0, commentIdx).trim();
      value = value.replace(/\$\{HOME\}|\$HOME/g, homeDir);
    }

    parsed[key] = value;
  }
  return parsed;
}

/**
 * Resolve environment variables for running the `vakhta` CLI.
 *
 * Explicit `VAKHTA_SERVER_URL` in `baseEnv` always takes precedence and skips
 * auto-loading the default local `vakhta-vm` env file unless `VAKHTA_ENV_FILE`
 * is explicitly configured.
 */
export function resolveVakhtaEnv(baseEnv = process.env, options = {}) {
  const homeDir = options.homeDir ?? baseEnv.HOME ?? homedir();
  const explicitEnvFile = options.envFile ?? baseEnv.VAKHTA_ENV_FILE;
  const envFile = explicitEnvFile || join(homeDir, DEFAULT_ENV_REL_PATH);
  const env = { ...baseEnv };

  const xdgDirs = String(baseEnv.XDG_CONFIG_DIRS ?? "/etc/xdg")
    .split(":")
    .map((d) => d.trim())
    .filter(Boolean)
    .map((d) => join(d, "vakhta", "config.toml"));
  const xdgConfig = baseEnv.XDG_CONFIG_HOME;
  const userConfigPath = join(
    xdgConfig || join(homeDir, ".config"),
    "vakhta",
    "config.toml",
  );
  const configCandidates = options.configPath
    ? [options.configPath]
    : baseEnv.VAKHTA_CONFIG
      ? [baseEnv.VAKHTA_CONFIG]
      : [...xdgDirs, "/etc/vakhta/config.toml", userConfigPath];
  const configPath = configCandidates.find((p) => existsSync(p));
  const hasTpmConfig =
    !explicitEnvFile &&
    Boolean(configPath) &&
    (() => {
      try {
        return readFileSync(configPath, "utf8").includes("[auth.tpm2]");
      } catch {
        return false;
      }
    })();

  const shouldLoadFile =
    Boolean(explicitEnvFile) || (!baseEnv.VAKHTA_SERVER_URL && !hasTpmConfig);
  let loadedFromFile = false;

  if (shouldLoadFile && existsSync(envFile)) {
    try {
      const parsed = parseEnvShellFile(readFileSync(envFile, "utf8"), homeDir);
      for (const [key, value] of Object.entries(parsed)) {
        if (env[key] === undefined || env[key] === "") {
          env[key] = value;
        }
      }
      loadedFromFile = true;
    } catch {
      // Ignore unreadable env file; vakhta CLI will surface a clear error if needed.
    }
  }

  return { env, envFile, loadedFromFile };
}

/**
 * Parse `[attach] default_tools = "remote" | "local"` from a vakhta config.toml file.
 */
export function parseAttachDefaultToolsToml(contents) {
  let inAttachSection = false;
  for (const rawLine of String(contents ?? "").split(/\r?\n/)) {
    const line = rawLine.split("#")[0].trim();
    if (!line) continue;
    if (line.startsWith("[") && line.endsWith("]")) {
      inAttachSection = line.slice(1, -1).trim() === "attach";
      continue;
    }
    if (!inAttachSection) continue;
    const eqIdx = line.indexOf("=");
    if (eqIdx <= 0) continue;
    const key = line.slice(0, eqIdx).trim();
    if (key !== "default_tools") continue;
    const val = line
      .slice(eqIdx + 1)
      .trim()
      .replace(/^["']|["']$/g, "")
      .toLowerCase();
    if (val === "remote" || val === "local") return val;
    return null;
  }
  return null;
}

/**
 * Resolve default attach tool locality (`"remote"` or `"local"`).
 * Precedence: explicit override -> `VAKHTA_ATTACH_TOOLS` -> config.toml -> `"remote"`.
 */
export function resolveDefaultToolsLocality(
  explicit,
  baseEnv = process.env,
  options = {},
) {
  const norm = (v) => {
    const s = String(v ?? "")
      .trim()
      .toLowerCase();
    return s === "remote" || s === "local" ? s : null;
  };
  const direct = norm(explicit);
  if (direct) return direct;

  const fromEnv = norm(baseEnv?.VAKHTA_ATTACH_TOOLS);
  if (fromEnv) return fromEnv;

  const homeDir = options.homeDir ?? baseEnv?.HOME ?? homedir();
  const xdgConfig = baseEnv?.XDG_CONFIG_HOME;
  const configPath =
    options.configPath ??
    join(xdgConfig || join(homeDir, ".config"), "vakhta", "config.toml");
  if (existsSync(configPath)) {
    try {
      const parsed = parseAttachDefaultToolsToml(
        readFileSync(configPath, "utf8"),
      );
      if (parsed) return parsed;
    } catch {
      // Ignore unreadable config file and fall back to remote.
    }
  }
  return "remote";
}
