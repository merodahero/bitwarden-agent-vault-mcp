import { accessSync, constants, realpathSync, statSync } from "node:fs";
import path from "node:path";
import process from "node:process";

const windows = process.platform === "win32";

function inspectExecutable(candidate) {
  if (typeof candidate !== "string" || !path.isAbsolute(candidate) || candidate.includes("\0")) {
    return { reason: "absolute path required" };
  }
  // Root-relative paths depend on the current drive. Never probe network or device paths.
  if (windows && !/^[a-z]:[\\/][^:]*$/i.test(candidate)) {
    return { reason: "absolute local drive path required" };
  }
  try {
    const file = realpathSync.native(candidate);
    if (windows && (!/^[a-z]:[\\/]/i.test(file) || !/\.exe$/i.test(file))) {
      return { reason: "local .exe file required" };
    }
    if (!statSync(file).isFile()) return { reason: "not a regular file" };
    accessSync(file, constants.X_OK);
    return { file };
  } catch (error) {
    const missing = error.code === "ENOENT" || error.code === "ENOTDIR";
    return { reason: missing ? "file not found" : "inaccessible or not executable" };
  }
}

export function inspectAllowlist(config) {
  const files = new Set();
  const issues = [];
  if (config.allowCommandExecution === true) {
    const entries = config.allowedExecutables;
    if (!Array.isArray(entries) || !entries.length) {
      issues.push({ reason: "allowedExecutables must be a nonempty array" });
    } else {
      entries.forEach((entry, index) => {
        const { file, reason } = inspectExecutable(entry);
        if (file) files.add(file);
        else issues.push({ index, reason });
      });
    }
  }
  return { files, issues };
}

export function resolveAllowedExecutable(config, executable) {
  if (config.allowCommandExecution !== true) {
    throw new Error("Command execution is disabled. Set allowCommandExecution to true in the private config to opt in.");
  }
  const { files } = inspectAllowlist(config);
  if (!files.size) {
    throw new Error("No usable executables in allowedExecutables. Check status for entry errors.");
  }
  const { file, reason } = inspectExecutable(executable);
  if (!file) {
    throw new Error(`Invalid executable (${reason}). Use the full path to an approved program. PATH lookup is disabled.`);
  }
  if (!files.has(file)) {
    throw new Error("Executable is not allowlisted. Choose an approved executable or review the private allowedExecutables setting. No command ran.");
  }
  return file;
}
