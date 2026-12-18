import assert from "node:assert/strict";
import { mkdtempSync, realpathSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { inspectAllowlist, resolveAllowedExecutable } from "../mcp/executables.mjs";

const executable = realpathSync.native(process.execPath);
const windows = process.platform === "win32";
const policy = (entries) => ({ allowCommandExecution: true, allowedExecutables: entries });

function fixture(t) {
  const dir = mkdtempSync(path.join(tmpdir(), "vault policy "));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const other = path.join(dir, path.basename(executable));
  writeFileSync(other, "", { mode: 0o700 });
  return { dir, other };
}

test("only a fully resolved approved path qualifies, even with stale entries", (t) => {
  const { dir, other } = fixture(t);
  const missing = path.join(dir, "missing.exe");
  for (const entries of [[missing, executable], [executable, missing]]) {
    const config = policy(entries);
    assert.equal(resolveAllowedExecutable(config, executable), executable);
    assert.throws(() => resolveAllowedExecutable(config, other), /not allowlisted/);
    assert.throws(() => resolveAllowedExecutable(config, path.basename(executable)), /absolute path/);
    assert.throws(() => resolveAllowedExecutable(config, missing), /file not found/);
  }
});

test("empty, invalid, removed and disabled permissions fail closed", (t) => {
  const { dir, other } = fixture(t);
  for (const entries of [undefined, null, [], executable, [null, 42, dir, "relative"]]) {
    assert.throws(() => resolveAllowedExecutable(policy(entries), executable), /No usable executables/);
  }
  const disabled = { ...policy([executable]), allowCommandExecution: "true" };
  assert.equal(inspectAllowlist(disabled).files.size, 0);
  assert.throws(() => resolveAllowedExecutable(disabled, executable), /disabled/);
  const config = policy([other, other]);
  assert.equal(inspectAllowlist(config).files.size, 1);
  unlinkSync(other);
  assert.equal(inspectAllowlist(config).files.size, 0);
  assert.throws(() => resolveAllowedExecutable(config, other), /No usable executables/);
});

test("Windows accepts drive paths with spaces and rejects ambiguous paths", { skip: !windows }, (t) => {
  const { other } = fixture(t);
  const config = policy([other]);
  assert.equal(resolveAllowedExecutable(config, other.replaceAll("\\", "/")), realpathSync.native(other));
  for (const candidate of ["C:tool.exe", "\\tool.exe", "\\\\host\\share\\tool.exe", "\\\\?\\C:\\tool.exe", other + ":stream"]) {
    assert.throws(() => resolveAllowedExecutable(config, candidate), /absolute/);
  }
  const textFile = path.join(path.dirname(other), "plain.txt");
  writeFileSync(textFile, "");
  assert.equal(inspectAllowlist(policy([textFile])).files.size, 0);
});

test("non-executable files and retargeted symlinks are denied", { skip: windows }, (t) => {
  const { dir, other } = fixture(t);
  const link = path.join(dir, "link");
  const plain = path.join(dir, "plain");
  writeFileSync(plain, "", { mode: 0o600 });
  assert.equal(inspectAllowlist(policy([plain])).files.size, 0);
  symlinkSync(executable, link);
  assert.equal(resolveAllowedExecutable(policy([executable]), link), executable);
  unlinkSync(link);
  symlinkSync(other, link);
  assert.throws(() => resolveAllowedExecutable(policy([executable]), link), /not allowlisted/);
});
