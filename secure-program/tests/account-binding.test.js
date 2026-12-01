const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { test } = require("node:test");
const vm = require("node:vm");

const source = readFileSync(join(__dirname, "..", "secure-program.js"), "utf8");

function device(accountResponse) {
  const changes = [];
  const keychain = new Map([["test-account", "test-secret-123"]]);
  const program = vm.runInNewContext(source + "\nsecureProgram", { native: {
    deviceInfo: () => ({ user_id: "test-account" }),
    http(request) {
      assert.equal(request.method, "GET");
      assert.equal(request.path, "/api/secure/account");
      return accountResponse;
    },
    keychainGet() { throw Object.assign(new Error("locked"), { code: "keychain_locked" }); },
    keychainDelete(item) { keychain.delete(item.account); },
    publish(value) { changes.push(value); },
    error: (code, message) => Object.assign(new Error(message), { code }),
  } });
  return { program, changes, keychain };
}

test("a locked keychain does not mask an account mismatch or allow reset to erase the bound key", async () => {
  const { program, changes, keychain } = device({ status: 200, body: JSON.stringify({ user_id: "other-test-account", key: null }) });
  await assert.rejects(program.procedures.sync(), { code: "account_mismatch" });
  assert.ok(changes.some(update => update.state?.key_state === "account_mismatch" && update.runtime?.ready));
  await program.onEvent("account_end", { reason: "dev_reset" });
  assert.equal(keychain.get("test-account"), "test-secret-123");
});

test("a confirmed account still reports its keychain error rather than treating a locked keychain as empty", async () => {
  const { program, changes } = device({ status: 200, body: JSON.stringify({ user_id: "test-account", key: null }) });
  await assert.rejects(program.procedures.sync(), { code: "keychain_locked" });
  assert.ok(changes.some(update => update.state?.error === "keychain_locked"));
});
