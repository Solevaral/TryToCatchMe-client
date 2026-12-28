// npm run test:log-view builds the frontend before running the unit and offline UI tests.
const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const { chromium } = require("playwright");

const dist = path.resolve(__dirname, "../dist");
const origin = "https://ttcm.invalid";
let browser;
before(async () => {
  browser = await chromium.launch({ executablePath: process.env.CHROMIUM });
});
after(async () => { await browser?.close(); });

async function openLogs(t) {
  const context = await browser.newContext({
    offline: true, serviceWorkers: "block", viewport: { width: 900, height: 600 },
  });
  const errors = [];
  t.after(async () => {
    await context.close();
    assert.deepEqual(errors, []);
  });
  await context.route("**/*", route => {
    const url = new URL(route.request().url());
    const file = path.resolve(dist, url.pathname.slice(1) || "index.html");
    if (url.origin !== origin || !file.startsWith(dist + path.sep)) {
      errors.push("Unexpected request");
      return route.abort();
    }
    return route.fulfill({ path: file });
  });
  await context.addInitScript(() => {
    window.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener() {} };
    window.__TAURI_INTERNALS__ = {
      transformCallback: () => 1, unregisterCallback() {},
      async invoke(command) {
        if (command.startsWith("plugin:event|")) return 1;
        switch (command) {
          case "profiles_active": return null;
          case "settings_get": return { startup_ping: false, startup_update: false };
          case "core_status": return { running: false, vpn: false };
          case "wg_status": return { running: null };
          case "profiles_list": case "subscriptions_list": case "storage_errors": return [];
          default: throw Error("Unexpected IPC: " + command);
        }
      },
    };
  });
  const page = await context.newPage();
  page.setDefaultTimeout(5000);
  page.on("pageerror", e => errors.push(e.message));
  const button = name => page.getByRole("button", { name, exact: true });
  const logs = () => page.locator(".nav-item").filter({ hasText: "Логи" }).click();
  await page.goto(origin);
  await logs();
  return { page, button, logs };
}

test("a reload restores the draft and explicit undo returns to the saved view", async t => {
  const { page, button, logs } = await openLogs(t);
  await button("warning").click();
  await button("Автоскролл").click();
  await button("Сохранить вид").click();
  await button("error").click();
  await button("Автоскролл").click();
  await page.reload();
  await logs();
  assert.equal(await button("error").getAttribute("aria-pressed"), "true");
  assert.equal(await button("Автоскролл").getAttribute("aria-pressed"), "true");
  await button("Вернуть вид").click();
  await page.reload();
  await logs();
  assert.equal(await button("warning").getAttribute("aria-pressed"), "true");
  assert.equal(await button("Автоскролл").getAttribute("aria-pressed"), "false");
  assert.equal(await button("Вернуть вид").isDisabled(), true);
});

test("saving the log view excludes search text and leaves the animation preference intact", async t => {
  const { page, button, logs } = await openLogs(t);
  await page.evaluate(() => localStorage.setItem("ttcm.ui.animations", "off"));
  const search = page.getByPlaceholder("Поиск…");
  await search.fill("private test string");
  await button("debug").click();
  await button("Сохранить вид").click();
  const view = JSON.stringify({ level: "debug", autoscroll: true });
  assert.deepEqual(await page.evaluate(() => ({ ...localStorage })), {
    "ttcm.ui.animations": "off",
    "ttcm.ui.logView.v1.saved": view,
    "ttcm.ui.logView.v1.draft": view,
  });
  await page.reload();
  await logs();
  assert.equal(await search.inputValue(), "");
  assert.equal(await page.locator(".app").getAttribute("data-motion"), "off");
});

test("invalid draft falls back to the saved view and warns without overwriting it", async t => {
  const { page, button, logs } = await openLogs(t);
  await button("info").click();
  await button("Сохранить вид").click();
  await page.evaluate(() => localStorage.setItem("ttcm.ui.logView.v1.draft", "{"));
  await page.reload();
  await logs();
  await page.getByText("Не удалось прочитать черновик вида.").waitFor();
  assert.equal(await button("info").getAttribute("aria-pressed"), "true");
  assert.equal(await page.evaluate(() => localStorage.getItem("ttcm.ui.logView.v1.draft")), "{");
});

test("failed writes keep the draft across tab changes and allow retry", async t => {
  const { page, button, logs } = await openLogs(t);
  await page.evaluate(() => {
    window.writeItem = Storage.prototype.setItem;
    Storage.prototype.setItem = () => { throw Error("quota"); };
  });
  await button("warning").click();
  await page.locator(".nav-item").first().click();
  await logs();
  await page.getByText("Изменения действуют в этом сеансе.", { exact: false }).waitFor();
  assert.equal(await button("warning").getAttribute("aria-pressed"), "true");
  await page.evaluate(() => { Storage.prototype.setItem = window.writeItem; });
  await button("Сохранить вид").click();
  await page.reload();
  await logs();
  assert.equal(await button("warning").getAttribute("aria-pressed"), "true");
  assert.equal(await button("Сохранить вид").isDisabled(), true);
});

test("keyboard actions return focus to the selected log level unless saving failed", async t => {
  const { page, button } = await openLogs(t);
  const focused = () => page.evaluate(async () => {
    await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    const el = document.activeElement;
    return el.tagName === "BUTTON" ? el.textContent : el.tagName;
  });

  await button("warning").press("Enter");
  await button("Сохранить вид").press("Enter");
  assert.equal(await focused(), "warning");

  await button("error").press("Space");
  await button("Вернуть вид").press("Space");
  assert.equal(await focused(), "warning");

  await page.evaluate(() => { Storage.prototype.setItem = () => { throw Error("quota"); }; });
  await button("debug").press("Enter");
  await button("Сохранить вид").press("Enter");
  assert.equal(await focused(), "Сохранить вид");
  assert.equal(await button("Сохранить вид").isEnabled(), true);
});

test("Tab navigation reaches save and restore, and cancelling clear keeps button focus", async t => {
  const { page, button } = await openLogs(t);
  const isFocused = name => button(name).evaluate(el => el === document.activeElement);
  const press = key => page.keyboard.press(key);
  await button("all").focus();
  await press("Tab");
  await press("Enter");
  assert.equal(await button("info").getAttribute("aria-pressed"), "true");
  await press("Shift+Tab");
  await press("Shift+Tab");
  assert.ok(await isFocused("Сохранить вид"));
  await press("Enter");
  assert.ok(await isFocused("info"));
  await press("Shift+Tab");
  await press("Space");
  await press("Shift+Tab");
  await press("Shift+Tab");
  assert.ok(await isFocused("Вернуть вид"));
  await press("Space");
  assert.ok(await isFocused("info"));

  await button("Очистить").focus();
  const dialogPromise = page.waitForEvent("dialog");
  const enter = press("Enter");
  const dialog = await dialogPromise;
  const question = dialog.message();
  await dialog.dismiss();
  await enter;
  assert.equal(question, "Очистить журнал?");
  assert.ok(await isFocused("Очистить"));
});
