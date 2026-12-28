"""Run after npm run build: python3 tests/desktop_ui.py (Playwright + Chromium).
Use the shipped frontend entry point, intercept all requests and mock native IPC.
"""
import os
from pathlib import Path
import unittest
from playwright.sync_api import sync_playwright, expect

DIST = Path(__file__).resolve().parents[1] / "dist"
MOCK = """
window.calls = [];
window.prefs = {capture_tun:false,provider_list:[],provider_services:[]};
const tunnels = ['Alpha','Beta'].map(id => ({
  id, name:id, interface:{addresses:[],dns:[]}, peers:[{allowed_ips:[]}]
}));
window.__TAURI_EVENT_PLUGIN_INTERNALS__ = {unregisterListener(){}};
window.__TAURI_INTERNALS__ = {
  transformCallback: () => 1,
  unregisterCallback() {},
  async invoke(cmd, args = {}) {
    calls.push([cmd, structuredClone(args)]);
    if (cmd.startsWith('plugin:event|')) return 1;
    switch(cmd) {
      case 'storage_errors': return ['routing.json — сохранение отключено'];
      case 'core_status': return {running:false, vpn:false};
      case 'profiles_active': case 'wg_migration_offer': return null;
      case 'profiles_list': case 'subscriptions_list': return [];
      case 'profiles_import':
        return {errors:args.text === 'bad' ? ['Ошибка импорта'] : [],
          added:[], skipped_duplicates:args.text === 'bad' ? 0 : 1};
      case 'settings_get': return structuredClone(prefs);
      case 'settings_set': window.prefs = args.settings; return;
      case 'is_admin': return false;
      case 'relaunch_admin': throw 'Перезапуск отменён';
      case 'routing_get': return {catalog:[], config:{mode:'rule',services:[],programs:[],rules:[]}};
      case 'service_upsert': return;
      case 'wg_list': return {tunnels:structuredClone(tunnels),active:null};
      case 'wg_status': return {running:null};
      case 'wg_draft_text': return args.tunnel.interface.dns.join(',');
      case 'wg_draft_form':
        if (args.text === 'bad') throw 'Ошибка формата';
        return {...args.tunnel, interface:{...args.tunnel.interface,dns:args.text.split(',')}};
      case 'wg_update': return;
      default: throw 'Unexpected IPC: '+cmd;
    }
  }
};
"""


class Desktop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.driver = sync_playwright().start()
        cls.browser = cls.driver.chromium.launch(executable_path=os.getenv("CHROMIUM"))

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.driver.stop()

    def setUp(self):
        self.page = page = self.browser.new_page(service_workers="block")
        self.addCleanup(page.close)
        page.set_default_timeout(3000)
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        self.addCleanup(lambda: self.assertEqual(errors, []))

        def local(route):
            url = route.request.url
            if not url.startswith("https://ttcm.invalid/"):
                route.abort()
                return
            path = (DIST / (url.split("/", 3)[3] or "index.html")).resolve()
            if path.is_relative_to(DIST) and path.is_file():
                route.fulfill(path=str(path))
            else:
                route.abort()

        page.route("**/*", local)
        page.add_init_script(MOCK)
        page.goto("https://ttcm.invalid/")
        expect(page.get_by_text("routing.json — сохранение отключено")).to_be_visible()

    def button(self, name):
        return self.page.get_by_role("button", name=name, exact=True)

    def nav(self, title):
        self.page.locator(".nav-item").filter(has_text=title).click()

    def test_import_retry(self):
        self.button("＋ Добавить сервер").click()
        field = self.page.locator("#import-text")
        field.fill("bad")
        self.button("Импортировать").click()
        expect(self.page.locator("dialog [role=status]")).to_contain_text("Ошибка импорта")
        expect(field).to_have_value("bad")
        field.fill("duplicate")
        self.button("Импортировать").click()
        expect(field).to_be_hidden()
        self.button("＋ Добавить сервер").click()
        expect(field).to_have_value("")

    def test_identity_and_discard(self):
        self.nav("WireGuard")
        self.button("Изменить").first.click()
        name = self.page.get_by_label("Имя", exact=True)
        name.fill("Unsaved")
        self.page.once("dialog", lambda dialog: dialog.dismiss())
        self.button("Изменить").last.click()
        expect(name).to_have_value("Unsaved")
        self.page.once("dialog", lambda dialog: dialog.accept())
        self.button("Изменить").last.click()
        expect(name).to_have_value("Beta")
        name.fill("New Beta")
        self.button("Сохранить").click()
        expect(name).to_be_hidden()
        self.assertEqual(self.page.evaluate(
            "calls.filter(([c])=>c==='wg_update').map(([,a])=>[a.tunnel.id,a.tunnel.name])"
        ), [["Beta","New Beta"]])

    def test_draft_roundtrip(self):
        self.nav("WireGuard")
        self.button("Изменить").first.click()
        dns = self.page.get_by_label("DNS", exact=True)
        dns.press_sequentially("one,two")
        expect(dns).to_have_value("one,two")
        mode = self.page.get_by_label("Редактировать как текст")
        mode.click()
        raw = self.page.locator("fieldset textarea")
        expect(raw).to_have_value("one,two")
        raw.fill("bad")
        mode.click()
        expect(self.page.get_by_text("Ошибка формата")).to_be_visible()
        expect(raw).to_have_value("bad")
        raw.fill("three,four")
        mode.click()
        expect(dns).to_have_value("three, four")
        self.assertFalse(self.page.evaluate("calls.some(([c])=>c.startsWith('wg_update'))"))

    def test_edit_without_changes_switches_immediately(self):
        self.nav("WireGuard")
        self.button("Изменить").first.click()
        self.button("Изменить").last.click()
        expect(self.page.get_by_label("Имя", exact=True)).to_have_value("Beta")

    def test_service_create(self):
        self.nav("Маршрутизация")
        self.button("＋ Свой сервис").click()
        self.page.get_by_placeholder("Название", exact=True).fill("Work Chat")
        self.button("Сохранить").click()
        self.assertEqual(self.page.evaluate(
            "calls.filter(([c])=>c==='service_upsert').map(([,a])=>a.service.id)"
        ), [""])

    def test_cancel_relaunch(self):
        self.nav("Маршрутизация")
        tun = self.button("TUN — весь трафик")
        self.page.once("dialog", lambda dialog: dialog.dismiss())
        tun.click()
        self.assertFalse(self.page.evaluate("calls.some(([c])=>c==='settings_set')"))
        self.page.once("dialog", lambda dialog: dialog.accept())
        tun.click()
        expect(self.page.get_by_role("alert").filter(has_text="Перезапуск отменён")).to_be_visible()
        self.assertFalse(self.page.evaluate("prefs.capture_tun"))
        self.assertFalse(self.page.evaluate("calls.some(([c])=>c==='settings_set')"))
        self.assertTrue(self.page.evaluate("calls.some(([c,a])=>c==='relaunch_admin' && a.enableTun)"))
        expect(tun).to_be_enabled()
        self.assertFalse(self.page.evaluate("calls.some(([c])=>c==='core_restart')"))


if __name__ == "__main__":
    unittest.main(verbosity=2)

