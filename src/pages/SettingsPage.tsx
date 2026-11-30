import { useEffect, useState } from "react";
import { enable, disable, isEnabled } from "@tauri-apps/plugin-autostart";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import {
  getVersion,
  isHosted,
  networkInterfaces,
  settingsGet,
  settingsPatch,
  type Settings,
} from "../api/backend";
import ListEditor from "../components/ListEditor";
import { useFreshData } from "../hooks/useFreshData";
import { useAppStore } from "../store/appStore";

const IS_LINUX = navigator.userAgent.includes("Linux");

export default function SettingsPage() {
  const animations = useAppStore((s) => s.animations);
  const setAnimations = useAppStore((s) => s.setAnimations);
  const [version, setVersion] = useState<string>("…");
  const [autostart, setAutostart] = useState<boolean | null>(null);
  const [hosted, setHosted] = useState(false);
  const [settings, setSettings] = useState<Settings | null>(null);
  const [ifaces, setIfaces] = useState<string[] | null>(null);

  function loadIfaces() {
    setIfaces(null);
    networkInterfaces().then(setIfaces).catch((e) => { setIfaces([]); useAppStore.getState().setLastError(String(e)); });
  }

  useEffect(() => {
    getVersion().then(setVersion).catch(() => setVersion("н/д"));
    isEnabled().then(setAutostart).catch(() => setAutostart(null));
    isHosted().then(setHosted).catch(() => setHosted(false));
    settingsGet().then(setSettings).catch(() => setSettings(null));
    loadIfaces();
  }, []);

  useFreshData(async () => {
    try { setSettings(await settingsGet()); setAutostart(await isEnabled()); loadIfaces(); }
    catch (e) { useAppStore.getState().setLastError(String(e)); }
  }, ["settings://changed"]);

  async function toggleAutostart() {
    try {
      if (autostart) {
        await disable();
        setAutostart(false);
      } else {
        await enable();
        setAutostart(true);
      }
    } catch (e) {
      useAppStore.getState().setLastError(String(e));
    }
  }

  const [copied, setCopied] = useState<string>("");

  async function copyEnv(kind: "ps" | "cmd" | "sh") {
    if (!settings) return;
    const url = `http://127.0.0.1:${settings.proxy_port}`;
    const text =
      kind === "ps"
        ? `$env:HTTP_PROXY="${url}"; $env:HTTPS_PROXY="${url}"; $env:NO_PROXY="localhost,127.0.0.1"`
        : kind === "cmd"
        ? `set HTTP_PROXY=${url}\nset HTTPS_PROXY=${url}\nset NO_PROXY=localhost,127.0.0.1`
        : `export HTTP_PROXY=${url} HTTPS_PROXY=${url} NO_PROXY=localhost,127.0.0.1`;
    try {
      await writeText(text);
      setCopied(kind);
      setTimeout(() => setCopied(""), 1500);
    } catch (e) {
      useAppStore.getState().setLastError(String(e));
    }
  }

  const [portDraft, setPortDraft] = useState<string>("");
  const [portMsg, setPortMsg] = useState<{ ok: boolean; text: string } | null>(null);

  useEffect(() => {
    if (settings) setPortDraft(String(settings.proxy_port));
  }, [settings?.proxy_port]); // eslint-disable-line react-hooks/exhaustive-deps

  async function patch(p: Partial<Settings>) {
    if (!settings) return;
    try { setSettings(await settingsPatch(p)); }
    catch (e) { useAppStore.getState().setLastError(String(e)); }
  }

  async function savePort() {
    const port = Number(portDraft);
    const max = IS_LINUX ? 65533 : 65534;
    if (!Number.isInteger(port) || port < 1024 || port > max) {
      setPortMsg({ ok: false, text: `Порт должен быть целым числом от 1024 до ${max}` });
      return;
    }
    try {
      setSettings(await settingsPatch({ proxy_port: port }));
      setPortMsg({ ok: true, text: "Сохранено — применится при следующем подключении (или «Перезапустить VPN»)" });
    } catch (e) {
      setPortMsg({ ok: false, text: String(e) });
    }
  }

  return (
    <div>
      <h1 className="page-title">Настройки</h1>

      <div className="card" style={{ marginBottom: 18 }}>
        <div style={{ fontWeight: 600, marginBottom: 10 }}>Интерфейс</div>
        <label style={{ display: "flex", gap: 10, alignItems: "center" }}>
          <input type="checkbox" checked={animations} onChange={(event) => setAnimations(event.target.checked)} />
          Анимации интерфейса
        </label>
      </div>

      <div className="card" style={{ marginBottom: 18 }}>
        <div style={{ fontWeight: 600, marginBottom: 10 }}>Запуск</div>
        {hosted ? (
          <div style={{ opacity: 0.75 }}>
            Запуском управляет All in One: галочка «Запускать вместе с All in One» на странице модуля.
          </div>
        ) : (
          <label style={{ display: "flex", gap: 10, alignItems: "center" }}>
            <input
              type="checkbox"
              checked={!!autostart}
              disabled={autostart === null}
              onChange={toggleAutostart}
            />
            Запускать при входе в систему (свёрнуто в трей)
          </label>
        )}
      </div>

      <div className="card" style={{ marginBottom: 18 }}>
        <div style={{ fontWeight: 600, marginBottom: 10 }}>Системный прокси</div>
        {settings ? (
          <>
            <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
              <span>Порт: 127.0.0.1:</span>
              <input
                value={portDraft}
                onChange={(e) => setPortDraft(e.target.value.replace(/\D/g, ""))}
                onKeyDown={(e) => e.key === "Enter" && savePort()}
                style={{
                  width: 90,
                  background: "var(--bg-2)",
                  border: "1px solid var(--border)",
                  borderRadius: 8,
                  color: "var(--text-0)",
                  padding: "6px 8px",
                }}
              />
              <button className="btn" onClick={savePort} disabled={portDraft === String(settings.proxy_port)}>
                Сохранить
              </button>
            </div>
            {portMsg && (
              <div style={{ fontSize: 12, marginTop: 6, color: portMsg.ok ? "var(--ok)" : "var(--err)" }}>
                {portMsg.text}
              </div>
            )}
            <div className="muted" style={{ fontSize: 12, marginTop: 8 }}>
              При подключении приложение запоминает твои настройки прокси и направляет системный
              прокси на этот порт; при отключении (и после аварийного завершения) возвращает их
              обратно. Порт + 1 занят служебной загрузкой гео-списков.
            </div>
            <div style={{ marginTop: 12, fontWeight: 550 }}>Программы, которые игнорируют системный прокси</div>
            <div className="muted" style={{ fontSize: 12, margin: "4px 0 8px" }}>
              Консольные утилиты (например Claude Code, git, npm) и часть приложений не читают
              системный прокси. Либо включите TUN, либо задайте им переменные окружения —
              скопируйте и выполните в терминале перед запуском программы:
            </div>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <button className="btn" onClick={() => copyEnv("ps")}>{copied === "ps" ? "Скопировано ✓" : "PowerShell"}</button>
              <button className="btn" onClick={() => copyEnv("cmd")}>{copied === "cmd" ? "Скопировано ✓" : "cmd"}</button>
              <button className="btn" onClick={() => copyEnv("sh")}>{copied === "sh" ? "Скопировано ✓" : "bash / zsh"}</button>
            </div>
          </>
        ) : (
          <div className="muted">Загрузка…</div>
        )}
      </div>

      <div className="card" style={{ marginBottom: 18 }}>
        <div style={{ fontWeight: 600, marginBottom: 10 }}>Прямой трафик через интерфейс</div>
        {settings ? (
          <>
            <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
              <select
                value={settings.direct_interface ?? ""}
                onChange={(e) => patch({ direct_interface: e.target.value || null })}
                style={{
                  minWidth: 220,
                  background: "var(--bg-2)",
                  border: "1px solid var(--border)",
                  borderRadius: 8,
                  color: "var(--text-0)",
                  padding: "6px 8px",
                }}
              >
                <option value="">Авто (по умолчанию)</option>
                {settings.direct_interface && !ifaces?.includes(settings.direct_interface) && (
                  <option value={settings.direct_interface}>
                    {settings.direct_interface}
                    {ifaces ? " (нет в полученном списке)" : ""}
                  </option>
                )}
                {(ifaces ?? []).map((name) => (
                  <option key={name} value={name}>{name}</option>
                ))}
              </select>
              <button className="btn" onClick={loadIfaces} disabled={ifaces === null}>
                {ifaces === null ? "Загрузка…" : "Обновить список"}
              </button>
            </div>
            <div className="muted" style={{ fontSize: 12, marginTop: 8 }}>
              Нужен, чтобы прямой трафик шёл через другой VPN (например, полный туннель
              WireGuard). Трафик через VPN-сервер это не затрагивает. Если выбранного
              интерфейса при подключении нет, прямой трафик пойдёт как в режиме «Авто».
              Туннель WireGuard можно поднять и прямо в клиенте — вкладка «WireGuard»; пока
              он подключён, эта настройка не применяется.
            </div>
            <label
              style={{
                display: "flex",
                gap: 10,
                alignItems: "flex-start",
                marginTop: 12,
                opacity: settings.direct_interface ? 1 : 0.5,
              }}
            >
              <input
                type="checkbox"
                checked={settings.proxy_via_direct_interface}
                disabled={!settings.direct_interface}
                onChange={(e) => patch({ proxy_via_direct_interface: e.target.checked })}
              />
              <span>
                VPN-трафик тоже через этот интерфейс
                <div className="muted" style={{ fontSize: 12 }}>
                  Подключение к VPN-серверу тоже идёт через выбранный интерфейс. Помогает, если
                  ваш провайдер блокирует сам VPN-сервер. Медленнее (лишний участок).
                </div>
              </span>
            </label>
            {settings.capture_tun && settings.direct_interface && (
              <div style={{ marginTop: 14 }}>
                <div style={{ fontWeight: 550 }}>Пропускать мимо TUN (напрямую через провайдера)</div>
                <div className="muted" style={{ fontSize: 12, margin: "4px 0 8px" }}>
                  Трафик этих программ/адресов идёт напрямую через провайдера и не попадает под
                  правила клиента. Сюда нужно добавить сам VPN «{settings.direct_interface}»:
                  иначе TUN перехватит его пакеты к серверу и отправит обратно в этот же туннель.
                </div>
                <ListEditor
                  label="Программы"
                  placeholder={IS_LINUX ? "openvpn" : "wireguard.exe"}
                  items={settings.tun_bypass_processes}
                  onChange={(v) => patch({ tun_bypass_processes: v })}
                />
                <ListEditor
                  label="Адреса"
                  placeholder="IP, подсеть или домен сервера VPN"
                  items={settings.tun_bypass_addresses}
                  onChange={(v) => patch({ tun_bypass_addresses: v })}
                />
                <div className="muted" style={{ fontSize: 12, marginTop: 6 }}>
                  {IS_LINUX
                    ? "Обычный WireGuard в Linux работает в ядре, у его пакетов нет программы — укажите адрес его сервера (Endpoint из конфига)."
                    : "Надёжнее всего — адрес сервера VPN (Endpoint из его конфига): WireGuard для Windows может отправлять пакеты из драйвера, без программы."}
                </div>
                {settings.tun_bypass_processes.length === 0 && settings.tun_bypass_addresses.length === 0 && (
                  <div style={{ fontSize: 12, marginTop: 8, color: "var(--warn)" }}>
                    Списки пусты: TUN перехватит пакеты самого VPN «{settings.direct_interface}» к
                    его серверу и отправит их обратно в этот же туннель — туннель может оборваться.
                  </div>
                )}
              </div>
            )}
          </>
        ) : (
          <div className="muted">Загрузка…</div>
        )}
      </div>

      <div className="card" style={{ marginBottom: 18 }}>
        <div style={{ fontWeight: 600, marginBottom: 10 }}>Безопасность</div>
        {settings ? (
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <label style={{ display: "flex", gap: 10, alignItems: "flex-start" }}>
              <input
                type="checkbox"
                checked={settings.dns_doh}
                onChange={(e) => patch({ dns_doh: e.target.checked })}
              />
              <span>
                DNS-over-HTTPS через VPN (анти-leak)
                <div className="muted" style={{ fontSize: 12 }}>
                  DNS-запросы шифруются и идут в туннель, а не к провайдеру.
                </div>
              </span>
            </label>
            <label style={{ display: "flex", gap: 10, alignItems: "flex-start" }}>
              <input
                type="checkbox"
                checked={settings.block_quic}
                onChange={(e) => patch({ block_quic: e.target.checked })}
              />
              <span>
                Блокировать QUIC / UDP:443
                <div className="muted" style={{ fontSize: 12 }}>
                  Трафик уходит на TLS/TCP — надёжнее работают правила по SNI/Reality.
                </div>
              </span>
            </label>
            <label style={{ display: "flex", gap: 10, alignItems: "flex-start" }}>
              <input
                type="checkbox"
                checked={settings.ipv4_only}
                onChange={(e) => patch({ ipv4_only: e.target.checked })}
              />
              <span>
                Только IPv4
                <div className="muted" style={{ fontSize: 12 }}>
                  Сайты, VPN и туннель WireGuard — только по IPv4. Если у вашей сети нет IPv6, это
                  включается само. Галочка — чтобы включить и при IPv6: сайты вроде Google видят
                  один адрес вместо двух и не ругаются на «подозрительный трафик».
                </div>
              </span>
            </label>
            <label style={{ display: "flex", gap: 10, alignItems: "flex-start" }}>
              <input
                type="checkbox"
                checked={settings.verbose_logs}
                onChange={(e) => patch({ verbose_logs: e.target.checked })}
              />
              <span>
                Подробные логи ядра
                <div className="muted" style={{ fontSize: 12 }}>
                  В «Логи» попадёт каждое соединение. В режиме TUN это тысячи строк в
                  секунду: ядро сильнее грузит процессор, а окно приложения — память.
                  Включайте только для разбора проблемы. Обычно достаточно
                  предупреждений и ошибок, они пишутся всегда.
                </div>
              </span>
            </label>
          </div>
        ) : (
          <div className="muted">Загрузка…</div>
        )}
        <div className="muted" style={{ fontSize: 12, marginTop: 12 }}>
          Изменения применяются при следующем подключении (или кнопкой «Перезапустить VPN»).
        </div>
      </div>

      <div className="card" style={{ marginBottom: 18 }}>
        <div style={{ fontWeight: 600, marginBottom: 10 }}>Экспериментальные функции</div>
        {settings ? (
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <label style={{ display: "flex", gap: 10, alignItems: "flex-start" }}>
              <input
                type="checkbox"
                checked={settings.experimental}
                onChange={(e) => patch({ experimental: e.target.checked })}
              />
              <span>
                Включить экспериментальные функции
                <div className="muted" style={{ fontSize: 12 }}>
                  Функции, которые могут работать не так, как ожидается.
                </div>
              </span>
            </label>
            {settings.experimental && (
              <label style={{ display: "flex", gap: 10, alignItems: "flex-start" }}>
                <input
                  type="checkbox"
                  checked={settings.auto_switch}
                  onChange={(e) => patch({ auto_switch: e.target.checked })}
                />
                <span>
                  Автопереключение профиля при сбое
                  <div className="muted" style={{ fontSize: 12 }}>
                    Активный сервер перестал отвечать или пропал из подписки — подключение
                    к следующему профилю без уведомления. Не помогает, если недоступен сам
                    сайт при живом VPN.
                  </div>
                </span>
              </label>
            )}
          </div>
        ) : (
          <div className="muted">Загрузка…</div>
        )}
      </div>

      <div className="card">
        <div style={{ fontWeight: 600, marginBottom: 6 }}>О приложении</div>
        <div className="muted">TryToCatchMe · версия {version}</div>
        <div className="muted">Ядро: sing-box 1.14 (sidecar) · тема: тёмная</div>
      </div>
    </div>
  );
}
