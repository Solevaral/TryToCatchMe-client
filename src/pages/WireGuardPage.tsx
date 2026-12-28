import { useCallback, useEffect, useRef, useState } from "react";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import {
  routingGet,
  settingsGet,
  settingsPatch,
  wgCheck,
  wgExport,
  wgImport,
  wgList,
  wgMigrate,
  wgMigrationOffer,
  wgRemove,
  wgSetActive,
  wgStatus,
  wgUpdate,
  wgDraftText,
  wgDraftForm,
  type Service,
  type Settings,
  type WgMigration,
  type WgStatus,
  type WgStore,
  type WgTunnel,
} from "../api/backend";
import ListEditor, { fieldStyle } from "../components/ListEditor";
import { errorText } from "../hooks/useConnection";
import { useFreshData } from "../hooks/useFreshData";

function bytes(n: number): string {
  if (n < 1024) return `${n} Б`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} КБ`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} МБ`;
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} ГБ`;
}

/** The networks the tunnel is for (AllowedIPs without the catch-all ranges). */
const tunnelNets = (t: WgTunnel) =>
  t.peers
    .flatMap((p) => p.allowed_ips)
    .filter((c) => {
      const prefix = Number(c.split("/")[1] ?? (c.includes(":") ? 128 : 32));
      return prefix > 1;
    });

const endpointOf = (t: WgTunnel) => t.peers.find((p) => p.endpoint)?.endpoint ?? "—";

export default function WireGuardPage() {
  const [busy, setBusy] = useState(false);
  const [store, setStore] = useState<WgStore | null>(null);
  const [settings, setSettings] = useState<Settings | null>(null);
  const [status, setStatus] = useState<WgStatus | null>(null);
  const [migration, setMigration] = useState<WgMigration | null>(null);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [paste, setPaste] = useState("");
  const [showPaste, setShowPaste] = useState(false);
  const [editing, setEditing] = useState<WgTunnel | null>(null);
  const [exported, setExported] = useState<{ name: string; text: string } | null>(null);
  const [check, setCheck] = useState<string>("");
  const [catalog, setCatalog] = useState<Service[]>([]);
  // Services routed through the VPN: ticking one here sends it past the VPN — warn.
  const [vpnServices, setVpnServices] = useState<string[]>([]);
  const editor = useRef({ dirty: false, busy: false });
  const changeEditor = useCallback((next: WgTunnel | null) => {
    if (editor.current.busy) return;
    if (editor.current.dirty && !window.confirm("Отменить несохранённые изменения туннеля?")) return;
    editor.current.dirty = false;
    setEditing(next);
  }, []);
  const fileInput = useRef<HTMLInputElement>(null);

  const reload = useCallback(async () => {
    setStore(await wgList());
    setSettings(await settingsGet());
    setMigration(await wgMigrationOffer());
    const routing = await routingGet();
    setCatalog(routing.catalog);
    setVpnServices(routing.config.services.filter((s) => s.action === "proxy").map((s) => s.id));
  }, []);

  useFreshData(async () => { await reload().catch((e) => setMsg({ ok: false, text: errorText(e) })); }, ["wg://changed", "settings://changed", "routing://changed"]);

  useEffect(() => {
    const escape = (e: KeyboardEvent) => {
      if (e.key === "Escape") { changeEditor(null); setExported(null); setShowPaste(false); }
    };
    window.addEventListener("keydown", escape);
    return () => window.removeEventListener("keydown", escape);
  }, [changeEditor]);

  // Live status while the page is open.
  useEffect(() => {
    let alive = true;
    const tick = () => { if (document.hidden) return; return wgStatus().then((s) => alive && setStatus(s)).catch(() => alive && setStatus(null)); };
    tick();
    const t = setInterval(tick, 4000);
    window.addEventListener("focus", tick);
    return () => {
      alive = false;
      clearInterval(t);
      window.removeEventListener("focus", tick);
    };
  }, []);

  async function run(f: () => Promise<unknown>, ok?: string) {
    try {
      await f();
      await reload();
      setStatus(await wgStatus(true));
      if (ok) setMsg({ ok: true, text: ok });
    } catch (e) {
      setMsg({ ok: false, text: errorText(e) });
    }
  }

  async function patch(p: Partial<Settings>) {
    if (!settings) return;
    await run(() => settingsPatch(p), store?.active ? "Сохранено — нажмите «↻ Перезапустить WG» слева, чтобы применить" : "Сохранено — применится при подключении");
  }

  async function importText(text: string, name: string) {
    await run(async () => {
      const t = await wgImport(text, name);
      setPaste("");
      setShowPaste(false);
      setMsg({ ok: true, text: `Туннель «${t.name}» добавлен` });
    });
  }

  async function onFile(e: React.ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0];
    e.target.value = "";
    if (f) await importText(await f.text(), f.name);
  }

  // Connect / disconnect, separately from the VPN (the backend starts, restarts or
  // stops the core as needed).
  async function activate(id: string | null) {
    setBusy(true);
    await run(() => wgSetActive(id));
    setBusy(false);
  }

  async function doExport(t: WgTunnel) {
    await run(async () => setExported({ name: t.name, text: await wgExport(t.id) }));
  }

  async function doCheck() {
    setCheck("проверяю…");
    try {
      setCheck(await wgCheck());
    } catch (e) {
      setCheck(errorText(e));
    }
    setStatus(await wgStatus().catch(() => null));
  }

  if (!store || !settings) {
    return (
      <div>
        <h1 className="page-title">WireGuard</h1>
        <div className="muted">{msg?.text ?? "Загрузка…"}</div>
      </div>
    );
  }

  const active = store.tunnels.find((t) => t.id === store.active) ?? null;
  const running = status?.running ? store.tunnels.find((t) => t.id === status.running) : null;

  return (
    <div>
      <h1 className="page-title">WireGuard</h1>

      {migration && (
        <div className="card" style={{ marginBottom: 18, borderColor: "var(--warn)" }}>
          <div style={{ fontWeight: 600, marginBottom: 6 }}>Перейти на встроенный туннель?</div>
          <div className="muted" style={{ fontSize: 13 }}>
            Сейчас прямой трафик идёт через внешний интерфейс «{migration.interface}»
            {migration.vpn_over_tunnel ? ", и VPN-трафик тоже" : ""}. Встроенный туннель
            заменяет эту настройку: прямой трафик — через туннель
            {migration.vpn_over_tunnel ? ", VPN поверх туннеля" : ""}
            {migration.provider_list.length > 0
              ? `, адреса из «Пропускать мимо TUN» — в список «Через провайдера»`
              : ""}
            . Перед подключением выключите внешний WireGuard «{migration.interface}»: один и
            тот же ключ не может работать в двух местах одновременно.
          </div>
          <button className="btn" style={{ marginTop: 10 }} onClick={() => run(wgMigrate, "Перенесено. Выберите туннель и подключите его.")}>
            Перейти
          </button>
        </div>
      )}

      <div className="card" style={{ marginBottom: 18 }}>
        <div style={{ fontWeight: 600, marginBottom: 10 }}>Туннели</div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 10 }}>
          <button className="btn" onClick={() => fileInput.current?.click()}>
            Импорт .conf
          </button>
          <input ref={fileInput} type="file" accept=".conf,text/plain" onChange={onFile} style={{ display: "none" }} />
          <button className="btn" onClick={() => setShowPaste(!showPaste)}>
            Вставить текст
          </button>
        </div>
        {showPaste && (
          <div style={{ marginBottom: 12 }}>
            <textarea
              value={paste}
              onChange={(e) => setPaste(e.target.value)}
              placeholder={"[Interface]\nPrivateKey = …\nAddress = …\n\n[Peer]\nPublicKey = …\nEndpoint = …"}
              rows={8}
              style={{ ...fieldStyle, width: "100%", fontFamily: "monospace", fontSize: 12 }}
            />
            <button className="btn" style={{ marginTop: 6 }} disabled={!paste.trim()} onClick={() => importText(paste, "")}>
              Добавить
            </button>
          </div>
        )}
        {store.tunnels.length === 0 && <div className="muted">Туннелей нет — импортируйте .conf из своего WireGuard.</div>}
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          {store.tunnels.map((t) => {
            const isActive = t.id === store.active;
            // The row tells the real state: chosen ≠ running (a watchdog may hold it off).
            const suspended = isActive && !!status?.suspended;
            const up = status?.running === t.id;
            const [label, color] = !isActive
              ? ["", "var(--border)"]
              : suspended
              ? ["приостановлен", "var(--warn)"]
              : up && status?.checkable && status.alive === false
              ? ["нет связи", "var(--err)"]
              : up && status?.checkable && status.alive === null
              ? ["проверяю связь…", "var(--warn)"]
              : up
              ? [status?.checkable ? "подключён" : "запущен", "var(--ok)"]
              : ["выбран, не запущен", "var(--warn)"];
            return (
              <div
                key={t.id}
                style={{
                  ...fieldStyle,
                  display: "flex",
                  gap: 10,
                  alignItems: "center",
                  flexWrap: "wrap",
                  borderColor: color,
                }}
              >
                <div style={{ flex: 1, minWidth: 180 }}>
                  <div style={{ fontWeight: 600 }}>
                    {t.name}
                    {label && <span style={{ color, fontWeight: 400, fontSize: 12 }}> · {label}</span>}
                  </div>
                  <div className="muted" style={{ fontSize: 12 }}>
                    {endpointOf(t)} · {t.interface.addresses.join(", ")}
                  </div>
                </div>
                {isActive && (suspended || !up) && (
                  <button className="btn primary" disabled={busy} onClick={() => activate(t.id)}>
                    Подключить снова
                  </button>
                )}
                {isActive ? (
                  <button className="btn" disabled={busy} onClick={() => activate(null)}>
                    Отключить
                  </button>
                ) : (
                  <button className="btn" disabled={busy} onClick={() => activate(t.id)}>
                    Подключить
                  </button>
                )}
                <button className="btn" disabled={editing?.id === t.id} onClick={() => changeEditor(structuredClone(t))}>
                  Изменить
                </button>
                <button className="btn" onClick={() => doExport(t)}>
                  Экспорт
                </button>
                <button
                  className="btn"
                  onClick={() => confirm(`Удалить туннель «${t.name}»?`) && run(() => wgRemove(t.id))}
                >
                  Удалить
                </button>
              </div>
            );
          })}
        </div>
        {msg && (
          <div style={{ fontSize: 12, marginTop: 8, color: msg.ok ? "var(--ok)" : "var(--err)", whiteSpace: "pre-wrap" }}>
            {msg.text} <button className="btn" onClick={() => setMsg(null)} aria-label="Закрыть сообщение">✕</button>
          </div>
        )}
        <div className="muted" style={{ fontSize: 12, marginTop: 8 }}>
          Туннель включается отдельно от VPN: можно держать только туннель, только VPN или оба. Если этот же туннель открыт в программе
          WireGuard — выключите его там.
        </div>
      </div>

      {editing && <TunnelEditor key={editing.id} tunnel={editing} editor={editor}
        onClose={() => changeEditor(null)} onSaved={() => {
          editor.current = { dirty: false, busy: false };
          setEditing(null);
          void reload().catch(e => setMsg({ ok: false, text: errorText(e) }));
        }} />}

      {exported && (
        <div className="card" style={{ marginBottom: 18 }}>
          <div style={{ fontWeight: 600, marginBottom: 6 }}>Экспорт «{exported.name}»</div>
          <textarea
            readOnly
            value={exported.text}
            rows={10}
            style={{ ...fieldStyle, width: "100%", fontFamily: "monospace", fontSize: 12 }}
          />
          <div style={{ display: "flex", gap: 8, marginTop: 6 }}>
            <button className="btn" onClick={() => writeText(exported.text).then(() => setMsg({ ok: true, text: "Скопировано" }))}>
              Копировать
            </button>
            <button className="btn" onClick={() => setExported(null)}>
              Закрыть
            </button>
          </div>
          <div className="muted" style={{ fontSize: 12, marginTop: 6 }}>
            Содержит приватный ключ — не публикуйте.
          </div>
        </div>
      )}

      <div className="card" style={{ marginBottom: 18 }}>
        <div style={{ fontWeight: 600, marginBottom: 10 }}>Статус</div>
        {status?.suspended && active && (
          <div style={{ fontSize: 13, marginBottom: 8, color: "var(--warn)" }}>
            Туннель «{active.name}» приостановлен: {status.suspended}
          </div>
        )}
        {running ? (
          <>
            <div>
              {/* "Connected" only once a check through the tunnel answered. */}
              {!status?.checkable ? (
                <span style={{ color: "var(--ok)" }}>● Запущен</span>
              ) : status.alive === true ? (
                <span style={{ color: "var(--ok)" }}>● Подключён</span>
              ) : status.alive === false ? (
                <span style={{ color: "var(--err)" }}>● Нет связи через туннель</span>
              ) : (
                <span style={{ color: "var(--warn)" }}>● Проверяю связь…</span>
              )}{" "}
              — «{running.name}», сервер {status?.endpoint ?? "—"}
            </div>
            {status?.checkable && status.checked_ago != null && (
              <div style={{ fontSize: 12, marginTop: 2, color: status.alive ? undefined : "var(--err)" }} className={status.alive ? "muted" : undefined}>
                {status.detail ?? (status.alive ? "Ответ через туннель получен" : "Запрос через туннель не прошёл")} —{" "}
                {status.checked_ago} с назад (проверка каждые 15 с).
                {status.alive === false &&
                  (status.check_kind === "internet"
                    ? " Если не пройдёт ~45 с, клиент временно отключит туннель, чтобы не пропал интернет."
                    : " Интернет от туннеля не зависит — туннель остаётся включённым и заработает, когда сервер ответит.")}
              </div>
            )}
            {status?.checkable && status.check_kind === "networks" && (
              <div className="muted" style={{ fontSize: 12, marginTop: 2 }}>
                Проверка: запрос к первым адресам сетей туннеля (роутер/сервер) — ответ или отказ значит, что
                рукопожатие есть и сети за туннелем доступны.
              </div>
            )}
            {status && !status.checkable && (
              <div className="muted" style={{ fontSize: 12, marginTop: 2 }}>
                Проверять нечего: у туннеля нет своих сетей, а интернет идёт мимо него.
              </div>
            )}
            <div className="muted" style={{ fontSize: 13, marginTop: 4 }}>
              Сейчас через туннель: {status?.connections ?? 0} соединений, ↑ {bytes(status?.upload ?? 0)} ↓{" "}
              {bytes(status?.download ?? 0)}
            </div>
            <div style={{ display: "flex", gap: 8, alignItems: "center", marginTop: 8 }}>
              <button className="btn" onClick={doCheck}>
                Проверить связь
              </button>
              <span className="muted" style={{ fontSize: 13 }}>{check}</span>
            </div>
          </>
        ) : active && status?.suspended ? null : active ? (
          <div className="muted">
            «{active.name}» выбран, но не запущен — нажмите «Подключить снова» у туннеля.
          </div>
        ) : (
          <div className="muted">Встроенный WireGuard выключен.</div>
        )}
        <div className="muted" style={{ fontSize: 12, marginTop: 8 }}>
          Ядро не сообщает время последнего рукопожатия, поэтому «Подключён» показывается только после
          ответа через туннель. «Проверить связь» делает такой запрос сразу.
        </div>
        {running && !settings.capture_tun && tunnelNets(running).length > 0 && (
          <div style={{ fontSize: 12, marginTop: 8, color: "var(--warn)" }}>
            Сети за туннелем ({tunnelNets(running).join(", ")}) сейчас доступны только программам,
            которые идут через системный прокси (браузер и т.п.). SSH, RDP, ping и прочие ходят мимо
            прокси — для них включите перехват «TUN» на вкладке «Маршрутизация».
          </div>
        )}
      </div>

      <div className="card" style={{ marginBottom: 18 }}>
        <div style={{ fontWeight: 600, marginBottom: 10 }}>Использование туннеля</div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <button
            className={`btn ${settings.wg_direct_via_tunnel ? "primary" : ""}`}
            onClick={() => patch({ wg_direct_via_tunnel: true })}
          >
            Прямой трафик — через туннель
          </button>
          <button
            className={`btn ${!settings.wg_direct_via_tunnel ? "primary" : ""}`}
            onClick={() => patch({ wg_direct_via_tunnel: false })}
          >
            Прямой трафик — через провайдера
          </button>
        </div>
        <div className="muted" style={{ fontSize: 12, margin: "6px 0 12px" }}>
          «Прямой» — всё, что не идёт через VPN: например, сайты вне сервисов и игры.
          Локальная сеть всегда остаётся локальной. Сервисы «через VPN» работают как раньше.
        </div>
        <label style={{ display: "flex", gap: 10, alignItems: "flex-start" }}>
          <input
            type="checkbox"
            checked={settings.wg_vpn_over_tunnel}
            onChange={(e) => patch({ wg_vpn_over_tunnel: e.target.checked })}
          />
          <span>
            VPN поверх туннеля
            <div className="muted" style={{ fontSize: 12 }}>
              Подключение к VPN-серверу идёт через туннель. Помогает, если ваш провайдер блокирует
              сам VPN-сервер. Медленнее (лишний участок).
            </div>
          </span>
        </label>
      </div>

      <div className="card" style={{ marginBottom: 18 }}>
        <div style={{ fontWeight: 600, marginBottom: 6 }}>Не через туннель</div>
        <div className="muted" style={{ fontSize: 12, marginBottom: 8 }}>
          Выбранные сервисы и сайты идут напрямую через провайдера — мимо туннеля и мимо VPN
          (например, Discord через zapret или игровые серверы, которым важен пинг). Домен включает
          свои поддомены. Работает и без туннеля.
        </div>
        <div style={{ fontSize: 13, marginBottom: 4 }}>Сервисы</div>
        <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginBottom: 12 }}>
          {catalog.map((svc) => {
            const on = settings.provider_services.includes(svc.id);
            const clash = on && vpnServices.includes(svc.id);
            return (
              <label
                key={svc.id}
                title={clash ? "В «Маршрутизации» этот сервис идёт через VPN — отмеченный здесь, он пойдёт напрямую через провайдера, мимо VPN" : undefined}
                style={{ ...fieldStyle, display: "flex", gap: 6, alignItems: "center", fontSize: 13, cursor: "pointer", borderColor: clash ? "var(--warn)" : on ? "var(--ok)" : "var(--border)" }}
              >
                <input
                  type="checkbox"
                  checked={on}
                  onChange={() =>
                    patch({
                      provider_services: on
                        ? settings.provider_services.filter((id) => id !== svc.id)
                        : [...settings.provider_services, svc.id],
                    })
                  }
                />
                <span>{svc.icon}</span>
                {svc.name}
                {clash && <span style={{ color: "var(--warn)" }}> ⚠ мимо VPN</span>}
              </label>
            );
          })}
          {catalog.length === 0 && <span className="muted" style={{ fontSize: 12 }}>каталог сервисов пуст</span>}
        </div>
        <ListEditor
          label="Сайты и адреса"
          placeholder="warframe.com, 1.2.3.4 или 10.0.0.0/8"
          items={settings.provider_list}
          onChange={(v) => patch({ provider_list: v })}
        />
      </div>
    </div>
  );
}

/** Edit a tunnel: the common fields as a form, everything as `.conf` text. */
function TunnelEditor(props: {
  tunnel: WgTunnel;
  editor: React.MutableRefObject<{ dirty: boolean; busy: boolean }>;
  onClose: () => void;
  onSaved: () => void;
}) {
  const [t, setT] = useState<WgTunnel>(props.tunnel);
  const [asText, setAsText] = useState(false);
  const [text, setText] = useState("");
  const [err, setErr] = useState("");
  const [pending, setPending] = useState(false);
  const peer = t.peers[0];
  // Keep separators and partially typed values until conversion or save.
  const [addresses, setAddresses] = useState(t.interface.addresses.join(", "));
  const [dns, setDns] = useState(t.interface.dns.join(", "));
  const [allowed, setAllowed] = useState(peer?.allowed_ips.join(", ") ?? "");
  const list = (v: string) => v.split(",").map(s => s.trim()).filter(Boolean);

  function form(): WgTunnel {
    return {
      ...t, interface: { ...t.interface, addresses: list(addresses), dns: list(dns) },
      peers: t.peers.map((p, i) => i ? p : { ...p, allowed_ips: list(allowed) }),
    };
  }

  async function apply(save: boolean) {
    const editor = props.editor.current;
    if (editor.busy) return;
    editor.busy = true;
    setPending(true);
    setErr("");
    try {
      const draft = asText ? await wgDraftForm(t, text) : form();
      if (save) {
        // One transaction for name and configuration, including text edits.
        await wgUpdate(draft);
        props.onSaved();
      } else if (asText) {
        setT(draft);
        setAddresses(draft.interface.addresses.join(", "));
        setDns(draft.interface.dns.join(", "));
        setAllowed(draft.peers[0]?.allowed_ips.join(", ") ?? "");
        setAsText(false);
      } else {
        setText(await wgDraftText(draft));
        setAsText(true);
      }
    } catch (e) {
      setErr(errorText(e));
    } finally {
      editor.busy = false;
      setPending(false);
    }
  }

  const row = (label: string, el: React.ReactNode) => (
    <label style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 6 }}>
      <span style={{ width: 150, fontSize: 13 }}>{label}</span>
      {el}
    </label>
  );
  const input = (value: string, onChange: (v: string) => void, placeholder = "") => (
    <input
      value={value}
      placeholder={placeholder}
      onChange={(e) => onChange(e.target.value)}
      style={{ ...fieldStyle, flex: 1, minWidth: 0 }}
    />
  );
  const num = (v: string) => (v.trim() === "" ? null : Number(v.replace(/\D/g, "")));
  const setPeer = (p: Partial<typeof peer>) => setT({ ...t, peers: [{ ...peer, ...p }, ...t.peers.slice(1)] });

  return (
    <div className="card" style={{ marginBottom: 18 }}>
      <fieldset disabled={pending} style={{ border: 0, margin: 0, padding: 0, minWidth: 0 }}
        onInput={event => {
          if (!(event.target instanceof HTMLInputElement && event.target.type === "checkbox")) {
            props.editor.current.dirty = true;
          }
        }}>
      <div style={{ fontWeight: 600, marginBottom: 10 }}>Туннель «{props.tunnel.name}»</div>
      {row("Имя", input(t.name, (v) => setT({ ...t, name: v })))}
      <label style={{ display: "flex", gap: 8, alignItems: "center", margin: "6px 0 10px", fontSize: 13 }}>
        <input type="checkbox" checked={asText} onChange={() => void apply(false)} />
        Редактировать как текст .conf (все поля, включая ключи)
      </label>
      {asText ? (
        <textarea
          value={text}
          onChange={(e) => setText(e.target.value)}
          rows={14}
          style={{ ...fieldStyle, width: "100%", fontFamily: "monospace", fontSize: 12 }}
        />
      ) : (
        <>
          {row("Endpoint", input(peer?.endpoint ?? "", (v) => setPeer({ endpoint: v.trim() || null }), "адрес:порт"))}
          {row("Address", input(addresses, setAddresses))}
          {row("DNS", input(dns, setDns, "например 10.6.0.1"))}
          {row("MTU", input(t.interface.mtu?.toString() ?? "", (v) => setT({ ...t, interface: { ...t.interface, mtu: num(v) } }), "по умолчанию"))}
          {row("AllowedIPs", input(allowed, setAllowed))}
          {row(
            "PersistentKeepalive",
            input(peer?.persistent_keepalive?.toString() ?? "", (v) => setPeer({ persistent_keepalive: num(v) }), "выкл."),
          )}
          {t.peers.length > 1 && (
            <div className="muted" style={{ fontSize: 12 }}>
              Пиров: {t.peers.length}. В форме — первый; остальные — в режиме «как текст».
            </div>
          )}
        </>
      )}
      {err && <div style={{ fontSize: 12, marginTop: 6, color: "var(--err)", whiteSpace: "pre-wrap" }}>{err}</div>}
      <div style={{ display: "flex", gap: 8, marginTop: 10 }}>
        <button className="btn primary" onClick={() => void apply(true)}>
          Сохранить
        </button>
        <button className="btn" onClick={props.onClose}>
          Отмена
        </button>
      </div>
      <div className="muted" style={{ fontSize: 12, marginTop: 6 }}>
        Чтобы применить к работающему туннелю — «↻ Перезапустить WG» слева.
      </div>
      </fieldset>
    </div>
  );
}
