import { useEffect, useState, useRef } from "react";
import {
  routingGet,
  routingSetConfig,
  serviceUpsert,
  serviceRemove,
  servicesLibrary,
  servicesLibraryRefresh,
  openUrl,
  coreRestart,
  geoRefresh,
  settingsGet,
  settingsPatch,
  isAdmin,
  relaunchAdmin,
  profilesList,
  recommendServiceServer,
  type Profile,
  type RoutingConfig,
  type Service,
  type ServiceRecommendation,
  type RuleAction,
  type Settings,
} from "../api/backend";
import { useFreshData } from "../hooks/useFreshData";
import { useAppStore } from "../store/appStore";

const ACTIONS: RuleAction[] = ["proxy", "direct", "block"];
const ACTION_LABEL: Record<RuleAction, string> = {
  proxy: "через VPN",
  direct: "напрямую",
  block: "блок",
};
const RECOMMEND_SERVER = "__recommend_server__";

export default function RoutingPage() {
  const status = useAppStore((s) => s.status);
  const [config, setConfig] = useState<RoutingConfig | null>(null);
  const [catalog, setCatalog] = useState<Service[]>([]);
  const [editing, setEditing] = useState<Service | null>(null);
  const [showLibrary, setShowLibrary] = useState(false);
  const [reloadState, setReloadState] = useState<"" | "..." | "ok" | "off">("");
  const [geoState, setGeoState] = useState<"" | "...">("");
  const [geoResult, setGeoResult] = useState<{ ok: boolean; message: string } | null>(null);
  const [geoFrom, setGeoFrom] = useState<"ru" | "antifilter">("ru");
  const [settings, setSettings] = useState<Settings | null>(null);
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const saving = useRef(false);
  const [savingUi, setSavingUi] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [syncResult, setSyncResult] = useState<{ ok: boolean; message: string } | null>(null);
  const [testingService, setTestingService] = useState<string | null>(null);
  const [serverSuggestion, setServerSuggestion] = useState<{
    serviceId: string;
    result?: ServiceRecommendation;
    error?: string;
  } | null>(null);

  async function reload() {
    const snap = await routingGet();
    setConfig(snap.config);
    setCatalog(snap.catalog);
  }
  useEffect(() => {
    reload().catch((e) => useAppStore.getState().setLastError(String(e)));
    settingsGet().then(setSettings).catch(() => setSettings(null));
    profilesList().then(setProfiles).catch(() => setProfiles([]));
  }, []);

  async function setCapture(tun: boolean) {
    if (!settings) return;
    if (tun && !settings.capture_tun) {
      const admin = await isAdmin();
      if (!admin) {
        const ok = window.confirm(
          "Режим TUN перехватывает ВЕСЬ трафик системы (включая приложения, которые игнорируют прокси — например Claude), но требует прав администратора.\n\nПерезапустить приложение от имени администратора?"
        );
        if (ok) {
          await settingsPatch({ capture_tun: true }); // remember the choice
          await relaunchAdmin(); // app exits and relaunches elevated
        }
        return;
      }
    }
    setSettings(await settingsPatch({ capture_tun: tun }));
    if (status === "connected") await reloadProfile();
  }

  useFreshData(async () => {
    if (saving.current) return;
    await reload(); setSettings(await settingsGet()); setProfiles(await profilesList());
  }, ["routing://changed", "settings://changed", "profiles://changed"]);
  useEffect(() => {
    const escape = (e: KeyboardEvent) => { if (e.key === "Escape") { setEditing(null); setShowLibrary(false); } };
    window.addEventListener("keydown", escape);
    return () => window.removeEventListener("keydown", escape);
  }, []);

  // TUN options: saved and applied to the running tunnel right away.
  async function patchTun(p: Partial<Settings>) {
    if (!settings) return;
    setSettings(await settingsPatch(p));
    if (status === "connected") await reloadProfile();
  }

  async function persist(next: RoutingConfig) {
    if (saving.current) return false;
    saving.current = true;
    setSavingUi(true);
    try { await routingSetConfig(next); setConfig(next); return true; }
    catch (e) { useAppStore.getState().setLastError(String(e)); await reload(); return false; }
    finally { saving.current = false; setSavingUi(false); }
  }

  // Apply routing/service changes to the running tunnel without leaving the page.
  async function reloadProfile() {
    if (status !== "connected") {
      setReloadState("off");
      setTimeout(() => setReloadState(""), 1800);
      return;
    }
    setReloadState("...");
    try {
      await coreRestart();
      setReloadState("ok");
    } catch (e) {
      useAppStore.getState().setLastError(String(e));
      setReloadState("");
    }
    setTimeout(() => setReloadState(""), 1800);
  }

  if (!config) return <div className="placeholder">Загрузка…</div>;

  const setMode = (mode: string) => persist({ ...config, mode });
  const selected = config.services;
  const setSelected = (services: typeof selected) => persist({ ...config!, services });
  const serviceEnabled = (id: string) => selected.some((s) => s.id === id);
  const serviceAction = (id: string): RuleAction =>
    selected.find((s) => s.id === id)?.action ?? "proxy";

  function toggleService(id: string) {
    const exists = serviceEnabled(id);
    setSelected(exists ? selected.filter((s) => s.id !== id) : [...selected, { id, action: "proxy" as RuleAction }]);
  }
  const serviceProfile = (id: string): string =>
    selected.find((s) => s.id === id)?.profile ?? "";
  function setServiceProfile(id: string, profile: string) {
    setServerSuggestion(null);
    setSelected(selected.map((s) => (s.id === id ? { ...s, profile: profile || null } : s)));
  }
  function setServiceAction(id: string, action: RuleAction) {
    setSelected(selected.map((s) => (s.id === id ? { ...s, action } : s)));
  }

  async function pickServiceServer(serviceId: string) {
    if (testingService) return;
    setTestingService(serviceId);
    setServerSuggestion(null);
    try {
      setServerSuggestion({ serviceId, result: await recommendServiceServer(serviceId) });
    } catch (e) {
      setServerSuggestion({ serviceId, error: String(e) });
    } finally {
      setTestingService(null);
    }
  }

  async function applyServiceSuggestion(serviceId: string, profileId: string) {
    try {
      const current = await routingGet();
      const service = current.config.services.find((item) => item.id === serviceId);
      const available = (await profilesList()).some((profile) => profile.id === profileId);
      if (current.config.mode !== "rule" || service?.action !== "proxy" || !available) {
        setServerSuggestion({ serviceId, error: "Сервис или сервер изменился. Запустите подбор снова." });
        return;
      }
      if (await persist({ ...current.config, services: current.config.services.map((item) =>
        item.id === serviceId ? { ...item, profile: profileId } : item
      ) })) {
        setServerSuggestion(null);
        await reloadProfile();
      }
    } catch (e) {
      setServerSuggestion({ serviceId, error: String(e) });
    }
  }

  async function refreshLists(from: "ru" | "antifilter") {
    setGeoFrom(from);
    setGeoState("...");
    setGeoResult(null);
    try {
      setGeoResult(await geoRefresh());
    } catch (e) {
      setGeoResult({ ok: false, message: String(e) });
    }
    setGeoState("");
  }

  // Одна кнопка на карточку, скачивает все включённые списки (RU и antifilter).
  const anyLists = !!config.region || config.antifilter;
  const refreshButton = (from: "ru" | "antifilter", title: string) => (
    <button className="btn" style={{ padding: "4px 10px" }} disabled={!anyLists || geoState === "..."} onClick={() => refreshLists(from)} title={title}>
      {geoState === "..." && geoFrom === from ? "Скачиваю…" : "↻ Обновить списки"}
    </button>
  );

  const refreshResult = (from: "ru" | "antifilter") => geoFrom === from && geoResult && (
    <div
      style={{
        fontSize: 12,
        marginBottom: 10,
        color: geoResult.ok ? "var(--ok)" : "var(--err)",
        wordBreak: "break-word",
      }}
    >
      {geoResult.ok ? "✓ " : "✕ "}
      {geoResult.message}
    </div>
  );

  async function saveService(svc: Service) {
    await serviceUpsert(svc);
    setEditing(null);
    await reload();
  }
  async function addFromLibrary(svc: Service) {
    await serviceUpsert(svc);
    await reload();
  }
  async function removeFromCatalog(id: string) {
    if (!window.confirm("Удалить сервис из каталога?")) return;
    await serviceRemove(id);
    await reload();
  }
  // The library was applied to the user's services: show them and use them right away.
  async function afterSync(changed: boolean) {
    if (!changed) return;
    await reload();
    if (status === "connected") await reloadProfile();
  }
  async function syncServices() {
    setSyncing(true);
    setSyncResult(null);
    try {
      const r = await servicesLibraryRefresh();
      setSyncResult({ ok: r.ok, message: r.message });
      await afterSync(r.changed);
    } catch (e) {
      setSyncResult({ ok: false, message: String(e) });
    }
    setSyncing(false);
  }

  const reloadLabel =
    reloadState === "..."
      ? "Применяю…"
      : reloadState === "ok"
      ? "Применено ✓"
      : reloadState === "off"
      ? "VPN выключен"
      : "↻ Перезагрузить профиль";

  return (
    <fieldset disabled={savingUi} style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
        <h1 className="page-title">Маршрутизация</h1>
        <button
          className="btn"
          onClick={reloadProfile}
          disabled={reloadState === "..."}
          title="Применить изменения сервисов/правил к активному подключению"
        >
          {reloadLabel}
        </button>
      </div>

      <div className="card" style={{ marginBottom: 16 }}>
        <div style={{ fontWeight: 600, marginBottom: 10 }}>Режим</div>
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          {[
            { v: "global", l: "Global — всё через VPN" },
            { v: "direct", l: "Direct — всё напрямую" },
            { v: "rule", l: "Rule — по правилам" },
          ].map((m) => (
            <button
              key={m.v}
              className={`btn ${config.mode === m.v ? "primary" : ""}`}
              disabled={savingUi}
              onClick={() => setMode(m.v)}
            >
              {m.l}
            </button>
          ))}
        </div>
        <div className="muted" style={{ fontSize: 11, marginTop: 8 }}>
          Что реально попадёт в туннель, зависит от «Перехвата трафика» ниже.
        </div>
      </div>

      <div className="card" style={{ marginBottom: 16 }}>
        <div style={{ fontWeight: 600, marginBottom: 10 }}>Перехват трафика</div>
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          <button
            className={`btn ${settings && !settings.capture_tun ? "primary" : ""}`}
            onClick={() => setCapture(false)}
          >
            Системный прокси
          </button>
          <button
            className={`btn ${settings && settings.capture_tun ? "primary" : ""}`}
            onClick={() => setCapture(true)}
          >
            TUN — весь трафик
          </button>
        </div>
        <div className="muted" style={{ fontSize: 12, marginTop: 8 }}>
          <b>Системный прокси</b> — через VPN идут только приложения, читающие системный
          прокси (браузеры и т.п.). <b>TUN</b> — виртуальная сетевая карта ловит ВЕСЬ трафик,
          включая упрямые приложения (Claude, Telegram, игры). TUN требует прав администратора
          (запрос появится при включении).
        </div>
        {settings?.capture_tun && (
          <label style={{ display: "flex", gap: 10, alignItems: "flex-start", marginTop: 10 }}>
            <input
              type="checkbox"
              checked={settings.tun_system_proxy}
              onChange={(e) => patchTun({ tun_system_proxy: e.target.checked })}
            />
            <span>
              Включить системный прокси тоже
              <div className="muted" style={{ fontSize: 12 }}>
                Программы, читающие системный прокси, пойдут в клиент, а не в прокси, оставленный
                другим VPN-клиентом. Некоторые программы с системным прокси не работают
                (например, «Мир танков» вечно висит на «Подключение…») — тогда выключите.
              </div>
            </span>
          </label>
        )}
        {settings?.capture_tun && settings.experimental && (
          <label style={{ display: "flex", gap: 10, alignItems: "flex-start", marginTop: 10 }}>
            <input
              type="checkbox"
              checked={settings.udp_independent_nat}
              onChange={(e) => patchTun({ udp_independent_nat: e.target.checked })}
            />
            <span>
              UDP для игр (независимый NAT)
              <div className="muted" style={{ fontSize: 12 }}>
                Один внешний порт на сокет игры — тест NAT в играх (Warframe и др.) показывает
                «умеренный» вместо «строгого». UDP в TUN становится чуть медленнее.
              </div>
            </span>
          </label>
        )}
      </div>

      {config.mode === "rule" && (
        <>
          {/* Services */}
          <div className="card" style={{ marginBottom: 16 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
              <div style={{ fontWeight: 600 }}>Сервисы</div>
              <div style={{ display: "flex", gap: 8 }}>
                <button className="btn" style={{ padding: "4px 10px" }} onClick={() => setShowLibrary(true)}>
                  📚 Из библиотеки
                </button>
                <button className="btn" style={{ padding: "4px 10px" }} onClick={() => setEditing({ id: "", name: "", icon: "🔧", domains: [], ip_cidrs: [] })}>
                  ＋ Свой сервис
                </button>
                <button
                  className="btn"
                  style={{ padding: "4px 10px" }}
                  disabled={syncing}
                  onClick={syncServices}
                  title="Скачать библиотеку с GitHub: новые сервисы появятся в библиотеке, изменённые обновятся (ваши правки сохраняются), убранные из библиотеки удалятся. Свои сервисы не трогаются."
                >
                  {syncing ? "Обновляю…" : "↻ Обновить сервисы"}
                </button>
              </div>
            </div>
            {syncResult && (
              <div
                style={{
                  fontSize: 12,
                  marginBottom: 10,
                  color: syncResult.ok ? "var(--ok)" : "var(--err)",
                  wordBreak: "break-word",
                }}
              >
                {syncResult.ok ? "✓ " : "✕ "}
                {syncResult.message}
              </div>
            )}
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(230px, 1fr))", gap: 10 }}>
              {catalog.map((svc) => {
                const on = serviceEnabled(svc.id);
                return (
                  <div
                    key={svc.id}
                    style={{
                      border: on ? "1px solid var(--accent)" : "1px solid var(--border)",
                      background: on ? "var(--bg-2)" : "var(--bg-1)",
                      borderRadius: 10,
                      padding: 10,
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <span style={{ fontSize: 18 }}>{svc.icon}</span>
                      <span style={{ fontWeight: 550, flex: 1 }}>{svc.name}</span>
                      <input type="checkbox" checked={on} onChange={() => toggleService(svc.id)} />
                    </div>
                    <div className="muted" style={{ fontSize: 11, margin: "6px 0" }}>
                      {svc.domains.length} доменов · {svc.ip_cidrs.length} IP
                      {svc.geosite && (
                        <span title={`Плюс полный обновляемый список geosite-${svc.geosite} (скачивается автоматически)`}>
                          {" "}· + полный список
                        </span>
                      )}
                    </div>
                    <div style={{ display: "flex", gap: 6 }}>
                      <select
                        value={serviceAction(svc.id)}
                        disabled={!on}
                        onChange={(e) => setServiceAction(svc.id, e.target.value as RuleAction)}
                        style={selStyle}
                      >
                        {ACTIONS.map((a) => (
                          <option key={a} value={a}>{ACTION_LABEL[a]}</option>
                        ))}
                      </select>
                      <button className="btn" style={{ padding: "3px 8px" }} onClick={() => setEditing(svc)}>
                        Изм.
                      </button>
                    </div>
                    {on && serviceAction(svc.id) === "proxy" && profiles.length > 1 && (
                      <select
                        value={serviceProfile(svc.id)}
                        onChange={(e) => e.target.value === RECOMMEND_SERVER
                          ? void pickServiceServer(svc.id)
                          : setServiceProfile(svc.id, e.target.value)}
                        style={{ ...selStyle, width: "100%", marginTop: 6, fontSize: 12 }}
                        title="Через какой сервер пускать этот сервис"
                      >
                        <option value="">сервер: активный профиль</option>
                        <option value={RECOMMEND_SERVER} disabled={testingService !== null}>Подобрать сервер…</option>
                        {profiles.map((p) => (
                          <option key={p.id} value={p.id}>сервер: {p.name}</option>
                        ))}
                      </select>
                    )}
                    {on && serviceAction(svc.id) === "proxy" && testingService === svc.id && (
                      <div className="muted" role="status" style={{ marginTop: 6 }}>Проверяю до 6 серверов…</div>
                    )}
                    {on && serviceAction(svc.id) === "proxy" && serverSuggestion?.serviceId === svc.id && (
                      <div style={{ marginTop: 8 }}>
                        {serverSuggestion.error && <div role="status">{serverSuggestion.error}</div>}
                        {serverSuggestion.result && (
                          <>
                            <strong>{serverSuggestion.result.profile_name}</strong>
                            <div className="muted" style={{ fontSize: 12 }}>
                              Загрузка 256 КиБ за {serverSuggestion.result.download_ms} мс · прошли тест {serverSuggestion.result.passed} из {serverSuggestion.result.tested}
                              {!serverSuggestion.result.service_checked && " · у сервиса нет веб-адреса для проверки"}
                            </div>
                            {status === "connected" && <div className="muted" style={{ fontSize: 12 }}>При применении VPN переподключится.</div>}
                            <button className="btn" onClick={() => void applyServiceSuggestion(svc.id, serverSuggestion.result!.profile_id)}>
                              Применить для {svc.name}
                            </button>
                          </>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          {/* Region / geo */}
          <div className="card" style={{ marginBottom: 16 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
              <div style={{ fontWeight: 600 }}>Российские сайты</div>
              {refreshButton("ru", "Скачать свежие списки (через VPN, при неудаче — напрямую). Старые списки остаются, если скачать не удалось.")}
            </div>
            {refreshResult("ru")}
            <label style={{ display: "flex", gap: 10, alignItems: "flex-start" }}>
              <input
                type="checkbox"
                checked={config.region === "ru"}
                onChange={(e) =>
                  persist({ ...config, region: e.target.checked ? "ru" : null, geo_action: "direct" })
                }
              />
              <span>
                Российские сайты — мимо VPN (напрямую)
                <div className="muted" style={{ fontSize: 12 }}>
                  Банки, госуслуги и прочие RU-ресурсы идут в обход туннеля (списки
                  geosite-category-ru / geoip-ru). Остальной трафик — по правилу ниже.
                  Списки скачиваются через VPN и кэшируются (обновляются раз в сутки).
                </div>
              </span>
            </label>
          </div>

          {/* Antifilter */}
          <div className="card" style={{ marginBottom: 16 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
              <div style={{ fontWeight: 600 }}>Antifilter</div>
              {refreshButton("antifilter", "Скачать свежие списки (через VPN, при неудаче — напрямую). Старые списки остаются, если скачать не удалось.")}
            </div>
            {refreshResult("antifilter")}
            <label style={{ display: "flex", gap: 10, alignItems: "flex-start" }}>
              <input
                type="checkbox"
                checked={config.antifilter}
                onChange={(e) => persist({ ...config, antifilter: e.target.checked })}
              />
              <span>
                Списки с сайта <ExtLink url="https://antifilter.download/">antifilter.download</ExtLink> — через VPN
                <div className="muted" style={{ fontSize: 12 }}>
                  Заблокированное в России: домены, отобранные сообществом, и заблокированные
                  IP-подсети (allyouneed). Идут через туннель раньше российских сайтов, поэтому
                  заблокированный .ru-сайт тоже пойдёт через VPN. Сервисов, которые сами закрыты
                  для России (Duolingo, Fandom), и замедленного YouTube в списках нет — включите
                  их в «Сервисах». Списки скачиваются через VPN и кэшируются (обновляются раз в сутки).
                </div>
              </span>
            </label>
          </div>

          {/* Unmatched */}
          <div className="card">
            <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
              <span style={{ fontWeight: 600 }}>Остальной трафик:</span>
              <select value={config.final_action} onChange={(e) => persist({ ...config, final_action: e.target.value as RuleAction })} style={selStyle}>
                {ACTIONS.filter((a) => a !== "block").map((a) => (
                  <option key={a} value={a}>{ACTION_LABEL[a]}</option>
                ))}
              </select>
            </div>
          </div>
        </>
      )}

      {editing && (
        <ServiceEditor
          initial={editing}
          onCancel={() => setEditing(null)}
          onSave={saveService}
          onDelete={editing.id ? async () => { if (!window.confirm("Удалить сервис?")) return; await serviceRemove(editing.id); setEditing(null); await reload(); } : undefined}
        />
      )}

      {showLibrary && (
        <LibraryModal
          catalog={catalog}
          onAdd={addFromLibrary}
          onRemove={removeFromCatalog}
          onSynced={afterSync}
          onClose={() => setShowLibrary(false)}
        />
      )}
    </fieldset>
  );
}

/** Ссылка, которая открывается в браузере пользователя, а не внутри окна приложения. */
function ExtLink({ url, children }: { url: string; children: React.ReactNode }) {
  return (
    <a
      href={url}
      onClick={(e) => {
        e.preventDefault();
        openUrl(url).catch(console.error);
      }}
      style={{ color: "var(--accent)", cursor: "pointer" }}
    >
      {children}
    </a>
  );
}

const selStyle: React.CSSProperties = {
  background: "var(--bg-2)",
  border: "1px solid var(--border)",
  borderRadius: 8,
  color: "var(--text-0)",
  padding: "6px 8px",
};
const inputStyle: React.CSSProperties = { ...selStyle };

function LibraryModal({
  catalog,
  onAdd,
  onRemove,
  onSynced,
  onClose,
}: {
  catalog: Service[];
  onAdd: (s: Service) => void;
  onRemove: (id: string) => void;
  onSynced: (changed: boolean) => Promise<void>;
  onClose: () => void;
}) {
  const [lib, setLib] = useState<Service[]>([]);
  const [q, setQ] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [refreshMsg, setRefreshMsg] = useState<{ ok: boolean; text: string } | null>(null);

  const refresh = async () => {
    setRefreshing(true);
    setRefreshMsg(null);
    try {
      const r = await servicesLibraryRefresh();
      setRefreshMsg({ ok: r.ok, text: r.message });
      setLib(await servicesLibrary());
      await onSynced(r.changed);
    } catch (e) {
      setRefreshMsg({ ok: false, text: String(e) });
    } finally {
      setRefreshing(false);
    }
  };

  useEffect(() => {
    servicesLibrary().then(setLib).catch(console.error);
  }, []);

  const catalogIds = new Set(catalog.map((s) => s.id));
  const needle = q.trim().toLowerCase();
  const match = (s: Service) =>
    !needle ||
    s.name.toLowerCase().includes(needle) ||
    s.domains.some((d) => d.toLowerCase().includes(needle));

  // Added services (removable) go on top; the rest of the library below.
  const added = catalog.filter(match);
  const addable = lib.filter((s) => !catalogIds.has(s.id) && match(s));

  const row = (s: Service, isAdded: boolean) => (
    <div
      key={(isAdded ? "a-" : "l-") + s.id}
      style={{
        display: "flex",
        alignItems: "center",
        gap: 10,
        padding: "8px 10px",
        border: "1px solid var(--border)",
        borderRadius: 8,
      }}
    >
      <span style={{ fontSize: 18 }}>{s.icon}</span>
      <div style={{ flex: 1 }}>
        <div style={{ fontWeight: 550 }}>{s.name}</div>
        <div className="muted" style={{ fontSize: 11 }}>
          {s.domains.slice(0, 3).join(", ")}
          {s.domains.length > 3 ? "…" : ""}
        </div>
      </div>
      {isAdded ? (
        <button
          className="btn"
          style={{ padding: "4px 12px", color: "var(--err)", borderColor: "var(--err)" }}
          onClick={() => onRemove(s.id)}
        >
          Убрать
        </button>
      ) : (
        <button className="btn primary" style={{ padding: "4px 12px" }} onClick={() => onAdd(s)}>
          Добавить
        </button>
      )}
    </div>
  );

  return (
    <div style={overlay}>
      <div className="card" style={{ width: 560, maxHeight: "86vh", display: "flex", flexDirection: "column" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
          <div style={{ fontWeight: 600 }}>Библиотека сервисов</div>
          <div style={{ display: "flex", gap: 6 }}>
            <button
              className="btn"
              style={{ padding: "3px 10px" }}
              onClick={refresh}
              disabled={refreshing}
              title="Список обновляется сам при запуске и после подключения, не чаще раза в 6 часов"
            >
              {refreshing ? "Обновление…" : "Обновить список"}
            </button>
            <button className="btn" style={{ padding: "3px 10px" }} onClick={onClose}>✕</button>
          </div>
        </div>
        {refreshMsg && (
          <div
            className={refreshMsg.ok ? "muted" : undefined}
            style={{ fontSize: 12, marginBottom: 10, color: refreshMsg.ok ? undefined : "var(--err)" }}
          >
            {refreshMsg.text}
          </div>
        )}
        <input
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="Поиск по названию или домену…"
          style={{ ...inputStyle, width: "100%", marginBottom: 12 }}
          autoFocus
        />
        <div style={{ overflow: "auto", display: "flex", flexDirection: "column", gap: 6 }}>
          {added.length > 0 && (
            <div className="muted" style={{ fontSize: 11, textTransform: "uppercase", letterSpacing: 0.5 }}>
              Добавленные
            </div>
          )}
          {added.map((s) => row(s, true))}
          {addable.length > 0 && (
            <div className="muted" style={{ fontSize: 11, textTransform: "uppercase", letterSpacing: 0.5, marginTop: 6 }}>
              Библиотека
            </div>
          )}
          {addable.map((s) => row(s, false))}
          {added.length === 0 && addable.length === 0 && (
            <div className="muted" style={{ padding: 20 }}>Ничего не найдено.</div>
          )}
        </div>
      </div>
    </div>
  );
}

function ServiceEditor({
  initial,
  onCancel,
  onSave,
  onDelete,
}: {
  initial: Service;
  onCancel: () => void;
  onSave: (s: Service) => void;
  onDelete?: () => void;
}) {
  const [name, setName] = useState(initial.name);
  const [icon, setIcon] = useState(initial.icon);
  const [domains, setDomains] = useState(initial.domains.join("\n"));
  const [ips, setIps] = useState(initial.ip_cidrs.join("\n"));

  function save() {
    const id = initial.id || name.trim().toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || `svc-${Date.now()}`;
    onSave({
      ...initial,
      id,
      name: name.trim() || id,
      icon: icon.trim() || "🔧",
      domains: domains.split("\n").map((s) => s.trim()).filter(Boolean),
      ip_cidrs: ips.split("\n").map((s) => s.trim()).filter(Boolean),
    });
  }

  return (
    <div style={overlay}>
      <div className="card" style={{ width: 520, maxHeight: "86vh", overflow: "auto" }}>
        <div style={{ fontWeight: 600, marginBottom: 12 }}>
          {initial.id ? "Редактирование сервиса" : "Новый сервис"}
        </div>
        <div style={{ display: "flex", gap: 8, marginBottom: 10 }}>
          <input value={icon} onChange={(e) => setIcon(e.target.value)} style={{ ...inputStyle, width: 60, textAlign: "center" }} />
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Название" style={{ ...inputStyle, flex: 1 }} />
        </div>
        <div className="muted" style={{ fontSize: 12, marginBottom: 4 }}>Домены (по одному в строке):</div>
        <textarea value={domains} onChange={(e) => setDomains(e.target.value)} style={{ ...inputStyle, width: "100%", height: 140, fontFamily: "Consolas, monospace" }} />
        <div className="muted" style={{ fontSize: 12, margin: "10px 0 4px" }}>IP / CIDR (по одному в строке):</div>
        <textarea value={ips} onChange={(e) => setIps(e.target.value)} style={{ ...inputStyle, width: "100%", height: 90, fontFamily: "Consolas, monospace" }} />
        <div style={{ display: "flex", gap: 8, marginTop: 14, justifyContent: "flex-end" }}>
          {onDelete && <button className="btn" style={{ marginRight: "auto" }} onClick={onDelete}>Удалить</button>}
          <button className="btn" onClick={onCancel}>Отмена</button>
          <button className="btn primary" onClick={save}>Сохранить</button>
        </div>
      </div>
    </div>
  );
}

const overlay: React.CSSProperties = {
  position: "fixed",
  inset: 0,
  background: "rgba(0,0,0,0.5)",
  display: "flex",
  alignItems: "center",
  justifyContent: "center",
  zIndex: 50,
};
