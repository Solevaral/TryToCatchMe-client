import { useListPage } from "./useListPage";
import { useState, useCallback, useRef } from "react";
import { readText, writeText } from "@tauri-apps/plugin-clipboard-manager";
import { useFreshData } from "../hooks/useFreshData";
import { prunePings, scanProfiles, useProfileJobs } from "../store/profileJobs";
import { useLogStore } from "../store/logStore";
import { useConnection } from "../hooks/useConnection";
import {
  profilesList,
  profilesActive,
  profilesImport,
  profilesRemove,
  profilesSetActive,
  settingsGet,
  settingsPatch,
  subscriptionsList,
  subscriptionUpdate,
  subscriptionRemove,
  subscriptionSetAuto,
  type Profile,
  type Subscription,
  type ImportResult,
  type Settings,
} from "../api/backend";

const PROTO_ICON: Record<string, string> = {
  vless: "🛡",
  vmess: "🔷",
  shadowsocks: "🧦",
  trojan: "🐴",
  hysteria2: "⚡",
  wireguard: "🔺",
};

type StartupOptions = Pick<Settings, "startup_ping" | "startup_update">;

/** "tcp · reality · vision" — what the profile actually uses, at a glance. */
function transportLabel(p: Profile): string {
  const ob = p.outbound;
  const parts = [ob?.transport?.type ?? (p.protocol === "hysteria2" ? "quic" : "tcp")];
  if (ob?.tls?.reality?.enabled) parts.push("reality");
  else if (ob?.tls?.enabled) parts.push("tls");
  if (ob?.flow) parts.push(ob.flow.replace("xtls-rprx-", ""));
  return parts.join(" · ");
}

function formatBytes(n: number): string {
  const gb = n / 1024 ** 3;
  return gb >= 1 ? `${gb.toFixed(1)} ГБ` : `${(n / 1024 ** 2).toFixed(0)} МБ`;
}

/** "Использовано 107.2 ГБ из ∞ · до 30.04.2027 · обновлено 14:05" */
function subscriptionLabel(s: Subscription, count: number): string {
  const parts = [`серверов: ${count}`];
  if (s.info) {
    const used = formatBytes(s.info.upload + s.info.download);
    parts.push(`трафик ${used} из ${s.info.total ? formatBytes(s.info.total) : "∞"}`);
    if (s.info.expire) parts.push(`до ${new Date(s.info.expire * 1000).toLocaleDateString()}`);
  }
  if (s.updated_at) parts.push(`обновлено ${new Date(s.updated_at * 1000).toLocaleString()}`);
  return parts.join(" · ");
}

export default function ProfilesPage() {
  const { status, toggle, restart, disconnect, connected, busy } = useConnection();
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [subscriptions, setSubscriptions] = useState<Subscription[]>([]);
  const [openSubscriptionId, setOpenSubscriptionId] = useState<string | null>(null);
  const [savingAuto, setSavingAuto] = useState(false);
  const selecting = useRef(false);
  const importDialog = useRef<HTMLDialogElement>(null);
  const [importDraft, setImportDraft] = useState("");
  const [importing, setImporting] = useState(false);
  const importPending = useRef(false);
  const [updating, setUpdating] = useState<string | null>(null);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string>("");
  const [startup, setStartup] = useState<StartupOptions | null>(null);
  const { scan, pings, timestamps, starting, updating: autoUpdating } = useProfileJobs();
  const pinging = scan !== null;
  const [search, setSearch] = useState("");
  const [sortPing, setSortPing] = useState(false);
  const subscription = subscriptions.find((s) => s.id === openSubscriptionId);
  const scope = subscription?.id ?? null;
  const visibleProfiles = profiles.filter((p) => (p.subscription ?? null) === scope);
  const pingAt = timestamps.get(scope);

  async function pingAll() {
    setNotice("");
    try { await scanProfiles(scope, visibleProfiles); }
    catch (e) { setNotice(String(e)); }
  }

  async function setStartupOption(key: keyof StartupOptions, enabled: boolean) {
    setSavingAuto(true);
    try { setStartup(await settingsPatch({ [key]: enabled })); }
    catch (e) { setNotice(String(e)); }
    finally { setSavingAuto(false); }
  }

  const refresh = useCallback(async () => {
    const [list, active, subs] = await Promise.all([
      profilesList(),
      profilesActive(),
      subscriptionsList(),
    ]);
    prunePings(list);
    setProfiles(list);
    setActiveId(active);
    setSubscriptions(subs);
    setOpenSubscriptionId((current) => subs.some((s) => s.id === current) ? current : null);
    return active;
  }, []);

  /** Log and summarize an import / subscription update; reconnect if the active server changed. */
  async function report(res: ImportResult) {
    const active = await refresh();
    const log = useLogStore.getState().add;
    res.added.forEach((p) => log("app", `Импортирован профиль «${p.name}» (${transportLabel(p)})`));
    res.errors.forEach((err) => log("warning", `Ссылка не импортирована — ${err}`));
    const parts: string[] = [];
    if (res.skipped_duplicates) parts.push(`Пропущено дубликатов: ${res.skipped_duplicates}`);
    if (res.added.length) parts.push(`Добавлено: ${res.added.length}`);
    if (res.errors.length)
      parts.push(`Не импортировано: ${res.errors.length} — первая причина: ${res.errors[0]} (все причины — во вкладке «Логи»)`);
    setNotice(parts.join(" · ") || "Ничего не найдено");
    // The active server's settings changed or it left the list — apply right away.
    if (res.active_changed && connected) {
      if (active) await restart();
      else await disconnect();
    }
  }

  useFreshData(async () => { await refresh().catch((e) => setNotice(String(e))); }, ["profiles://changed"]);

  useFreshData(async () => { setStartup(await settingsGet()); }, ["settings://changed"]);

  async function importText(text: string) {
    if (importPending.current) return;
    if (!text || !text.trim()) {
      setNotice("Буфер обмена пуст или не содержит ссылок");
      return;
    }
    importPending.current = true;
    setImporting(true);
    setNotice("Импортирую профили…");
    try {
      const result = await profilesImport(text);
      await report(result);
      if (!result.errors.length && (result.added.length || result.skipped_duplicates)) {
        setImportDraft("");
        importDialog.current?.close();
      }
    } catch (e) {
      setNotice(String(e));
    } finally {
      importPending.current = false;
      setImporting(false);
    }
  }

  async function updateSubscription(id: string) {
    setUpdating(id);
    setNotice("Обновляю подписку…");
    try {
      await report(await subscriptionUpdate(id));
    } catch (e) {
      setNotice(String(e));
    } finally {
      setUpdating(null);
    }
  }

  async function removeSubscription(s: Subscription) {
    if (!window.confirm(`Удалить подписку «${s.name}» вместе с её серверами?`)) return;
    try {
      const removesActive = profiles.some((p) => p.id === activeId && p.subscription === s.id);
      await subscriptionRemove(s.id);
      await refresh();
      if (removesActive && connected) await disconnect();
    } catch (e) {
      setNotice(String(e));
    }
  }

  function openSubscription(id: string | null) {
    setOpenSubscriptionId(id);
    setSearch("");
    setNotice("");
  }

  async function setSubscriptionAuto(id: string, enabled: boolean) {
    setSavingAuto(true);
    try {
      await subscriptionSetAuto(id, enabled);
      await refresh();
    } catch (e) {
      setNotice(String(e));
    } finally {
      setSavingAuto(false);
    }
  }

  async function pasteFromClipboard() {
    try {
      const text = await readText();
      await importText(text ?? "");
    } catch (e) {
      setNotice("Не удалось прочитать буфер: " + String(e));
    }
  }


  async function selectActive(id: string) {
    if (id === activeId || busy || selecting.current) return;
    selecting.current = true;
    try {
      await profilesSetActive(id);
      setActiveId(id);
      // Apply immediately — otherwise the tunnel keeps using the old server.
      if (connected) await restart();
    } catch (e) {
      setNotice(String(e));
    } finally { selecting.current = false; }
  }

  async function remove(id: string) {
    if (!window.confirm("Удалить профиль?")) return;
    try {
      await profilesRemove(id);
      const active = await refresh();
      if (id === activeId && connected) {
        if (active) await restart();
        else await disconnect();
      }
    } catch (e) {
      setNotice(String(e));
    }
  }

  const active = (subscription ? visibleProfiles : profiles).find((p) => p.id === activeId);
  const activeSubscription = subscriptions.find((s) => s.id === active?.subscription);
  const filtered = visibleProfiles.filter((p) => `${p.name} ${p.protocol} ${p.server}`.toLowerCase().includes(search.toLowerCase()));
  const pingMs = (p: Profile) => {
    const result = pings[p.id];
    return result && result.status !== "fail" ? result.ms : Number.MAX_SAFE_INTEGER;
  };
  if (sortPing) filtered.sort((a, b) => pingMs(a) - pingMs(b));

  const servers = useListPage(filtered, 6, JSON.stringify([scope, search, sortPing]));
  const subs = useListPage(subscriptions, 3, "subscriptions");
  return (
    <div key={scope ?? "personal"} className="page-enter">
      {subscription && (
        <button className="btn" style={{ marginBottom: 12 }} onClick={() => openSubscription(null)}>← Назад</button>
      )}
      <h1 className="page-title">{subscription?.name ?? "Профили"}</h1>

      <div className="card" style={{ marginBottom: 18 }}>
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 16,
          }}
        >
          <div>
            <div style={{ fontWeight: 600, marginBottom: 4 }}>Выбранный профиль</div>
            <div className="muted">
              {active
                ? `${PROTO_ICON[active.protocol] ?? "•"} ${active.name} — ${active.server}:${active.port} (${transportLabel(active)})${!subscription && activeSubscription ? ` · ${activeSubscription.name}` : ""}`
                : subscription ? "Выберите сервер этой подписки" : "Профиль не выбран"}
            </div>
          </div>
          <button
            className={`btn connection-button ${connected ? "" : "primary"}`}
            onClick={() => toggle()}
            disabled={busy || (!active && (!!subscription || !connected))}
            title={status === "error" ? "Причина ошибки — под статусом слева и во вкладке «Логи»" : undefined}
          >
            {connected ? "Отключить" : busy ? "Подключение…" : "Подключить"}
          </button>
        </div>
      </div>

      <div style={{ display: "flex", gap: 10, marginBottom: 12 }}>
        {!subscription && <button className="btn" onClick={() => { setNotice(""); importDialog.current?.showModal(); }} disabled={importing}>
          ＋ Добавить сервер
        </button>}
        {!subscription && <button className="btn" onClick={pasteFromClipboard} disabled={importing}>
          📋 Вставить из буфера
        </button>}
        <button className="btn" onClick={pingAll} disabled={starting || pinging || updating !== null || visibleProfiles.length === 0}>
          {pinging ? "Пинг…" : "📶 Пинг"}
        </button>
      </div>

      <dialog ref={importDialog} className="card import-dialog" aria-labelledby="import-label" onCancel={e => { if (importing) e.preventDefault(); }}>
        <form onSubmit={(event) => {
          event.preventDefault();
          void importText(importDraft);
        }}>
          <label htmlFor="import-text" id="import-label">Ссылка на сервер, подписка или конфиг</label>
          <textarea id="import-text" disabled={importing} autoFocus value={importDraft} onChange={(event) => setImportDraft(event.target.value)} spellCheck={false} />
          {notice && <div role="status" style={{ overflowWrap: "anywhere" }}>{notice}</div>}
          <div className="import-actions">
            <button type="button" className="btn" disabled={importing} onClick={() => { setImportDraft(""); importDialog.current?.close(); }}>Отмена</button>
            <button type="submit" className="btn primary" disabled={!importDraft.trim() || importing}>Импортировать</button>
          </div>
        </form>
      </dialog>

      {autoUpdating && <div className="muted" role="status">Обновляю подписку при запуске…</div>}
      {pinging && (
        <div className="muted" style={{ marginBottom: 12, fontSize: 13 }}>
          {scan.scope !== scope && "Другая группа · "}Проверено {Object.keys(scan.results).length} из {Object.keys(scan.measured).length} · напрямую, мимо активного VPN
        </div>
      )}

      {notice && (
        <div className="muted" style={{ marginBottom: 12, fontSize: 13 }}>
          {notice} <button className="btn" onClick={() => setNotice("")} aria-label="Закрыть сообщение">✕</button>
        </div>
      )}

      {subscription && (
        <div className="card subscription-controls">
          <div className="subscription-options">
            <label title="Менять сервер внутри этой подписки при потере связи">
              <input type="checkbox" checked={subscription.auto_switch} disabled={savingAuto}
                onChange={(event) => void setSubscriptionAuto(subscription.id, event.target.checked)} />
              Автосмена сервера
            </label>
            <label title="При запуске TTCM обновлять все подписки">
              <input type="checkbox" checked={startup?.startup_update ?? false} disabled={!startup || savingAuto}
                onChange={(event) => void setStartupOption("startup_update", event.target.checked)} />
              Обновлять при запуске
            </label>
            <label title="При запуске TTCM проверять все подписки после обновления">
              <input type="checkbox" checked={startup?.startup_ping ?? false} disabled={!startup || savingAuto}
                onChange={(event) => void setStartupOption("startup_ping", event.target.checked)} />
              Пинг при запуске
            </label>
          </div>
          <div className="muted subscription-details">{subscriptionLabel(subscription, visibleProfiles.length)}</div>
          <button className="btn" disabled={starting || pinging || updating !== null} onClick={() => updateSubscription(subscription.id)}>
            {updating === subscription.id || autoUpdating === subscription.id ? "Обновление…" : "Обновить"}
          </button>
          <button className="btn" disabled={starting || pinging || updating !== null || savingAuto} onClick={() => removeSubscription(subscription)}>Удалить</button>
        </div>
      )}

      {!subscription && subscriptions.length > 0 && (
        <div className="card" style={{ padding: 6, marginBottom: 12 }}>
          <h2 className="profile-section-title">Подписки</h2>
          {subscriptions.length > 3 && subs.pager}
          {subs.rows.map((s) => (
            <button
              key={s.id}
              className="btn subscription-open"
              onClick={() => openSubscription(s.id)}
            >
              <span className="subscription-open-label">
                <strong>{s.name}</strong>
                <span className="muted">
                  {subscriptionLabel(s, profiles.filter((p) => p.subscription === s.id).length)}
                </span>
              </span>
              <span aria-hidden="true">›</span>
            </button>
          ))}
        </div>
      )}

      <h2 className="profile-section-title">{subscription ? "Серверы подписки" : "Мои серверы"}</h2>
      <div className="program-line list-tools">
      {(visibleProfiles.length > 6 || search) && <input type="search" placeholder="Поиск профиля…" value={search} onChange={(e) => setSearch(e.target.value)} />}
      {visibleProfiles.length > 1 && <button className="btn" onClick={() => setSortPing((v) => !v)}>{sortPing ? "Исходный порядок" : "По последнему пингу"}</button>}
      {visibleProfiles.length > 0 && servers.pager}
      </div>
      {pingAt && <div className="muted">Последний пинг · {new Date(pingAt).toLocaleTimeString()}{scan?.scope === scope ? " · обновляю…" : ""}</div>}
      <div className="card" style={{ padding: visibleProfiles.length ? 6 : 18 }}>
        {visibleProfiles.length === 0 ? (
          <div className="placeholder">
            {subscription ? "В подписке пока нет серверов. Попробуйте обновить её." : "Список личных серверов пуст."}
          </div>
        ) : filtered.length === 0 ? (
          <div className="placeholder">По этому запросу серверы не найдены.</div>
        ) : (
          servers.rows.map((p) => {
            const checking = scan?.scope === scope && scan.measured[p.id] === JSON.stringify(p.outbound);
            const result = checking ? scan.results[p.id] : pings[p.id];
            return (
              <div
                key={p.id}
                onClick={() => selectActive(p.id)}
                onDoubleClick={() => selectActive(p.id)}
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: 12,
                  padding: "6px 10px",
                  borderRadius: 8,
                  cursor: "pointer",
                  background: p.id === activeId ? "var(--bg-2)" : "transparent",
                  border:
                    p.id === activeId ? "1px solid var(--accent)" : "1px solid transparent",
                }}
              >
                <span style={{ width: 20, textAlign: "center" }}>
                  {PROTO_ICON[p.protocol] ?? "•"}
                </span>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div className="clip-text" title={p.name} style={{ fontWeight: 550 }}>{p.name}</div>
                  <div className="muted clip-text" title={p.server} style={{ fontSize: 12 }}>
                    {p.protocol} · {p.server}:{p.port} · {transportLabel(p)}
                  </div>
                </div>
                <span
                  className="muted"
                  style={{
                    fontSize: 12,
                    minWidth: 62,
                    textAlign: "right",
                    color: !result ? undefined
                      : result.status === "ok" ? "var(--ok)"
                      : result.status === "partial" ? "var(--warn)" : "var(--err)",
                  }}
                  title={!result ? undefined
                    : result.status === "partial" ? result.note
                    : result.status === "fail" ? result.reason : undefined}
                >
                  {!result && checking
                    ? "…"
                    : result?.status === "ok"
                    ? `${result.ms} ms`
                    : result?.status === "partial"
                    ? `${result.ms} ms ⚠`
                    : result?.status === "fail"
                    ? "нет связи"
                    : ""}
                </span>
                {p.link && <button className="btn" onClick={(e) => { e.stopPropagation(); writeText(p.link!).catch((err) => setNotice(String(err))); }}>Копировать ссылку</button>}
                {!subscription && <button
                  className="btn"
                  style={{ padding: "4px 10px" }}
                  onClick={(e) => {
                    e.stopPropagation();
                    remove(p.id);
                  }}
                >
                  Удалить
                </button>}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
