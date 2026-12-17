import { useListPage } from "./useListPage";
import { useRef, useState } from "react";
import { programList, programPick, type Profile, type Program, type ProgramRule } from "../api/backend";

const windows = navigator.userAgent.includes("Windows");
const key = (s: string) => windows ? s.toLowerCase().replace(/\//g, "\\") : s;
const basename = (s: string) => s.split(/[\\/]/).pop() ?? s;
const selection = (rule: ProgramRule) => rule.action === "proxy" && rule.profile ? "via:" + rule.profile : rule.action;
function ruleFor(executable: string, value: string): ProgramRule {
  if (value.startsWith("via:")) return { executable, action: "proxy", profile: value.slice(4) };
  return { executable, action: value === "direct" || value === "block" ? value : "proxy" };
}

export default function ProgramRules({ rules, profiles, tun, save }: {
  rules: ProgramRule[]; profiles: Profile[]; tun: boolean; save: (rules: ProgramRule[]) => Promise<boolean>;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [mounted, setMounted] = useState(false);
  const [adding, setAdding] = useState(false);
  const [search, setSearch] = useState("");
  const [action, setAction] = useState("all");
  const matches = rules.filter(r => (action === "all" || r.action === action) &&
    r.executable.toLowerCase().includes(search.trim().toLowerCase()));
  const page = useListPage(matches, 6, JSON.stringify([search, action]));
  const count = (value: string) => rules.filter(r => r.action === value).length;
  function show(add: boolean) {
    setMounted(true);
    setAdding(add);
    setError("");
    if (add) void load();
    if (!dialog.current?.open) dialog.current?.showModal();
    requestAnimationFrame(() => dialog.current?.querySelector<HTMLInputElement>("input[type=search]")?.focus());
  }
  const [apps, setApps] = useState<Program[]>([]);
  const [query, setQuery] = useState("");
  const [system, setSystem] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [draft, setDraft] = useState("");
  const [byName, setByName] = useState(false);
  const [route, setRoute] = useState("proxy");
  const [changed, setChanged] = useState(false);
  const clean = draft.trim().replace(/^"|"$/g, "");
  const executable = byName ? basename(clean) : windows ? clean.replace(/\//g, "\\") : clean;
  const duplicate = rules.some(r => key(r.executable) === key(executable));
  const filtered = apps.filter(a => (system || !a.system) && a.path.toLowerCase().includes(query.trim().toLowerCase()));
  async function load() {
    setLoading(true); setError("");
    try { setApps((await programList()).sort((a,b) => basename(a.path).localeCompare(basename(b.path)))); }
    catch (e) { setError(String(e)); }
    finally { setLoading(false); }
  }
  async function pick() {
    setLoading(true); setError("");
    try { const file = await programPick(); if (file) { setDraft(file); setByName(false); } }
    catch (e) { setError(String(e)); }
    finally { setLoading(false); }
  }
  async function update(next: ProgramRule[]) {
    const ok = await save(next);
    if (ok) setChanged(true);
    else setError("Не удалось сохранить правило. Проверьте журнал.");
    return ok;
  }
  function selector(value: string, change: (v: string) => void) {
    return <select aria-label="Маршрут программы" value={value} onChange={e => change(e.target.value)}>
      <option value="proxy">Активный VPN</option>
      <option value="direct">Напрямую</option>
      <option value="block">Заблокировать</option>
      {value.startsWith("via:") && !profiles.some(p => "via:" + p.id === value) &&
        <option value={value}>Сервер удалён · активный VPN</option>}
      {profiles.length > 0 && <optgroup label="Через сервер">{profiles.map(p =>
        <option key={p.id} value={"via:" + p.id}>{p.name}</option>)}</optgroup>}
    </select>;
  }
  return <section className="card programs">
    <div className="program-line">
      <strong style={{flex:1}}>Программы · {rules.length}</strong>
      <button className="btn" onClick={() => show(false)}>Все правила</button>
      <button className="btn primary" onClick={() => show(true)}>＋ Добавить</button>
    </div>
    <div className="program-note">VPN · {count("proxy")}　 Напрямую · {count("direct")}　 Блокировка · {count("block")}</div>
    {!tun && <div className="program-note" style={{color:"var(--warn)"}}>Правила программ работают только в режиме TUN.</div>}
    <dialog ref={dialog} className="card rules-dialog" aria-label="Программы" onClose={() => setMounted(false)}>
      {mounted && <>
      <div className="program-line">
        <strong style={{flex:1}}>{adding ? "Добавить программу" : "Правила программ · " + rules.length}</strong>
        <button className="btn" onClick={() => show(!adding)}>{adding ? "К правилам" : "＋ Добавить"}</button>
        <button className="btn" onClick={() => dialog.current?.close()}>Готово</button>
      </div>
      {adding ? <div className="program-editor">
      <div className="program-line">
        <input type="search" autoFocus placeholder="Поиск по имени или пути" value={query} onChange={e => setQuery(e.target.value)} />
        <label><input type="checkbox" checked={system} onChange={e => setSystem(e.target.checked)} /> Системные</label>
        <button className="btn" disabled={loading} onClick={load}>Обновить</button>
      </div>
      <div className="program-list">
        {loading ? "Загрузка…" : !filtered.length ? "Совпадений нет. Можно указать имя или путь вручную." :
          filtered.map(a => <button key={a.path} title={a.path} className={a.path === draft ? "chosen" : ""}
            onClick={() => { setDraft(a.path); setByName(false); }}>
            <strong>{basename(a.path)}</strong><span>{a.path}</span>
          </button>)}
      </div>
      <div className="program-line">
        <input placeholder={windows ? "Имя .exe или полный путь" : "Имя файла или полный путь"} value={draft} onChange={e => setDraft(e.target.value)} />
        {windows && <button className="btn" disabled={loading} onClick={pick}>Выбрать .exe</button>}
      </div>
      <div className="program-line">
        <label style={{flex:1}}><input type="checkbox" checked={byName} onChange={e => setByName(e.target.checked)} /> По имени из любой папки</label>
        {selector(route, setRoute)}
        <button className="btn primary" disabled={!executable || duplicate || (windows && !/\.exe$/i.test(executable))}
          onClick={async () => {
            if (await update([...rules, ruleFor(executable, route)])) {
              setDraft(""); setQuery(""); setRoute("proxy"); setByName(false);
              setSearch(""); setAction("all"); setAdding(false);
              page.jump(Math.floor(rules.length / 6), JSON.stringify(["", "all"]));
            }
          }}>Добавить</button>
      </div>
      {duplicate && <div className="program-note">Такое правило уже есть в списке.</div>}
      </div> : <>
        <div className="program-line list-tools">
          <input type="search" placeholder="Поиск по имени или пути" value={search} onChange={e => setSearch(e.target.value)} />
          <select aria-label="Фильтр правил" value={action} onChange={e => setAction(e.target.value)}>
            <option value="all">Все маршруты</option><option value="proxy">VPN</option>
            <option value="direct">Напрямую</option><option value="block">Блокировка</option>
          </select>
          {page.pager}
        </div>
        <div className="rules-list">
          {page.rows.map(r => <div key={r.executable} className="program-line program-row">
            <div className="rule-path" title={r.executable}><strong>{basename(r.executable)}</strong>
              <span>{basename(r.executable) === r.executable ? "Любая папка" : r.executable}</span>
            </div>
            {selector(selection(r), v => void update(rules.map(item => item === r ? ruleFor(r.executable,v) : item)))}
            <button className="btn" onClick={() => void update(rules.filter(item => item !== r))}>Удалить</button>
          </div>)}
          {!matches.length && <div className="placeholder">{rules.length ? "Измените запрос или фильтр" : "Добавьте первую программу"}</div>}
        </div>
      </>}
      {error && <div style={{color:"var(--err)"}}>{error}</div>}
      <div className="program-note">{changed ? "Сохранено. Перезагрузите профиль для применения." : "Точный путь важнее имени. Правила программ применяются перед сервисами."}</div>
      </>}
    </dialog>
    {changed && <div className="program-note">Сохранено. Для применения нажмите «Перезагрузить профиль».</div>}
  </section>;
}
