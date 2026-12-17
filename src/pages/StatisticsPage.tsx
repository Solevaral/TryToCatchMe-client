import { useListPage } from "./useListPage";
import { useEffect, useState } from "react";
import { programTraffic, type Flow, type TrafficSnapshot } from "../api/backend";

type Route = Flow["route"];
const labels = { vpn: "VPN", direct: "Напрямую", wg: "WireGuard", other: "Прочее" };
const colors = { vpn: "var(--accent-hover)", direct: "var(--ok)", wg: "var(--warn)", other: "var(--text-1)" };
const routes = Object.keys(labels) as Route[];
type Row = Omit<Flow, "id"> & { count: number; down: number; up: number };
const empty = (route: Route, program = ""): Row =>
  ({ route, program, count: 0, download: 0, upload: 0, down: 0, up: 0 });

function bytes(n: number) {
  const scale = Math.min(4, Math.floor(Math.log(Math.max(1,n)) / Math.log(1024)));
  return (n / 1024 ** scale).toLocaleString("ru-RU", {maximumFractionDigits: 1}) + " " + ["Б","КБ","МБ","ГБ","ТБ"][scale];
}

function summarize(snapshot: TrafficSnapshot, previous: Map<string, Flow>, seconds: number) {
  const totals = { vpn: empty("vpn"), direct: empty("direct"), wg: empty("wg"), other: empty("other") };
  const apps = new Map<string, Row>();
  for (const flow of snapshot.flows) {
    const key = flow.route + ":" + flow.program;
    const row = apps.get(key) ?? empty(flow.route, flow.program);
    apps.set(key, row);
    const prev = previous.get(flow.id);
    for (const r of [row, totals[flow.route]]) {
      r.count++;
      r.download += flow.download;
      r.upload += flow.upload;
      if (seconds > 0) {
        r.down += Math.max(0, flow.download - (prev?.download ?? 0)) / seconds;
        r.up += Math.max(0, flow.upload - (prev?.upload ?? 0)) / seconds;
      }
    }
  }
  const rows = [...apps.values()].sort((a,b) => b.down+b.up-a.down-a.up || b.download+b.upload-a.download-a.upload);
  return { running: snapshot.running, tun: snapshot.tun, totals, rows, ready: seconds > 0 };
}

export default function StatisticsPage() {
  const [data, setData] = useState<ReturnType<typeof summarize>>();
  const [error, setError] = useState("");
  const [filter, setFilter] = useState<Route | "all">("all");
  const [query, setQuery] = useState("");
  const [history, setHistory] = useState<number[]>([]);
  useEffect(() => {
    let closed = false, timer = 0, at = 0;
    let previous = new Map<string, Flow>();
    async function tick() {
      try {
        const snapshot = await programTraffic();
        if (closed) return;
        const now = performance.now();
        const result = summarize(snapshot, previous, at ? (now - at) / 1000 : 0);
        previous = new Map(snapshot.flows.map(f => [f.id, f]));
        at = snapshot.running ? now : 0;
        setData(result); setError("");
        const vpn = result.totals.vpn;
        setHistory(old => result.ready ? [...old.slice(-59), vpn.down + vpn.up] : []);
      } catch (e) {
        if (closed) return;
        setError(String(e)); setData(undefined); setHistory([]); previous.clear(); at = 0;
      }
      if (!closed) timer = window.setTimeout(tick, 1000);
    }
    void tick();
    return () => { closed = true; window.clearTimeout(timer); };
  }, []);
  const rows = data?.rows.filter(r => (filter === "all" || r.route === filter) &&
    r.program.toLowerCase().includes(query.trim().toLowerCase())) ?? [];
  const table = useListPage(rows, 8, JSON.stringify([query, filter]));
  const peak = Math.max(1,...history);
  return <section className="statistics">
    <h1 className="page-title">Статистика</h1>
    {!data ? <div className="placeholder">{error || "Получаю данные…"}</div> :
      !data.running ? <div className="card">Подключите VPN или WireGuard, чтобы увидеть трафик.</div> : <>
      <div className="stat-grid">
        {routes.filter(k => k !== "other" || data.totals.other.count > 0).map(k => {
          const r = data.totals[k];
          return <div key={k} className="card">
            <strong style={{color:colors[k]}}>{labels[k]}</strong>
            <div className="stat-speed">{data.ready ? bytes(r.down+r.up) + "/с" : "…"}</div>
            <div>↓ {bytes(r.download)} · ↑ {bytes(r.upload)}</div>
            <div className="program-note">Соединений · {r.count}</div>
          </div>;
        })}
      </div>
      <div className="card" style={{marginBottom:14}}>
        <div className="program-line"><strong style={{flex:1}}>Скорость VPN</strong>
          <span>{data.ready ? "↓ " + bytes(data.totals.vpn.down) + "/с    ↑ " + bytes(data.totals.vpn.up) + "/с" : "Первый замер…"}</span>
        </div>
        <div className="stat-chart" aria-label="Последние 60 замеров скорости VPN">
          {history.map((speed,i) => <div key={i} title={bytes(speed)+"/с"} style={{height:Math.max(2,100*speed/peak)+"%"}} />)}
        </div>
        <div className="program-note">До 60 последних замеров · обновление примерно раз в секунду</div>
      </div>
      <div className="program-line">
        <input type="search" placeholder="Поиск программы" value={query} onChange={e => setQuery(e.target.value)} />
        <select aria-label="Фильтр маршрутов" value={filter} onChange={e => setFilter(e.target.value as Route | "all")}>
          <option value="all">Все маршруты</option>
          {routes.map(k => <option key={k} value={k}>{labels[k]}</option>)}
        </select>
        {table.pager}
      </div>
      <p className="program-note">Объём показан только для открытых соединений. Когда они закрываются, счётчики уменьшаются. Короткие соединения между замерами могут не попасть в статистику.</p>
      {!data.tun && <p style={{color:"var(--warn)"}}>Без TUN видны только соединения, которые проходят через ядро. Имена программ могут быть недоступны.</p>}
      <table><thead><tr><th>Программа</th><th>Маршрут</th><th>Связей</th><th>↓ Получено</th><th>↑ Отдано</th><th>Скорость</th></tr></thead>
        <tbody>{table.rows.map(r => <tr key={r.route + ":" + r.program}>
          <td>{r.program}</td><td style={{color:colors[r.route]}}>{labels[r.route]}</td><td>{r.count}</td>
          <td>{bytes(r.download)}</td><td>{bytes(r.upload)}</td><td>{data.ready ? bytes(r.down+r.up)+"/с" : "…"}</td>
        </tr>)}</tbody>
      </table>
      {!rows.length && <div className="placeholder">Нет подходящих соединений</div>}
    </>}
  </section>;
}
