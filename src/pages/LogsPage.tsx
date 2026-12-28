import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { useLogStore } from "../store/logStore";
import { useAppStore } from "../store/appStore";
import { LEVELS } from "../store/logView";

const LEVEL_COLOR: Record<string, string> = {
  info: "var(--text-1)",
  warning: "var(--warn)",
  error: "var(--err)",
  debug: "var(--text-2)",
  app: "var(--accent)",
};

function ts(t: number): string {
  const d = new Date(t);
  return d.toLocaleTimeString("ru-RU", { hour12: false }) +
    "." + String(d.getMilliseconds()).padStart(3, "0");
}

export default function LogsPage() {
  const logs = useLogStore((s) => s.logs);
  const clear = useLogStore((s) => s.clear);
  const view = useLogStore((s) => s.view);
  const { current, saved, warning } = view;
  const setView = useLogStore((s) => s.setView);
  const { level, autoscroll } = current;
  const changed = level !== saved.level || autoscroll !== saved.autoscroll;
  const [q, setQ] = useState("");
  const boxRef = useRef<HTMLDivElement>(null);
  const selectedLevel = useRef<HTMLButtonElement>(null);
  const returnFocus = useRef(false);

  function finishView(save: boolean, keyboard: boolean) {
    returnFocus.current = keyboard;
    setView(save ? current : saved, save);
  }

  // Successful actions disable both buttons. Keep focus on the action for retries.
  useLayoutEffect(() => {
    if (returnFocus.current && !warning) selectedLevel.current?.focus();
    returnFocus.current = false;
  }, [view, warning]);

  // Rendering thousands of lines on every batch is what makes the window crawl.
  const RENDER_MAX = 400;

  const filtered = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return logs.filter((l) => {
      if (level !== "all" && l.level !== level) return false;
      if (needle && !l.msg.toLowerCase().includes(needle)) return false;
      return true;
    });
  }, [logs, level, q]);

  const shown = filtered.length > RENDER_MAX ? filtered.slice(filtered.length - RENDER_MAX) : filtered;

  useEffect(() => {
    if (autoscroll && boxRef.current) {
      boxRef.current.scrollTop = boxRef.current.scrollHeight;
    }
  }, [filtered, autoscroll]);

  async function copyAll() {
    const text = filtered.map((l) => `${ts(l.t)} [${l.level}] ${l.msg}`).join("\n");
    try {
      await writeText(text);
    } catch (e) {
      useAppStore.getState().setLastError(String(e));
    }
  }

  return (
    <div>
      <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap", marginBottom: 8 }}>
        <h1 className="page-title" style={{ margin: 0, marginRight: "auto" }}>Логи</h1>
        <button className="btn" disabled={!changed && !warning} onClick={(e) => finishView(false, e.detail === 0)}
          title="Вернуть сохранённые уровень и автоскролл">
          Вернуть вид
        </button>
        <button className="btn" disabled={!changed && !warning} onClick={(e) => finishView(true, e.detail === 0)}
          title="Сохранить уровень и автоскролл без сообщений и поиска">
          Сохранить вид
        </button>
      </div>
      <div role="status" style={{ color: warning ? "var(--warn)" : "var(--text-1)" }}>
        {warning || (changed
          ? "Черновик вида сохранён на этом устройстве. Поиск и сообщения не сохраняются."
          : "Сохраняются только уровень сообщений и автоскролл.")}
      </div>
      <div className="muted" style={{ marginBottom: 8 }}>История сообщений · {logs.length ? `последнее сообщение ${ts(logs[logs.length - 1].t)}` : "сообщений ещё нет"}</div>

      <div style={{ display: "flex", gap: 8, marginBottom: 12, flexWrap: "wrap" }}>
        {LEVELS.map((lv) => (
          <button
            key={lv}
            ref={level === lv ? selectedLevel : null}
            className={`btn ${level === lv ? "primary" : ""}`}
            style={{ padding: "5px 10px" }}
            aria-pressed={level === lv}
            onClick={() => setView({ level: lv, autoscroll })}
          >
            {lv}
          </button>
        ))}
        <input
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="Поиск…"
          style={{
            flex: 1,
            minWidth: 140,
            background: "var(--bg-2)",
            border: "1px solid var(--border)",
            borderRadius: 8,
            color: "var(--text-0)",
            padding: "6px 10px",
          }}
        />
        <button
          className={`btn ${autoscroll ? "primary" : ""}`}
          style={{ padding: "5px 10px" }}
          aria-pressed={autoscroll}
          onClick={() => setView({ level, autoscroll: !autoscroll })}
        >
          Автоскролл
        </button>
        <button className="btn" style={{ padding: "5px 10px" }} onClick={copyAll}>
          Копировать
        </button>
        <button className="btn" style={{ padding: "5px 10px" }} onClick={() => { if (window.confirm("Очистить журнал?")) clear(); }}>
          Очистить
        </button>
      </div>

      <div
        ref={boxRef}
        className="card"
        style={{
          fontFamily: "Consolas, monospace",
          fontSize: 12.5,
          lineHeight: 1.5,
          height: "calc(100vh - 224px)",
          overflow: "auto",
          background: "var(--bg-0)",
          padding: 12,
        }}
      >
        {filtered.length > shown.length && (
          <div className="muted" style={{ marginBottom: 6 }}>
            …показаны последние {RENDER_MAX} строк из {filtered.length}. Кнопка «Скопировать»
            копирует все.
          </div>
        )}
        {filtered.length === 0 ? (
          <div className="muted">
            {logs.length ? "Нет строк для выбранного фильтра." : "Логов пока нет. При работе ядра здесь появится поток сообщений."}
          </div>
        ) : (
          shown.map((l, i) => (
            <div key={i} style={{ whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
              <span className="muted">{ts(l.t)}</span>{" "}
              <span style={{ color: LEVEL_COLOR[l.level] ?? "var(--text-1)" }}>
                [{l.level}]
              </span>{" "}
              <span>{l.msg}</span>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
