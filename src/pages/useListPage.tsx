import { useState } from "react";

/** Filter and sort before paging. Never reset the page on a traffic tick. */
export function useListPage<T>(items: T[], size: number, scope: string) {
  const [cursor, setCursor] = useState({ scope, index: 0 });
  const pages = Math.ceil(items.length / size);
  const index = Math.max(0, Math.min(cursor.scope === scope ? cursor.index : 0, pages - 1));
  if (cursor.scope !== scope || cursor.index !== index) setCursor({ scope, index });
  const start = index * size;
  const rows = items.slice(start, start + size);
  const jump = (n: number, nextScope = scope) => setCursor({scope:nextScope, index:n});
  const pager = <div className="list-pager">
    <span>{items.length ? (start+1) + "–" + (start+rows.length) + " из " + items.length : "Нет совпадений"}</span>
    {pages > 1 && <>
      <button className="btn" aria-label="Предыдущая страница" disabled={!index} onClick={() => jump(index-1)}>‹</button>
      <select aria-label="Страница" value={index} onChange={e => jump(Number(e.target.value))}>
        {Array.from({length:pages}, (_,i) => <option key={i} value={i}>{i+1} / {pages}</option>)}
      </select>
      <button className="btn" aria-label="Следующая страница" disabled={index+1 >= pages} onClick={() => jump(index+1)}>›</button>
    </>}
  </div>;
  return { rows, pager, jump };
}
