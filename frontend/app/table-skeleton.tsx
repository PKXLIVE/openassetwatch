// Placeholder rows that keep a table's column geometry while records load. The caller
// owns the single visible busy status; this placeholder is hidden from assistive technology.
export function TableSkeleton({ columns, rows = 5 }: { columns: string[]; rows?: number }) {
  return <div className="table-scroll table-skeleton" aria-hidden="true">
    <table className="workspace-table"><thead><tr>{columns.map((label, index) => <th key={index} scope="col">{label}</th>)}</tr></thead>
      <tbody>{Array.from({ length: rows }, (_, row) => <tr key={row}>
        {columns.map((_, index) => <td key={index}><span className="skeleton-bar" style={{ inlineSize: index === 0 ? "18px" : `${48 + ((row * 17 + index * 23) % 40)}%` }} /></td>)}
      </tr>)}</tbody>
    </table>
  </div>;
}
