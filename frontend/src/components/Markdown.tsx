import type { ReactNode } from "react";

// Minimal Markdown renderer for server-generated reports and assistant answers. It builds React
// elements directly (no dangerouslySetInnerHTML), so text from events, alerts or an LLM can never
// inject markup. Supports headings, lists, tables, code blocks, blockquotes, **bold** and `code`.

function inline(text: string): ReactNode[] {
  const out: ReactNode[] = [];
  const pattern = /(\*\*[^*]+\*\*|`[^`]+`)/g;
  let last = 0;
  let match: RegExpExecArray | null;
  let i = 0;
  while ((match = pattern.exec(text)) !== null) {
    if (match.index > last) out.push(text.slice(last, match.index));
    const token = match[0];
    if (token.startsWith("**")) out.push(<strong key={i++}>{token.slice(2, -2)}</strong>);
    else
      out.push(
        <code key={i++} className="mono rounded-sm bg-slate-800 px-1">
          {token.slice(1, -1)}
        </code>,
      );
    last = match.index + token.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

function splitRow(line: string): string[] {
  return line
    .trim()
    .replace(/^\||\|$/g, "")
    .split("|")
    .map((c) => c.trim());
}

export function Markdown({ source }: { source: string }) {
  const lines = source.replace(/\r\n/g, "\n").split("\n");
  const blocks: ReactNode[] = [];
  let i = 0;
  let key = 0;
  while (i < lines.length) {
    const line = lines[i] ?? "";
    if (line.startsWith("```")) {
      const code: string[] = [];
      i += 1;
      while (i < lines.length && !(lines[i] ?? "").startsWith("```")) code.push(lines[i++] ?? "");
      i += 1;
      blocks.push(
        <pre key={key++} className="mono overflow-auto rounded border border-slate-800 bg-slate-950 p-2">
          {code.join("\n")}
        </pre>,
      );
      continue;
    }
    const heading = /^(#{1,4})\s+(.*)$/.exec(line);
    if (heading) {
      const level = heading[1]!.length;
      const cls =
        level === 1
          ? "text-base font-semibold text-slate-100"
          : level === 2
            ? "mt-3 text-[13px] font-semibold text-slate-100 uppercase tracking-wide"
            : "mt-2 font-semibold text-slate-200";
      blocks.push(
        <div key={key++} role="heading" aria-level={level} className={cls}>
          {inline(heading[2]!)}
        </div>,
      );
      i += 1;
      continue;
    }
    if (line.trim().startsWith("|") && (lines[i + 1] ?? "").includes("---")) {
      const header = splitRow(line);
      i += 2;
      const rows: string[][] = [];
      while (i < lines.length && (lines[i] ?? "").trim().startsWith("|")) rows.push(splitRow(lines[i++] ?? ""));
      blocks.push(
        <div key={key++} className="overflow-x-auto">
          <table className="w-full text-left">
            <thead>
              <tr className="border-b border-slate-700 text-slate-400">
                {header.map((h, j) => (
                  <th key={j} className="px-2 py-1 font-semibold">
                    {inline(h)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((r, j) => (
                <tr key={j} className="border-b border-slate-800">
                  {r.map((c, k) => (
                    <td key={k} className="px-2 py-1 align-top">
                      {inline(c)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>,
      );
      continue;
    }
    if (/^\s*([-*]|\d+\.)\s+/.test(line)) {
      const ordered = /^\s*\d+\./.test(line);
      const items: string[] = [];
      while (i < lines.length && /^\s*([-*]|\d+\.)\s+/.test(lines[i] ?? "")) {
        items.push((lines[i] ?? "").replace(/^\s*([-*]|\d+\.)\s+/, ""));
        i += 1;
      }
      const Tag = ordered ? "ol" : "ul";
      blocks.push(
        <Tag key={key++} className={ordered ? "list-decimal space-y-0.5 pl-5" : "list-disc space-y-0.5 pl-5"}>
          {items.map((it, j) => (
            <li key={j}>{inline(it)}</li>
          ))}
        </Tag>,
      );
      continue;
    }
    if (line.startsWith(">")) {
      const quote: string[] = [];
      while (i < lines.length && (lines[i] ?? "").startsWith(">")) quote.push((lines[i++] ?? "").replace(/^>\s?/, ""));
      blocks.push(
        <blockquote key={key++} className="border-l-2 border-amber-600 pl-3 text-amber-100">
          {inline(quote.join(" "))}
        </blockquote>,
      );
      continue;
    }
    if (line.trim() === "" || /^-{3,}$/.test(line.trim())) {
      i += 1;
      continue;
    }
    const para: string[] = [lines[i++] ?? ""]; // always consume at least one line
    while (i < lines.length && (lines[i] ?? "").trim() !== "" && !/^(#|```|\||>|\s*([-*]|\d+\.)\s)/.test(lines[i] ?? ""))
      para.push(lines[i++] ?? "");
    blocks.push(
      <p key={key++} className="whitespace-pre-wrap">
        {inline(para.join("\n"))}
      </p>,
    );
  }
  return <div className="space-y-2 leading-relaxed">{blocks}</div>;
}
