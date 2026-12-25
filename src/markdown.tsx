import type { ReactNode } from "react";

function renderInline(text: string): ReactNode[] {
  const parts: ReactNode[] = [];
  const regex = /(`[^`]+`|\*\*[^*]+\*\*|\*[^*]+\*)/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let key = 0;

  while ((match = regex.exec(text)) !== null) {
    if (match.index > lastIndex) {
      parts.push(text.slice(lastIndex, match.index));
    }
    const token = match[0];
    if (token.startsWith("`")) {
      parts.push(<code key={key++}>{token.slice(1, -1)}</code>);
    } else if (token.startsWith("**")) {
      parts.push(<strong key={key++}>{token.slice(2, -2)}</strong>);
    } else {
      parts.push(<em key={key++}>{token.slice(1, -1)}</em>);
    }
    lastIndex = match.index + token.length;
  }
  if (lastIndex < text.length) {
    parts.push(text.slice(lastIndex));
  }
  return parts;
}

export function MarkdownPreview({ text }: { text: string }) {
  const lines = text.split("\n");
  const blocks: ReactNode[] = [];
  let i = 0;
  let key = 0;

  while (i < lines.length) {
    const line = lines[i];

    if (line.trim().startsWith("```")) {
      const codeLines: string[] = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith("```")) {
        codeLines.push(lines[i]);
        i++;
      }
      i++;
      blocks.push(
        <pre key={key++} className="paper-code">
          <code>{codeLines.join("\n")}</code>
        </pre>,
      );
      continue;
    }

    if (line.trim() === "") {
      i++;
      continue;
    }

    if (line.startsWith("### ")) {
      blocks.push(<h3 key={key++}>{renderInline(line.slice(4))}</h3>);
      i++;
      continue;
    }
    if (line.startsWith("## ")) {
      blocks.push(<h2 key={key++}>{renderInline(line.slice(3))}</h2>);
      i++;
      continue;
    }
    if (line.startsWith("# ")) {
      blocks.push(<h1 key={key++}>{renderInline(line.slice(2))}</h1>);
      i++;
      continue;
    }
    if (line.startsWith("> ")) {
      blocks.push(<blockquote key={key++}>{renderInline(line.slice(2))}</blockquote>);
      i++;
      continue;
    }

    if (/^[-*] /.test(line)) {
      const items: ReactNode[] = [];
      while (i < lines.length && /^[-*] /.test(lines[i])) {
        const raw = lines[i].slice(2);
        if (raw.startsWith("[ ] ") || raw.startsWith("[x] ") || raw.startsWith("[X] ")) {
          const checked = raw[1].toLowerCase() === "x";
          items.push(
            <li key={i} className="paper-task">
              <span className={`paper-check ${checked ? "done" : ""}`}>{checked ? "✓" : ""}</span>
              <span className={checked ? "paper-done" : ""}>{renderInline(raw.slice(4))}</span>
            </li>,
          );
        } else {
          items.push(<li key={i}>{renderInline(raw)}</li>);
        }
        i++;
      }
      blocks.push(<ul key={key++}>{items}</ul>);
      continue;
    }

    const paraLines: string[] = [];
    do {
      paraLines.push(lines[i]);
      i++;
    } while (
      i < lines.length &&
      lines[i].trim() !== "" &&
      !/^#{1,3} /.test(lines[i]) &&
      !lines[i].startsWith("> ") &&
      !/^[-*] /.test(lines[i]) &&
      !lines[i].trim().startsWith("```")
    );
    blocks.push(<p key={key++}>{renderInline(paraLines.join(" "))}</p>);
  }

  if (blocks.length === 0) {
    return <p className="paper-empty">Nothing written yet.</p>;
  }

  return <div className="paper-preview">{blocks}</div>;
}
