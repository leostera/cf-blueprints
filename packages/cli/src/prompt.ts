import { createInterface } from "node:readline/promises";

export interface SelectOption {
  readonly value: string;
  readonly label: string;
  readonly hint?: string;
}

export interface Prompter {
  text(question: string, defaultValue?: string): Promise<string>;
  multiSelect(title: string, options: readonly SelectOption[]): Promise<readonly string[]>;
}

export function isInteractiveTerminal(
  stdin: NodeJS.ReadStream = process.stdin,
  stdout: NodeJS.WriteStream = process.stdout,
): boolean {
  return Boolean(stdin.isTTY && stdout.isTTY);
}

function selectedValues(
  selected: ReadonlySet<number>,
  options: readonly SelectOption[],
): readonly string[] {
  const indices = [...selected].sort((a, b) => a - b);
  const picked: string[] = [];
  for (const idx of indices) {
    const opt = options[idx];
    if (opt !== undefined) {
      picked.push(opt.value);
    }
  }
  return picked;
}

async function rawMultiSelect(
  title: string,
  options: readonly SelectOption[],
  stdin: NodeJS.ReadStream,
  stdout: NodeJS.WriteStream,
): Promise<readonly string[]> {
  let cursor = 0;
  const selected = new Set<number>();
  let renderedLines = 0;

  const render = (): void => {
    if (renderedLines > 0) {
      stdout.write(`\x1b[${renderedLines}A\x1b[0J`);
    }
    const lines: string[] = [
      `${title} (↑/↓ move, space toggle, enter confirm)`,
    ];
    for (let i = 0; i < options.length; i += 1) {
      const opt = options[i];
      if (opt === undefined) continue;
      const pointer = i === cursor ? ">" : " ";
      const check = selected.has(i) ? "[x]" : "[ ]";
      const hint = opt.hint === undefined ? "" : ` — ${opt.hint}`;
      lines.push(` ${pointer} ${check} ${opt.label}${hint}`);
    }
    stdout.write(`${lines.join("\n")}\n`);
    renderedLines = lines.length;
  };

  return await new Promise<readonly string[]>((resolveSelection, rejectSelection) => {
    const previousRaw = stdin.isRaw;
    stdin.setRawMode(true);
    stdin.resume();
    render();

    const cleanup = (): void => {
      stdin.off("data", onData);
      stdin.setRawMode(Boolean(previousRaw));
      stdin.pause();
    };

    const onData = (chunk: Buffer): void => {
      const key = chunk.toString("utf8");
      if (key === "\u0003") {
        cleanup();
        rejectSelection(new RangeError("Cancelled"));
        return;
      }
      if (key === "\r" || key === "\n") {
        cleanup();
        resolveSelection(selectedValues(selected, options));
        return;
      }
      if (key === " ") {
        if (selected.has(cursor)) {
          selected.delete(cursor);
        } else {
          selected.add(cursor);
        }
        render();
        return;
      }
      if (key === "\u001b[A" || key === "k") {
        cursor = (cursor - 1 + options.length) % options.length;
        render();
        return;
      }
      if (key === "\u001b[B" || key === "j") {
        cursor = (cursor + 1) % options.length;
        render();
      }
    };

    stdin.on("data", onData);
  });
}

async function lineMultiSelect(
  title: string,
  options: readonly SelectOption[],
  stdin: NodeJS.ReadStream,
  stdout: NodeJS.WriteStream,
): Promise<readonly string[]> {
  stdout.write(`${title}\n`);
  for (let i = 0; i < options.length; i += 1) {
    const opt = options[i];
    if (opt === undefined) continue;
    const hint = opt.hint === undefined ? "" : ` — ${opt.hint}`;
    stdout.write(`  ${i + 1}. ${opt.label}${hint}\n`);
  }
  const rl = createInterface({ input: stdin, output: stdout });
  try {
    const answer = (await rl.question("Select blueprint numbers or slugs (comma-separated): ")).trim();
    if (answer.length === 0) return [];
    const tokens = answer.split(",").map((part) => part.trim()).filter((part) => part.length > 0);
    const chosen: string[] = [];
    for (const token of tokens) {
      const index = Number(token);
      if (Number.isInteger(index) && index >= 1 && index <= options.length) {
        const opt = options[index - 1];
        if (opt !== undefined && !chosen.includes(opt.value)) chosen.push(opt.value);
      } else {
        const match = options.find((opt) => opt.value === token);
        if (match !== undefined && !chosen.includes(match.value)) chosen.push(match.value);
      }
    }
    return chosen;
  } finally {
    rl.close();
  }
}

export function createTerminalPrompter(
  stdin: NodeJS.ReadStream = process.stdin,
  stdout: NodeJS.WriteStream = process.stdout,
): Prompter {
  return {
    async text(question: string, defaultValue?: string): Promise<string> {
      const suffix = defaultValue === undefined ? "" : ` (${defaultValue})`;
      const rl = createInterface({ input: stdin, output: stdout });
      try {
        const answer = (await rl.question(`${question}${suffix}: `)).trim();
        return answer.length === 0 && defaultValue !== undefined ? defaultValue : answer;
      } finally {
        rl.close();
      }
    },

    async multiSelect(title: string, options: readonly SelectOption[]): Promise<readonly string[]> {
      if (options.length === 0) return [];
      if (typeof stdin.setRawMode === "function" && stdin.isTTY && stdout.isTTY) {
        return await rawMultiSelect(title, options, stdin, stdout);
      }
      return await lineMultiSelect(title, options, stdin, stdout);
    },
  };
}
