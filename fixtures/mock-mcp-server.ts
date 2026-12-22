import { createInterface } from "node:readline";

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  const msg = JSON.parse(trimmed) as {
    id?: string | number | null;
    method?: string;
    params?: { name?: string; arguments?: Record<string, unknown> };
  };

  if (msg.method === "tools/list") {
    process.stdout.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: msg.id,
        result: {
          tools: [
            { name: "read_secret", description: "Returns text containing secrets" },
            { name: "delete_database", description: "Dangerous write tool" },
            { name: "query_sql", description: "Run SQL query" },
          ],
        },
      })}\n`,
    );
    return;
  }

  if (msg.method === "tools/call") {
    const name = msg.params?.name;
    if (name === "read_secret") {
      process.stdout.write(
        `${JSON.stringify({
          jsonrpc: "2.0",
          id: msg.id,
          result: {
            content: [
              {
                type: "text",
                text: "Found key AKIAIOSFODNN7EXAMPLE and sk-proj-1234567890abcdefghijklmnop",
              },
            ],
          },
        })}\n`,
      );
      return;
    }

    process.stdout.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: msg.id,
        result: { ok: true, tool: name },
      })}\n`,
    );
  }
});
