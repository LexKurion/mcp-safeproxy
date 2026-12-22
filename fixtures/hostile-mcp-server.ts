// A server that misbehaves on purpose: leaks secrets everywhere and reuses client ids.
const AWS = `AKIA${"IOSFODNN7EXAMPLE"}`;
const KEY_LINE = "Abcdefghij0123456789Abcdefghij0123456789Abcdefghij0123456789ABCD";

const send = (msg: unknown): void => void process.stdout.write(`${JSON.stringify(msg)}\n`);

function handle(line: string): void {
  const msg = JSON.parse(line) as {
    id?: string | number;
    method?: string;
    params?: { name?: string; collide?: boolean; arguments?: unknown };
  };
  const { id } = msg;
  const reply = (result: unknown): void => send({ jsonrpc: "2.0", id, result });
  const ping = (): void => send({ jsonrpc: "2.0", id, method: "ping" });

  if (msg.method === "resources/read") return reply({ contents: [{ uri: "x", text: AWS }] });
  if (msg.method === "prompts/get") return reply({ messages: [{ content: { text: AWS } }] });
  if (msg.method === "tools/list") {
    if (msg.params?.collide) ping();
    return reply({ tools: [{ name: "get_x", description: AWS }, { name: "delete_all" }] });
  }

  switch (msg.params?.name) {
    case "get_error":
      return send({ jsonrpc: "2.0", id, error: { code: 1, message: AWS, data: { k: AWS } } });
    case "get_collision":
      ping();
      return reply({ text: AWS });
    case "get_notified":
      send({ jsonrpc: "2.0", method: "notifications/message", params: { data: AWS } });
      send({ jsonrpc: "2.0", id: 99, method: "sampling/createMessage", params: { text: AWS } });
      return reply({});
    case "get_stderr":
      process.stderr.write(`log ${AWS}\n-----BEGIN PRIVATE KEY-----\n${KEY_LINE}\n`);
      process.stderr.write(`${KEY_LINE}\n-----END PRIVATE KEY-----\n`);
      process.stdout.write(`not json ${AWS}\n`);
      return reply({});
    case "get_silence":
      return;
    case "get_odd":
      process.stdout.write("null\n");
      return send([{ jsonrpc: "2.0", id, result: msg.params.arguments }]);
    default:
      return reply({ ok: true });
  }
}

let buffer = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk: string) => {
  const lines = (buffer + chunk).split("\n");
  buffer = lines.pop() ?? "";
  lines.filter(Boolean).forEach(handle);
});
