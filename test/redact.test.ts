import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { redactString, redactValue } from "../src/redact.ts";

describe("redactString", () => {
  it("redacts AWS, OpenAI/Anthropic, GitHub, Slack, Bearer, and PEM secrets", () => {
    const sample = [
      "aws=AKIAIOSFODNN7EXAMPLE",
      "openai=sk-proj-1234567890abcdefghijklmnop",
      "gh=ghp_1234567890ABCDEFGHIJKLMNOPQRSTUV",
      "slack=xoxb-12345678901-abcdefghij",
      "auth=Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc123",
      "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBK\n-----END PRIVATE KEY-----",
    ].join("\n");

    const res = redactString(sample);
    assert.ok(res.redactionCount >= 6, `expected >= 6 redactions, got ${res.redactionCount}`);
    assert.ok(!res.value.includes("AKIAIOSFODNN7EXAMPLE"));
    assert.ok(!res.value.includes("sk-proj-1234567890abcdefghijklmnop"));
    assert.ok(!res.value.includes("ghp_1234567890ABCDEFGHIJKLMNOPQRSTUV"));
    assert.ok(!res.value.includes("xoxb-12345678901-abcdefghij"));
    assert.ok(!res.value.includes("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"));
    assert.ok(!res.value.includes("MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBK"));
    assert.ok(res.value.includes("Bearer [REDACTED:bearer_token]"));
  });

  it("redacts optional PII when enabled", () => {
    const input = "contact dev@example.com ssn 123-45-6789";
    const withoutPii = redactString(input, { redactPii: false });
    assert.equal(withoutPii.redactionCount, 0);

    const withPii = redactString(input, { redactPii: true });
    assert.equal(withPii.redactionCount, 2);
    assert.ok(withPii.value.includes("[REDACTED:email]"));
    assert.ok(withPii.value.includes("[REDACTED:ssn]"));
  });
});

describe("redactValue", () => {
  it("recursively redacts nested objects and arrays", () => {
    const payload = {
      content: [
        { type: "text", text: "token=ghp_abcdefghijklmnopqrstuvwxyz123456" },
      ],
      nested: { key: "AKIAIOSFODNN7EXAMPLE", safe: 42 },
    };
    const res = redactValue(payload);
    assert.equal(res.redactionCount, 2);
    assert.deepEqual(res.matchedTypes.sort(), ["aws_access_key", "github_token"]);
    assert.equal(res.value.nested.safe, 42);
    assert.equal(res.value.nested.key, "[REDACTED:aws_access_key]");
  });

  it("supports custom patterns and disabling redaction", () => {
    const custom = redactString("id=CUST-9999", {
      customPatterns: [{ name: "customer_id", pattern: "CUST-\\d+" }],
    });
    assert.equal(custom.value, "id=[REDACTED:customer_id]");

    const disabled = redactString("AKIAIOSFODNN7EXAMPLE", { enabled: false });
    assert.equal(disabled.value, "AKIAIOSFODNN7EXAMPLE");
    assert.equal(disabled.redactionCount, 0);
  });
});

describe("keys inside escaped text", () => {
  it("redacts keys that follow a written-out newline or tab, and leaves words alone", () => {
    const redacted = (text: string) => redactString(text).value;
    // Built at run time so this file holds no key-shaped text.
    const keys = [
      "AKIA" + "Q".repeat(16),
      "sk-" + "a1".repeat(16),
      "ghp_" + "a1".repeat(16),
      "github_pat_" + "a1".repeat(16),
      "xoxb-" + "1".repeat(20),
      "AIza" + "a".repeat(35),
      "sk_live_" + "a1".repeat(12),
      "npm_" + "a".repeat(36),
      "eyJ" + "a".repeat(10) + "." + "b".repeat(10) + "." + "c".repeat(10),
    ];
    const bearer = "a1".repeat(16);
    const prose = [
      "task-" + "a".repeat(30),
      "the risk-assessment-for-the-whole-quarter",
      "line\\ndesk-" + "b".repeat(30),
      "xAKIA" + "Q".repeat(16),
      "my_npm_" + "a".repeat(36),
      "forbearer " + bearer,
    ];
    for (const escape of ["\\n", "\\r", "\\t"]) {
      for (const key of keys) {
        const out = redacted(`{"text":"first line${escape}${key}"}`);
        assert.ok(!out.includes(key), `${escape} ${key.slice(0, 12)}`);
        assert.ok(out.includes(`first line${escape}[`), "the escape stays in place");
      }
      assert.ok(!redacted(`x${escape}Bearer ${bearer}`).includes(bearer), `${escape} bearer`);
    }
    for (const text of prose) assert.equal(redacted(text), text);
  });
});

describe("keys and PII after escapes and colour codes", () => {
  const ESC = "\u001b";
  const before = [
    ...["n", "r", "t", "b", "f", "u000a", "u003D"].map((c) => "\\" + c),
    ...["", "0", "32", "1;38;5;196"].map((c) => `${ESC}[${c}m`),
    "\\u001b[32m",
    "\\u001B[0m",
  ];

  it("redacts keys, SSNs and emails that follow them", () => {
    const secret = "a1".repeat(16);
    const values = [
      "AKIA" + "Q".repeat(16),
      "sk-" + secret,
      "ghp_" + secret,
      "github_pat_" + secret,
      "xoxb-" + "1".repeat(20),
      "AIza" + "a".repeat(35),
      "sk_live_" + secret,
      "npm_" + "a".repeat(36),
      "eyJ" + "a".repeat(10) + "." + "b".repeat(10) + "." + "c".repeat(10),
      "123-45-6789",
      "bob@example.com",
    ];
    for (const start of before) {
      const clean = (text: string) => redactString(`x${start}${text}`, { redactPii: true }).value;
      for (const value of values) {
        const out = clean(value);
        assert.ok(!out.includes(value), `${JSON.stringify(start)} ${value.slice(0, 12)}`);
        assert.ok(out.startsWith(`x${start}[`), `${JSON.stringify(start)} stays whole: ${out}`);
      }
      assert.ok(!clean(`Bearer ${secret}`).includes(secret), `${JSON.stringify(start)} bearer`);
      assert.ok(!clean(`postgres://admin:${secret}@db`).includes(secret), `${JSON.stringify(start)} url`);
    }
  });

  it("keeps JSON valid when an email follows an escape", () => {
    const text = `a\nbob@example.com\tbob@example.com\b\f\r\u0001bob@example.com ${ESC}[32mbob@example.com C:\\nancy@example.com`;
    for (const json of [JSON.stringify({ text }), JSON.stringify({ text: JSON.stringify({ text }) })]) {
      const out = redactString(json, { redactPii: true }).value;
      assert.ok(!out.includes("@example.com"), out);
      const parsed = JSON.parse(out);
      if (parsed.text.startsWith("{")) JSON.parse(parsed.text);
    }
  });

  it("leaves ordinary text unchanged", () => {
    const prose = [
      `${ESC}[32mtask-${"a".repeat(30)}${ESC}[0m`,
      "\\u001b[32mrisk-assessment-for-the-whole-quarter",
      "\\u00e9 desk-" + "b".repeat(30),
      "x32mAKIA" + "Q".repeat(16),
      "line\\nnpm install @types/node@22.1.0",
      "id4123-45-6789 and 123-45-67890",
      "\\u0031\\n@scope\\tname@host",
    ];
    for (const text of prose) assert.equal(redactString(text, { redactPii: true }).value, text);
  });
});
