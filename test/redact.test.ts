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
