import { describe, expect, it } from "vitest";
import plugin from "../plugin/plugin.json";

const listing = plugin.extensions["com.openai"].interface as Record<string, unknown>;
const testCases = plugin.extensions["com.openai"].review.test_cases;

describe("plugin package (OpenAI submission requirements)", () => {
  it.each(["websiteURL", "supportURL", "privacyPolicyURL", "termsOfServiceURL"])(
    "declares %s as an HTTPS URL without credentials",
    (key) => {
      const value = listing[key];
      expect(typeof value).toBe("string");
      const url = new URL(value as string);
      expect(url.protocol).toBe("https:");
      expect(url.username + url.password).toBe("");
      expect((value as string).length).toBeLessThanOrEqual(1024);
    }
  );

  it("has exactly five positive and three negative review test cases", () => {
    expect(testCases.positive).toHaveLength(5);
    expect(testCases.negative).toHaveLength(3);
  });
});
