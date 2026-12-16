import { describe, expect, it } from "vitest";
import pkg from "../package.json";
import plugin from "../plugin/plugin.json";
import { SERVER_VERSION } from "../src/version";

describe("release metadata", () => {
  it("keeps the server, package and plugin versions in sync", () => {
    expect(pkg.version).toBe(SERVER_VERSION);
    expect(plugin.version).toBe(SERVER_VERSION);
  });
});
