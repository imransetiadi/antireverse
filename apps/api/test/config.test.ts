import { describe, expect, it } from "vitest";
import { readConfig } from "../src/config.ts";

describe("readConfig, AR_DATABASE_URL (slice 28a)", () => {
  it("has no database URL by default", () => {
    expect(readConfig({}).databaseUrl).toBeUndefined();
    expect(readConfig({ AR_DATABASE_URL: "" }).databaseUrl).toBeUndefined();
  });

  it("takes a postgres URL", () => {
    expect(readConfig({ AR_DATABASE_URL: "postgres://u:p@db.example:5432/airverse" }).databaseUrl).toBe(
      "postgres://u:p@db.example:5432/airverse",
    );
    expect(readConfig({ AR_DATABASE_URL: "postgresql://db/airverse" }).databaseUrl).toBe("postgresql://db/airverse");
  });

  it("refuses another scheme without repeating the value", () => {
    expect(() => readConfig({ AR_DATABASE_URL: "mysql://u:secret@db/x" })).toThrow(/postgres/);
    try {
      readConfig({ AR_DATABASE_URL: "mysql://u:secret@db/x" });
    } catch (error) {
      expect(String(error)).not.toContain("secret");
    }
  });
});
