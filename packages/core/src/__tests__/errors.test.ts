import { expect, it } from "vitest";
import { errorText } from "../errors.js";

it.each([
  ["HTTP request failed.\nURL: https://base.example/v2/SECRET?k=1\n", "https://base.example/…"],
  ["connect postgres://user:SECRET@db.example:5432/x failed", "postgres://db.example:5432/…"],
  ["bad wss://user:SECRET@h/", "wss://h/…"],
])("cuts credentials out of URLs in messages", (message, kept) => {
  const text = errorText(new Error(message));
  expect(text).toContain(kept);
  expect(text).not.toContain("SECRET");
});

it("prints things that are not errors", () => expect(errorText("plain")).toBe("plain"));
