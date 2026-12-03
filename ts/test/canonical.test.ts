import { expect, test } from "bun:test";
import { canonical } from "../src/canonical.ts";

test("number formatting follows ECMAScript", () => {
  const cases: [number, string][] = [
    [7300.0, "7300"], [-0, "0"], [1e-5, "0.00001"], [1e-7, "1e-7"], [1e21, "1e+21"],
    [1.5e300, "1.5e+300"], [5e-324, "5e-324"], [0.1 + 0.2, "0.30000000000000004"], [2 ** 70, "1.1805916207174113e+21"],
  ];
  for (const [v, s] of cases) expect(canonical(v)).toBe(s);
});

test("rejects non-finite numbers", () => {
  for (const bad of [NaN, Infinity, -Infinity]) expect(() => canonical(bad)).toThrow();
});

test("keys sort by UTF-16 code units, undefined members are dropped", () => {
  expect(canonical({ "Ａ": 1, "\u{1f600}": 2 })).toBe('{"\u{1f600}":2,"Ａ":1}');
  expect(canonical({ a: undefined, b: 1 })).toBe('{"b":1}');
});

test("control characters and lone surrogates", () => {
  expect(canonical("\b\f\u001f\u007f")).toBe('"\\b\\f\\u001f\u007f"');
  expect(canonical("\ud800")).toBe('"\\ud800"');
});
