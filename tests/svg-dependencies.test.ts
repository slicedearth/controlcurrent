import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { optimize, querySelectorAll } from "svgo";

describe("scoped SVG dependency compatibility", () => {
  it("preserves style selection through the XML adapter and selector parser", () => {
    let selected = 0;
    const result = optimize(
      '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20"><style>.wire[data-live="yes"] { fill: red }</style><path class="wire" data-live="yes" d="M0 0h20v20H0z"/></svg>',
      {
        plugins: [
          {
            name: "inspect-selection",
            fn(root) {
              selected = querySelectorAll(root, '.wire[data-live="yes"]').length;
            }
          },
          "inlineStyles"
        ]
      }
    );
    expect(selected).toBe(1);
    expect(result.data).toContain('style="fill:red"');
    expect(result.data).toContain('viewBox="0 0 20 20"');
    expect(result.data).not.toContain("<style");
  });
  it("optimises the current brand asset without losing its drawing or view box", () => {
    const input = readFileSync("public/favicon.svg", "utf8");
    const result = optimize(input);
    expect(result.data).toContain("<svg");
    expect(result.data).toContain("viewBox=");
    expect(result.data).toMatch(/<(?:path|rect|circle|polygon)\b/u);
  });
});
