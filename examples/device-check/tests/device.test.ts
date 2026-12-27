import { expect, test } from "nsh/test";
import { deviceCheck } from "../checks";

test("sign-in and signed-in storage persist through the platform's secure store", async () => {
  const lines: string[] = [];
  expect(await deviceCheck((line) => lines.push(line))).toBe(1);
  expect(await deviceCheck((line) => lines.push(line))).toBe(2);
  expect(lines).toHaveLength(5);
});
