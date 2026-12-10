#!/usr/bin/env bun
// Runs the headless GUI check of the client app in every mode that the screens ship in: the light
// and the dark theme, a window of 520 and of 420 px, and the languages a script supports. Each run
// writes its trees and pictures to <out>/<script>/<lang>-<theme>-<width>/. Exit 0 when every run
// passed. A failed run is named, and the others still run.
//
// Usage: bun desktop/scripts/gui-check-modes.ts <out-dir> [script-name-filter]
// macOS only (headless Metal). The scripts are in desktop/crates/client/tests/gui_check/.

import { join, resolve } from "node:path";

const [out, only] = Bun.argv.slice(2);
if (!out) {
  console.error("usage: bun desktop/scripts/gui-check-modes.ts <out-dir> [script-name-filter]");
  process.exit(2);
}
const desktop = resolve(import.meta.dir, "..");
const scripts = join(desktop, "crates/client/tests/gui_check");

// A script that waits for text runs only in the language of that text. fix_buttons waits for
// probe ids, so it runs in both languages.
const cases: { script: string; sample?: string; langs: string[] }[] = [
  { script: "status", langs: ["cs"] },
  { script: "consent_deadline", langs: ["cs"] },
  { script: "lock_hint", sample: "lock", langs: ["cs"] },
  { script: "fix_buttons", sample: "fix", langs: ["en", "cs"] },
  { script: "update_available", langs: ["cs"] },
  { script: "just_updated", langs: ["cs"] },
];

const failed: string[] = [];
let runs = 0;
for (const { script, sample, langs } of cases) {
  if (only && !script.includes(only)) continue;
  for (const lang of langs) {
    for (const theme of ["light", "dark"]) {
      for (const width of [520, 420]) {
        const name = `${script}/${lang}-${theme}-${width}`;
        const env: Record<string, string> = {
          ...(Bun.env as Record<string, string>),
          OPEN_PACT_GUI_CHECK_SCRIPT: join(scripts, `${script}.json`),
          OPEN_PACT_GUI_CHECK_OUT: resolve(out, name),
          OPEN_PACT_GUI_CHECK_LANG: lang,
          OPEN_PACT_GUI_CHECK_THEME: theme,
          OPEN_PACT_GUI_CHECK_WIDTH: String(width),
        };
        if (sample) env.OPEN_PACT_GUI_CHECK_SAMPLE = sample;
        runs += 1;
        const result = Bun.spawnSync(
          ["cargo", "test", "-p", "open-pact-app", "gui_check", "--", "--nocapture"],
          { cwd: desktop, env, stdout: "pipe", stderr: "pipe" },
        );
        console.log(`${result.exitCode === 0 ? "ok  " : "FAIL"} ${name}`);
        if (result.exitCode !== 0) {
          failed.push(name);
          console.log(result.stdout.toString() + result.stderr.toString());
        }
      }
    }
  }
}
console.log(`${runs - failed.length} of ${runs} runs passed`);
process.exit(failed.length === 0 ? 0 : 1);
