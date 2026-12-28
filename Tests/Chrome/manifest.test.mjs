import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

for (const directory of ["ChromeExtension", "SafariExtension/Resources"]) {
  test(directory + " manifest references packaged files and exposes only picker resources", () => {
    const root = new URL("../../" + directory + "/", import.meta.url);
    const manifest = JSON.parse(fs.readFileSync(new URL("manifest.json", root), "utf8"));
    const exposed = manifest.web_accessible_resources.flatMap(entry => entry.resources);
    assert.deepEqual(exposed.sort(), ["icon-32.png", "picker.html", "picker.js"]);
    const paths = [manifest.background.service_worker, ...(manifest.background.scripts ?? []),
      manifest.action.default_popup, manifest.options_page, ...Object.values(manifest.icons),
      ...Object.values(manifest.action.default_icon), ...exposed,
      ...(manifest.content_scripts ?? []).flatMap(entry => [...(entry.js ?? []), ...(entry.css ?? [])])];
    // Session storage holds the step-1 state; in Chrome an alarm removes the username on time.
    assert.ok(manifest.permissions.includes("storage"));
    assert.equal(manifest.permissions.includes("alarms"), directory === "ChromeExtension");
    for (const file of new Set(paths.filter(Boolean))) {
      assert.ok(fs.statSync(new URL(file, root)).isFile(), file);
    }
  });
}
