// node tests/risk.test.js
const fs = require("fs")
const path = require("path")
const assert = require("assert")
const src = fs.readFileSync(path.join(__dirname, "..", "Risk.js"), "utf8").replace(".pragma library", "")
const R = new Function(src + "; return { parseHex, parseColors, contrast, levelColor, derive, readable, snippetParts, diffKind, fits, bySeverity, shortSha, sourceLink }")()

assert.deepStrictEqual(R.parseHex("#ff0080"), { r: 255, g: 0, b: 128 })
assert.deepStrictEqual(R.parseHex("#80ff0080"), { r: 255, g: 0, b: 128 })
assert.strictEqual(R.parseHex("red"), null)
assert.strictEqual(Math.round(R.contrast("#000000", "#ffffff")), 21)

const colors = R.parseColors('accent = "#f38d70"\nred = "#fd6883"\ngreen = "#adda78" # note\nyellow = "#f9cc6c"\nbroken = nope\n')
assert.strictEqual(colors.green, "#adda78")
assert.strictEqual(colors.broken, undefined)

// A theme's own colours are used as they are when they read on the background.
assert.strictEqual(R.levelColor(colors, "safe", "#fd6883", "#2c2525", "#e6d9db"), "#adda78")
assert.strictEqual(R.levelColor(colors, "caution", "#fd6883", "#2c2525", "#e6d9db"), "#f9cc6c")
assert.strictEqual(R.levelColor(colors, "danger", "#fd6883", "#2c2525", "#e6d9db"), "#fd6883")

// Matte Black calls an amber "green" and a red "yellow": hue wins over the name.
const matte = { green: "#ffc107", yellow: "#b91c1c", red: "#d35f5f" }
assert.ok(!R.fits(matte.green, "safe"))
assert.strictEqual(R.levelColor(matte, "caution", matte.red, "#121212", "#bebebe"), "#ffc107")
assert.ok(R.fits(R.levelColor(matte, "safe", matte.red, "#121212", "#bebebe"), "safe"))

// No palette at all: derived from the theme's red, still the right hue and readable.
for (const level of ["safe", "caution", "danger"]) {
  const c = R.levelColor({}, level, "#a55555", "#101315", "#cacccc")
  assert.ok(R.fits(c, level), level + " " + c)
  assert.ok(R.contrast(c, "#101315") >= 3, level)
}

// Monochrome theme stays monochrome, danger strongest.
const mono = { red: "#2a2a2a", green: "#3a3a3a", yellow: "#4a4a4a" }
const md = R.levelColor(mono, "danger", "#2a2a2a", "#ffffff", "#000000")
const ms = R.levelColor(mono, "safe", "#2a2a2a", "#ffffff", "#000000")
assert.ok(R.contrast(md, "#ffffff") > R.contrast(ms, "#ffffff"))
assert.ok(R.contrast(ms, "#ffffff") >= 3)

// Light theme: a pale yellow is pulled toward the foreground until readable.
assert.ok(R.contrast(R.levelColor({ yellow: "#f9e2af" }, "caution", "#d20f39", "#eff1f5", "#4c4f69"), "#eff1f5") >= 3)

assert.deepStrictEqual(R.snippetParts("abc MATCH tail", 4, 9), { before: "abc ", match: "MATCH", after: " tail" })
assert.strictEqual(R.snippetParts("x".repeat(60) + "HIT", 60, 63, 10).before, "…" + "x".repeat(10))
assert.deepStrictEqual(R.snippetParts("<img src=x>", 0, 0), { before: "", match: "", after: "<img src=x>" })
assert.strictEqual(R.diffKind("+++ b/x"), "h")
assert.strictEqual(R.diffKind("+added"), "+")
assert.strictEqual(R.diffKind("-gone"), "-")
assert.strictEqual(R.diffKind("@@ -1 +1 @@"), "@")
assert.strictEqual(R.bySeverity([{ severity: "high" }, { severity: "info" }, null], "high").length, 1)

// Links to a finding's line at the scanned commit: only https, only known hosts,
// never from credentials, never with a path that leaves the repository.
const sha = "0123456789abcdef0123456789abcdef01234567"
const gh = "https://github.com/PeterVinter/omarchy-keytip"
assert.strictEqual(R.sourceLink(gh + ".git", sha, "scan.lua", 205), gh + "/blob/" + sha + "/scan.lua#L205")
assert.strictEqual(R.sourceLink(gh + "/", sha, "a/b c/d.qml", 3), gh + "/blob/" + sha + "/a/b%20c/d.qml#L3")
assert.strictEqual(R.sourceLink("git@github.com:PeterVinter/omarchy-keytip.git", sha, "x.js", 1), gh + "/blob/" + sha + "/x.js#L1")
assert.strictEqual(R.sourceLink("ssh://git@github.com/PeterVinter/omarchy-keytip.git", sha, "x.js", 0), gh + "/blob/" + sha + "/x.js")
assert.strictEqual(R.sourceLink("https://GitHub.com/PeterVinter/omarchy-keytip", sha.toUpperCase(), "x.js", 7), gh + "/blob/" + sha + "/x.js#L7")
assert.strictEqual(R.sourceLink(gh, sha, "", 0), gh + "/tree/" + sha)
assert.strictEqual(R.sourceLink("https://gitlab.com/group/sub/repo.git", sha, "a.py", 9), "https://gitlab.com/group/sub/repo/-/blob/" + sha + "/a.py#L9")
assert.strictEqual(R.sourceLink("https://codeberg.org/me/plug", sha, "a.py", 9), "https://codeberg.org/me/plug/src/commit/" + sha + "/a.py#L9")
assert.strictEqual(R.sourceLink(gh, sha, "dir/#odd?name.js", 2), gh + "/blob/" + sha + "/dir/%23odd%3Fname.js#L2")
for (const bad of [
  ["http://github.com/a/b", sha, "x", 1],                       // not https
  ["git://github.com/a/b", sha, "x", 1],
  ["https://token@github.com/a/b", sha, "x", 1],                // credentials
  ["https://github.com@evil.example/a/b", sha, "x", 1],
  ["https://github.com.evil.example/a/b", sha, "x", 1],         // look-alike host
  ["https://evil.example/a/b", sha, "x", 1],                    // host not known
  ["https://github.com:8443/a/b", sha, "x", 1],
  ["https://github.com/a", sha, "x", 1],                        // no repository
  ["https://github.com/a/b/c", sha, "x", 1],                    // too deep for github
  ["https://github.com/a/../b", sha, "x", 1],
  ["/home/me/plugin", sha, "x", 1],                             // a local folder
  ["", sha, "x", 1],
  [gh, "main", "x", 1],                                         // a branch, not a commit
  [gh, "", "x", 1],
  [gh, sha, "../etc/passwd", 1],
  [gh, sha, "a/../../b", 1],
  [gh, sha, "/abs/path", 1],
  [gh, sha, "a//b", 1],
  [gh, sha, "bad\nname", 1],
]) assert.strictEqual(R.sourceLink(...bad), "", JSON.stringify(bad))

console.log("risk.test.js: ok")
