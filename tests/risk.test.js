// node tests/risk.test.js
const fs = require("fs")
const path = require("path")
const assert = require("assert")
const src = fs.readFileSync(path.join(__dirname, "..", "Risk.js"), "utf8").replace(".pragma library", "")
const R = new Function(src + "; return { parseHex, parseColors, contrast, levelColor, derive, readable, snippetParts, diffKind, fits, bySeverity, shortSha, sourceLink, triage, isTestPath }")()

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


// Line numbers (stress test 2026-12-05 found "#LInfinity" and "#L1e+21"): only a whole number from 1 to 9999999 makes an anchor;
// anything else links to the file without one, never a malformed fragment.
{
  const url = "https://github.com/a/b", sha = "0123456789abcdef0123456789abcdef01234567", at = "src/x.js"
  const plain = R.sourceLink(url, sha, at, 0)
  assert.ok(plain.endsWith("/src/x.js") && !plain.includes("#"))
  for (const bad of [Infinity, -Infinity, NaN, 1e21, 1e8, -1, 0, null, undefined, "x", "12x", "1#x", "1e3", " 7", "", {}, [], true, "99999999"])
    assert.strictEqual(R.sourceLink(url, sha, at, bad), plain, "line " + String(bad))
  assert.ok(R.sourceLink(url, sha, at, 1).endsWith("#L1"))
  assert.ok(R.sourceLink(url, sha, at, "12").endsWith("#L12"))
  assert.ok(R.sourceLink(url, sha, at, 1.9).endsWith("#L1"))
  assert.ok(R.sourceLink(url, sha, at, 9999999).endsWith("#L9999999"))
}

// A seeded random sweep over hostile URLs, commits, paths and line numbers. Whatever comes out is empty or a plain https link
// to one of three hosts: no credentials or port, nothing but printable ASCII, no dot or empty path segment, no query, and at most
// a "#L<number>" fragment. (The first run found the line-number cases above in 13 of 90 links; after the fix 0 of 115,923.)
{
  let a = 0x9e3779b9
  const rnd = n => { a = a + 0x6D2B79F5 | 0; let t = Math.imul(a ^ a >>> 15, 1 | a); t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t; return ((t ^ t >>> 14) >>> 0) % n }
  const pick = list => rnd(10) < 6 ? list[0] : list[rnd(list.length)]
  const pre = ["https://", "http://", "ssh://git@", "git@", "git://", "file:///", "HTTPS://", "https:///", "javascript:", "//", " https://"]
  const hosts = ["github.com", "gitlab.com", "GitHub.com", "codeberg.org", "github.com.", "github.com:443", "github.com@evil.com", "evil.com", "gıthub.com", "user:pw@github.com", "github.com\\@evil.com", "[::1]", "localhost", "github.com#x"]
  const segs = ["a", "b", "..", ".", "", "a b", "a%2fb", "a\\b", "a?x=1", "a#f", "a@b", "é", "a\nb", "%2e%2e", ".git", "b.git", "a:b", "a\u202eb", "<x>"]
  const shas = [sha40(), "abc1234", "ABCDEF1", "main", "", "1234567;rm", "../x"]
  const files = ["Panel.qml", "a/b.js", "a b/c#d?.js", "../x", "a/../b", "/abs", "", "a//b", "a/./b", "a\\b", "a\nb", "%2e%2e/x", "dir/%23", "a/b/", "x\u0000y"]
  const lines = [1, 0, -1, 1.7, "12", "x", NaN, Infinity, 1e21, null, undefined, "1#x"]
  function sha40() { return "0123456789abcdef0123456789abcdef01234567" }
  const allowed = new Set(["github.com", "gitlab.com", "codeberg.org"])
  let made = 0
  for (let i = 0; i < 60000; i++) {
    const u = pick(pre) + pick(hosts) + (rnd(5) ? "/" : ":") + pick(segs) + "/" + pick(segs) + (rnd(4) ? "" : "/" + pick(segs)) + pick(["", "", ".git", "/", "?x", "#y"])
    const out = R.sourceLink(u, pick(shas), pick(files), pick(lines))
    if (out === "") continue
    made++
    const p = new URL(out)
    assert.strictEqual(p.protocol, "https:", out)
    assert.ok(allowed.has(p.hostname), out)
    assert.ok(!p.username && !p.password && !p.port && !p.search, out)
    assert.ok(/^[\x21-\x7e]+$/.test(out) && !out.includes("\\"), out)
    assert.ok(!/(^|\/)\.\.?(\/|$)/.test(p.pathname) && !/\/\//.test(p.pathname), out)
    assert.ok(p.hash === "" || /^#L[1-9][0-9]{0,6}$/.test(p.hash), out)
  }
  assert.ok(made > 1000, "the sweep must make links, or it checks nothing: " + made)
}

// The reading guide: what a plugin can do, what to look at first, what is often a false alarm.
const strings = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "i18n", "en.json"), "utf8"))
const fnd = (rule, severity, file, extra) => Object.assign({ rule, severity, file: file === undefined ? "a.js" : file, line: 1 }, extra || {})

const everything = ["privilege-escalation", "sensitive-path", "base64-exec", "persistence", "process-exec", "network-api", "write-outside", "path-outside"]
  .map(rule => fnd(rule, "high"))
const all = R.triage(everything)
assert.deepStrictEqual(all.caps.map(c => c.key), ["root", "secrets", "hidden", "persist", "run", "network", "write", "read"])
for (const cap of all.caps) assert.ok(strings["guide.cap." + cap.key], "guide.cap." + cap.key)
for (const key of ["tests", "names"]) assert.ok(strings["guide.fa." + key], "guide.fa." + key)
for (const level of ["safe", "caution", "danger"]) assert.ok(strings["guide.verdict." + level], level)
for (const key of ["toggle", "hide", "note", "section.can", "section.first", "section.false", "cap.none"]) assert.ok(strings["guide." + key], key)

// Nothing notable: no capabilities, nothing to look at, no false alarms.
assert.deepStrictEqual(R.triage([]), { caps: [], first: [], falseAlarms: [], incomplete: false })
assert.deepStrictEqual(R.triage([fnd("external-binary", "info"), fnd("network-url", "info", "manifest.json")]), { caps: [], first: [], falseAlarms: [], incomplete: false })
assert.deepStrictEqual(R.triage(null), { caps: [], first: [], falseAlarms: [], incomplete: false })

// Counts per capability; pipe-to-shell counts as both running and network.
const counted = R.triage([fnd("network-api", "medium"), fnd("network-tool", "medium"), fnd("process-exec", "medium"), fnd("pipe-to-shell", "high")])
assert.deepStrictEqual(counted.caps, [{ key: "run", count: 2 }, { key: "network", count: 3 }])

// At most three, the most serious first, one per rule, high before medium.
const many = [fnd("network-api", "medium"), fnd("eval", "high", "a.js"), fnd("eval", "high", "b.js"), fnd("shell-c-vars", "high"),
              fnd("privilege-escalation", "high"), fnd("process-exec", "medium")]
assert.deepStrictEqual(R.triage(many).first.map(f => f.rule), ["privilege-escalation", "eval", "shell-c-vars"])
assert.deepStrictEqual(R.triage([fnd("process-exec", "medium"), fnd("network-api", "medium")]).first.map(f => f.rule), ["network-api", "process-exec"])
// Among equals, what a new commit added comes first.
assert.strictEqual(R.triage([fnd("eval", "high", "old.js"), fnd("eval", "high", "new.js", { new: true })]).first[0].file, "new.js")
// An unknown rule is ranked last, not dropped.
assert.deepStrictEqual(R.triage([fnd("brand-new-rule", "medium"), fnd("eval", "high")]).first.map(f => f.rule), ["eval", "brand-new-rule"])

// Findings lowered for being in an unreferenced test file neither count nor lead, but they flag the false alarm.
const lowered = R.triage([fnd("eval", "medium", "test/a.test.js", { demoted: true }), fnd("network-api", "medium", "Service.qml")])
assert.deepStrictEqual(lowered.caps, [{ key: "network", count: 1 }])
assert.deepStrictEqual(lowered.first.map(f => f.rule), ["network-api"])
assert.deepStrictEqual(lowered.falseAlarms, ["tests"])
// A test path alone also flags it (a referenced test file keeps its level and still counts).
assert.deepStrictEqual(R.triage([fnd("eval", "high", "tests/run.js")]).falseAlarms, ["tests"])
assert.deepStrictEqual(R.triage([fnd("eval", "high", "lib/util.js")]).falseAlarms, [])
assert.deepStrictEqual(R.triage([fnd("sensitive-name", "medium", "Catalog.js")]).falseAlarms, ["names"])
assert.deepStrictEqual(R.triage([fnd("sensitive-name", "medium", "tests/a.js"), fnd("eval", "medium", "x.test.js", { demoted: true })]).falseAlarms, ["tests", "names"])
for (const yes of ["test/a.js", "tests/unit/a.js", "src/__tests__/a.js", "model.test.js", "a_test.py", "test_a.py", "x.spec.ts"]) assert.ok(R.isTestPath(yes), yes)
for (const no of ["Service.qml", "latest/a.js", "contest.js", "attest.py", "testing.js", ""]) assert.ok(!R.isTestPath(no), no)

// An incomplete scan (0.1.7: unread, truncated or special files) is said so in the guide, leads among the medium findings,
// and is never turned into "nothing notable".
assert.ok(strings["guide.incomplete"] && /not read/.test(strings["guide.incomplete"]))
// The empty "high" group of an incomplete scan must not say "Nothing dangerous found".
assert.ok(strings["group.none.high.incomplete"] && !/nothing/i.test(strings["group.none.high.incomplete"]))
const unread = R.triage([fnd("incomplete", "medium", "big.bin"), fnd("network-api", "medium", "Service.qml")])
assert.strictEqual(unread.incomplete, true)
assert.deepStrictEqual(unread.first.map(f => f.rule), ["incomplete", "network-api"])
assert.strictEqual(R.triage([fnd("incomplete", "medium", "big.bin")]).caps.length, 0)
assert.strictEqual(R.triage([fnd("incomplete", "medium", "big.bin")]).incomplete, true)
assert.strictEqual(R.triage([fnd("network-api", "medium")]).incomplete, false)
// A high finding still comes before an incomplete one, and an info finding of the same name does not count.
assert.deepStrictEqual(R.triage([fnd("incomplete", "medium"), fnd("eval", "high")]).first.map(f => f.rule), ["eval", "incomplete"])
assert.strictEqual(R.triage([fnd("incomplete", "info")]).incomplete, false)

// The guide never promises safety: no explanation says a plugin is safe without saying it is no guarantee.
assert.ok(/not a guarantee/.test(strings["guide.verdict.safe"]))
assert.ok(!/is safe\b/i.test(strings["guide.verdict.caution"] + strings["guide.verdict.danger"]))

console.log("risk.test.js: ok")
