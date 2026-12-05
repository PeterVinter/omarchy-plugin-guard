// node tests/panel_url.test.js
// Panel.qml cannot run under node, so this pulls out the one pure function that
// judges a URL before anything starts (urlProblem) and runs it, and reads the
// QML text to check that a URL is never put in a command line.
const fs = require("fs")
const path = require("path")
const assert = require("assert")

const qml = fs.readFileSync(path.join(__dirname, "..", "Panel.qml"), "utf8")
const m = /function urlProblem\(url\) \{[\s\S]*?\n  \}\n/.exec(qml)
assert(m, "urlProblem not found in Panel.qml")
const urlProblem = new Function(`${m[0]}; return urlProblem`)()

let failed = 0
function check(name, fn) {
  try { fn(); console.log("ok   " + name) } catch (e) { failed++; console.log("FAIL " + name + "\n     " + e.message) }
}

check("plain URLs pass", () => {
  for (const u of ["https://github.com/a/b.git", "ssh://git@github.com/a/b", "git@github.com:a/b.git", "file:///tmp/x", "/home/me/repo"])
    assert.strictEqual(urlProblem(u), "", u)
})
check("credentials in every form are refused early", () => {
  for (const u of ["https://tok@github.com/a/b", "https://user:pass@github.com/a/b", "http://u:p@h/a", "git://u@h/a",
                   "ssh://git:secret@h/a", "ssh://a@b@h/a", "file://u@h/a", "HTTPS://u:p@h/a", "https://us%40er:p@h/a", "ssh://u%20x@h/a"])
    assert.strictEqual(urlProblem(u), "error.credentials", u)
})
check("a query or a fragment is refused early", () => {
  for (const u of ["https://github.com/a/b?token=abc", "https://github.com/a/b#frag", "ssh://git@h/a?x=1"])
    assert.strictEqual(urlProblem(u), "error.queryUrl", u)
})
check("spaces and control characters are refused early", () => {
  for (const u of ["https://h/a b", "https://h/a\tb", "https://h/a\u0000", "https://h/\nx"])
    assert.strictEqual(urlProblem(u), "error.badChars", JSON.stringify(u))
})
check("an empty URL is refused", () => assert.strictEqual(urlProblem(""), "error.emptyUrl"))

check("the URL is never a word of a command line", () => {
  // every command array in the panel: none may contain the URL (or a variable holding it)
  for (const c of qml.matchAll(/(?:var command = |command\.push\()([^\n]*)/g))
    assert(!/\burl\b|urlText/.test(c[1].replace(/"[^"]*"/g, "")), "URL in a command line: " + c[0])
  assert(/"scan", "--json", "--url-stdin"/.test(qml), "the scan must read the URL from stdin")
  assert(/pendingInput = url \+ "\\n"/.test(qml), "the URL must be written to the worker's stdin")
})
check("a refused URL leaves nothing on screen", () => {
  const body = /var problem = urlProblem\(url\)[\s\S]*?return\n    \}/.exec(qml)
  assert(body, "refusal block not found")
  assert(/urlText = ""/.test(body[0]), "the field must be cleared for a secret")
  assert(/url: ""/.test(body[0]), "the error result must carry no URL")
})

process.exit(failed ? 1 : 0)
