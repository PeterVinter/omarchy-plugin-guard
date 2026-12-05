.pragma library

// Pure helpers for Plugin Guard: colour maths for the risk levels and small
// formatters. No QML types in here, so it runs under node for tests.

function parseHex(value) {
  var s = String(value || "").trim()
  var m = s.match(/^#([0-9a-fA-F]{2})?([0-9a-fA-F]{6})$/)
  if (!m) {
    var short = s.match(/^#([0-9a-fA-F])([0-9a-fA-F])([0-9a-fA-F])$/)
    if (!short) return null
    m = [null, null, short[1] + short[1] + short[2] + short[2] + short[3] + short[3]]
  }
  return {
    r: parseInt(m[2].substr(0, 2), 16),
    g: parseInt(m[2].substr(2, 2), 16),
    b: parseInt(m[2].substr(4, 2), 16)
  }
}

function toHex(c) {
  function part(n) {
    var v = Math.max(0, Math.min(255, Math.round(n))).toString(16)
    return v.length < 2 ? "0" + v : v
  }
  return "#" + part(c.r) + part(c.g) + part(c.b)
}

// The named colours of a theme's colors.toml, as { name: "#rrggbb" }.
function parseColors(raw) {
  var out = {}
  var lines = String(raw || "").split("\n")
  for (var i = 0; i < lines.length; i++) {
    var m = lines[i].match(/^\s*([A-Za-z0-9_-]+)\s*=\s*["']?(#[0-9A-Fa-f]{6})\b/)
    if (m) out[m[1]] = m[2].toLowerCase()
  }
  return out
}

function luminance(c) {
  function channel(v) {
    v /= 255
    return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4)
  }
  return 0.2126 * channel(c.r) + 0.7152 * channel(c.g) + 0.0722 * channel(c.b)
}

function contrast(a, b) {
  var ca = parseHex(a), cb = parseHex(b)
  if (!ca || !cb) return 1
  var la = luminance(ca), lb = luminance(cb)
  return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05)
}

function mix(a, b, t) {
  var ca = parseHex(a), cb = parseHex(b)
  if (!ca || !cb) return a
  return toHex({ r: ca.r + (cb.r - ca.r) * t, g: ca.g + (cb.g - ca.g) * t, b: ca.b + (cb.b - ca.b) * t })
}

function toHsl(c) {
  var r = c.r / 255, g = c.g / 255, b = c.b / 255
  var max = Math.max(r, g, b), min = Math.min(r, g, b)
  var h = 0, s = 0, l = (max + min) / 2
  if (max !== min) {
    var d = max - min
    s = l > 0.5 ? d / (2 - max - min) : d / (max + min)
    if (max === r) h = ((g - b) / d + (g < b ? 6 : 0)) * 60
    else if (max === g) h = ((b - r) / d + 2) * 60
    else h = ((r - g) / d + 4) * 60
  }
  return { h: h, s: s, l: l }
}

function fromHsl(h, s, l) {
  function hue(p, q, t) {
    if (t < 0) t += 1
    if (t > 1) t -= 1
    if (t < 1 / 6) return p + (q - p) * 6 * t
    if (t < 1 / 2) return q
    if (t < 2 / 3) return p + (q - p) * (2 / 3 - t) * 6
    return p
  }
  var q = l < 0.5 ? l * (1 + s) : l + s - l * s
  var p = 2 * l - q
  var k = h / 360
  return toHex({ r: hue(p, q, k + 1 / 3) * 255, g: hue(p, q, k) * 255, b: hue(p, q, k - 1 / 3) * 255 })
}

// A colour for a risk level when the theme does not name one: the theme's
// own red, turned to the level's hue, so it keeps the palette's weight.
var HUES = { safe: 135, caution: 45, danger: 0 }

function derive(level, urgent) {
  var base = parseHex(urgent)
  var hsl = base ? toHsl(base) : { h: 0, s: 0.6, l: 0.55 }
  return fromHsl(HUES[level] !== undefined ? HUES[level] : hsl.h, Math.max(0.45, hsl.s), Math.max(0.35, Math.min(0.7, hsl.l)))
}

// Move a colour toward the foreground until it reads on the background.
function readable(color, background, foreground, minimum) {
  var want = minimum || 3
  if (!parseHex(color)) return foreground
  if (contrast(color, background) >= want) return color
  for (var step = 1; step <= 10; step++) {
    var next = mix(color, foreground, step / 10)
    if (contrast(next, background) >= want) return next
  }
  return foreground
}

// Hue windows a colour must fall in to mean a level. A theme's "green" is not
// always green: Matte Black names an amber "green" and a red "yellow".
var RANGES = { safe: [[70, 175]], caution: [[28, 70]], danger: [[335, 360], [0, 28]] }
var NAMES = {
  safe: ["green", "color2", "bright_green", "color10"],
  caution: ["yellow", "color3", "orange", "bright_yellow", "color11"],
  danger: ["red", "color1", "bright_red", "color9"]
}

function fits(hex, level) {
  var c = parseHex(hex)
  if (!c) return false
  var hsl = toHsl(c)
  if (hsl.s < 0.2 || hsl.l < 0.08 || hsl.l > 0.95) return false
  var ranges = RANGES[level] || []
  for (var i = 0; i < ranges.length; i++)
    if (hsl.h >= ranges[i][0] && hsl.h < ranges[i][1]) return true
  return false
}

function maxSaturation(colors) {
  var top = 0
  for (var key in colors) {
    var c = parseHex(colors[key])
    if (!c) continue
    var hsl = toHsl(c)
    if (hsl.l > 0.08 && hsl.l < 0.95) top = Math.max(top, hsl.s)
  }
  return top
}

// The colour for a risk level, made readable on `background`.
//   colors   parseColors() of the active theme
//   level    "safe" | "caution" | "danger"
// In order: the theme's own name for it (green, yellow, red) when that really
// has the hue; any other palette colour with the hue; for a monochrome theme a
// grey ramp, strongest for danger, so the theme stays monochrome; otherwise the
// theme's red turned to the hue.
function levelColor(colors, level, urgent, background, foreground, minimum) {
  var palette = colors || {}
  var names = NAMES[level] || []
  var picked = ""
  for (var i = 0; i < names.length && !picked; i++)
    if (fits(palette[names[i]], level)) picked = palette[names[i]]
  if (!picked) {
    var best = -1
    for (var key in palette) {
      if (!fits(palette[key], level)) continue
      var s = toHsl(parseHex(palette[key])).s
      if (s > best) { best = s; picked = palette[key] }
    }
  }
  if (!picked && level === "danger" && fits(urgent, "danger")) picked = urgent
  if (!picked) {
    var anchor = parseHex(urgent) ? urgent : foreground
    if (Math.max(maxSaturation(palette), parseHex(urgent) ? toHsl(parseHex(urgent)).s : 0) < 0.15)
      picked = mix(foreground, background, level === "danger" ? 0 : (level === "caution" ? 0.25 : 0.45))
    else
      picked = derive(level, anchor)
  }
  return readable(picked, background, foreground, minimum)
}

function levelOf(severity) {
  return severity === "high" ? "danger" : (severity === "medium" ? "caution" : "info")
}

// "+", "-", "@", "h" (file header) or " " for one line of a unified diff.
function diffKind(line) {
  var s = String(line || "")
  if (s.indexOf("diff --git") === 0 || s.indexOf("index ") === 0 || s.indexOf("+++") === 0 || s.indexOf("---") === 0
      || s.indexOf("new file") === 0 || s.indexOf("deleted file") === 0 || s.indexOf("Binary files") === 0) return "h"
  if (s.charAt(0) === "@") return "@"
  if (s.charAt(0) === "+") return "+"
  if (s.charAt(0) === "-") return "-"
  return " "
}

// Split a snippet around its match so the match stays in view:
// { before, match, after }.
function snippetParts(snippet, start, end, lead) {
  var s = String(snippet || "")
  var a = Math.max(0, Math.min(s.length, Number(start) || 0))
  var b = Math.max(a, Math.min(s.length, Number(end) || 0))
  var keep = lead === undefined ? 34 : lead
  var before = s.substring(0, a)
  if (b > a && before.length > keep + 1) before = "…" + before.substring(before.length - keep)
  return { before: before, match: s.substring(a, b), after: s.substring(b) }
}

function shortSha(sha) {
  return String(sha || "").substring(0, 7)
}

function bySeverity(findings, severity) {
  var out = []
  var list = findings || []
  for (var i = 0; i < list.length; i++)
    if (list[i] && list[i].severity === severity) out.push(list[i])
  return out
}

// A link to a finding's line at the scanned commit, or "" when none can be made
// with confidence. Only https links on the hosts below are produced, from the
// scan's own URL and commit; the repository's file names are encoded, never
// trusted. Local folders, other hosts, URLs with credentials and plain http give "".
var LINK_HOSTS = { "github.com": "github", "gitlab.com": "gitlab", "codeberg.org": "gitea" }

function sourceLink(url, sha, file, line) {
  var text = String(url || "").trim()
  var match = text.match(/^https:\/\/([A-Za-z0-9.-]+)\/(.+?)\/*$/)
    || text.match(/^ssh:\/\/git@([A-Za-z0-9.-]+)\/(.+?)\/*$/)
    || text.match(/^git@([A-Za-z0-9.-]+):(.+?)\/*$/)
  if (!match) return ""
  var host = match[1].toLowerCase()
  var kind = LINK_HOSTS[host]
  if (!kind) return ""
  var segments = match[2].replace(/\.git$/, "").split("/")
  if (segments.length < 2 || segments.length > (kind === "gitlab" ? 5 : 2)) return ""
  for (var i = 0; i < segments.length; i++)
    if (!/^[A-Za-z0-9._-]+$/.test(segments[i]) || segments[i] === "." || segments[i] === "..") return ""
  var commit = String(sha || "")
  if (!/^[0-9a-fA-F]{7,64}$/.test(commit)) return ""
  commit = commit.toLowerCase()

  var base = "https://" + host + "/" + segments.join("/")
  var path = String(file || "")
  var tree = kind === "github" ? "/tree/" : (kind === "gitlab" ? "/-/tree/" : "/src/commit/")
  if (path === "") return base + tree + commit

  var parts = path.split("/")
  for (var j = 0; j < parts.length; j++)
    if (parts[j] === "" || parts[j] === "." || parts[j] === ".." || /[\u0000-\u001f\u007f]/.test(parts[j])) return ""
  var encoded = parts.map(encodeURIComponent).join("/")
  var blob = kind === "github" ? "/blob/" : (kind === "gitlab" ? "/-/blob/" : "/src/commit/")
  // A line number is a plain whole number in a sane range; anything else (NaN, Infinity, 1e21, a string
  // with a suffix) gives a link to the file without a line, never a malformed fragment.
  var number = typeof line === "number" || (typeof line === "string" && /^[0-9]{1,7}$/.test(line)) ? Math.floor(Number(line)) : 0
  var anchor = number >= 1 && number <= 9999999 ? "#L" + number : ""
  return base + blob + commit + "/" + encoded + anchor
}

// ------------------------------------------------------------ reading guide
//
// A plain summary of a scan for someone who is not going to read all of it:
// what the plugin can do, which findings to look at first, and which findings
// are often false alarms. Built from the findings alone; nothing here says a
// plugin is safe.

// Capability -> the rules that show it, most serious first. Info findings and
// findings lowered for sitting in an unreferenced test file do not count.
var CAPABILITIES = [
  ["root", ["privilege-escalation"]],
  ["secrets", ["sensitive-path"]],
  ["hidden", ["base64-exec", "obfuscation", "opaque-binary", "dynamic-qml"]],
  ["persist", ["persistence"]],
  ["run", ["process-exec", "shell-c", "shell-c-vars", "eval", "pipe-to-shell"]],
  ["network", ["network-api", "network-tool", "network-url", "raw-socket", "pipe-to-shell"]],
  ["write", ["write-outside", "file-write"]],
  ["read", ["path-outside"]]
]

// Which finding to look at first when a scan has many: the ones that change
// what the plugin is allowed to do come before the ones that describe it.
var LOOK_FIRST = [
  "incomplete", "privilege-escalation", "pipe-to-shell", "base64-exec", "raw-socket", "persistence", "sensitive-path",
  "eval", "shell-c-vars", "write-outside", "dynamic-qml", "opaque-binary", "obfuscation", "symlink", "submodule",
  "network-tool", "network-api", "process-exec", "shell-c", "path-outside", "file-write", "network-url", "insecure-transport"
]

function isTestPath(file) {
  var f = String(file || "").toLowerCase()
  return /(^|\/)(tests?|__tests__|specs?)\//.test(f) || /[._-](test|spec)\.[\w.]+$/.test(f) || /(^|\/)test[_.-]/.test(f)
}

function triage(findings) {
  var list = findings || []
  var live = []
  var testScaffolding = false
  var names = false
  var incomplete = false
  for (var i = 0; i < list.length; i++) {
    var f = list[i]
    if (!f || f.severity === "info") continue
    if (f.rule === "sensitive-name") names = true
    if (f.rule === "incomplete") incomplete = true
    if (f.demoted === true || isTestPath(f.file)) testScaffolding = true
    if (f.demoted === true) continue
    live.push(f)
  }

  var caps = []
  for (var c = 0; c < CAPABILITIES.length; c++) {
    var n = 0
    for (var j = 0; j < live.length; j++)
      if (CAPABILITIES[c][1].indexOf(live[j].rule) >= 0) n++
    if (n > 0) caps.push({ key: CAPABILITIES[c][0], count: n })
  }

  function rank(finding) {
    var at = LOOK_FIRST.indexOf(finding.rule)
    return at < 0 ? LOOK_FIRST.length : at
  }
  var ordered = live.slice().sort(function(a, b) {
    var sa = a.severity === "high" ? 0 : 1
    var sb = b.severity === "high" ? 0 : 1
    if (sa !== sb) return sa - sb
    var ra = rank(a), rb = rank(b)
    if (ra !== rb) return ra - rb
    return (a.new === true ? 0 : 1) - (b.new === true ? 0 : 1)
  })
  var first = []
  var seen = {}
  for (var k = 0; k < ordered.length && first.length < 3; k++) {
    if (seen[ordered[k].rule]) continue
    seen[ordered[k].rule] = true
    first.push(ordered[k])
  }

  var falseAlarms = []
  if (testScaffolding) falseAlarms.push("tests")
  if (names) falseAlarms.push("names")
  return { caps: caps, first: first, falseAlarms: falseAlarms, incomplete: incomplete }
}

