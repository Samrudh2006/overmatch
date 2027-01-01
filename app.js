/* overmatch - YARA rule overmatch linter, browser build.
 *
 * This is the same set of checks and the same weights as overmatch.py. It reads
 * rule source; it never compiles or runs a rule. tests/parity.mjs checks that
 * both builds report the same findings on the same fixtures.
 */
(function () {
  "use strict";

  var VERSION = "1.0.0";

  var FINDINGS = {
    OM101: {
      title: "String shorter than 4 bytes", severity: "high", weight: 25,
      why: "A 1-3 byte literal occurs by chance in ordinary files. Four bytes is the usual floor for a content string that is meant to be evidence.",
      fix: "Lengthen the literal, or anchor it (at/offset) or pair it with a file-type guard."
    },
    OM102: {
      title: "any of them with fewer than three strings", severity: "high", weight: 25,
      why: "'any of them' over one or two strings is the same test as 'this string, or this other one'. The rule fires on the weakest string it has.",
      fix: "Require a count ('2 of them') or add strings so the alternatives are real."
    },
    OM103: {
      title: "No file-size or file-type guard", severity: "medium", weight: 12,
      why: "Without filesize, uint16(0)/uint32(0) magic or an equivalent test, the string is looked for in every file of every type the scanner sees.",
      fix: "Add 'filesize < N' and a magic-byte test that matches the format you hunt."
    },
    OM104: {
      title: "Wildcard-heavy hex pattern", severity: "high", weight: 25,
      why: "A hex pattern that is half wildcards, or that jumps 64 bytes or more, matches far more than the bytes you pinned down.",
      fix: "Pin more bytes, or cut the jump to the smallest span that still covers the code."
    },
    OM105: {
      title: "Generic literal", severity: "high", weight: 20,
      why: "This literal appears in ordinary software and documents. On its own it is not evidence of anything.",
      fix: "Combine it with a string unique to the family, or drop it."
    },
    OM106: {
      title: "Case-insensitive match on a short string", severity: "medium", weight: 10,
      why: "'nocase' multiplies the ways a short string can appear: each letter can flip case, so a five-letter word has 32 spellings.",
      fix: "Drop nocase for short strings, or lengthen the string."
    },
    OM107: {
      title: "Unbounded regex", severity: "high", weight: 20,
      why: "A regex that starts with .* or ends with an open repeat matches across any distance, which is the same as matching almost anything nearby.",
      fix: "Anchor the pattern and bound the gaps: replace .* with a bounded class."
    },
    OM108: {
      title: "Rule rests on a single string", severity: "medium", weight: 15,
      why: "One string is one piece of evidence. Rules built on one string are the ones that turn up in unrelated files.",
      fix: "Add a second, independent string or a structural test."
    },
    OM109: {
      title: "No meta description", severity: "low", weight: 3,
      why: "A rule with no description cannot be reviewed or triaged quickly.",
      fix: "Add meta: description, author and reference."
    },
    OM110: {
      title: "No tags", severity: "low", weight: 2,
      why: "Tags are how a rule is scoped and excluded later.",
      fix: "Add tags such as the family, the platform and the ATT&CK technique."
    },
    OM112: {
      title: "Literal is a well-known algorithm or format constant", severity: "medium", weight: 0,
      why: "This literal is a published constant - an initialisation vector, a table opening, a container magic - so every implementation of that algorithm or format contains it. A rule built on it matches libraries that have nothing to do with the thing you are hunting.",
      fix: "Keep the constant only if it is paired with a string unique to the family, and anchor it to a structural test such as the header the constant lives in."
    },
    OM113: {
      title: "String is defined but the condition never references it", severity: "low", weight: 5,
      why: "The rule carries a string its condition never tests, so that literal is not part of the decision the rule makes. It is usually a copy-paste left over from a longer rule, and it hides what the rule really depends on. The weight is small because the property does not predict overmatching: 0 of the 98 corpus rules that carry it fired on any of the 699 benign files, against 0.5% of rules without it.",
      fix: "Reference the string in the condition, or delete it so the rule says what it actually tests."
    }
  };

  var BANDS = [[70, "severe"], [45, "high"], [20, "moderate"], [0, "low"]];
  var BAND_ORDER = { low: 0, moderate: 1, high: 2, severe: 3 };

  var GENERIC_LITERALS = {};
  [
    "http://", "https://", "www.", ".com", ".exe", ".dll", ".sys", ".txt",
    "microsoft", "windows", "this program", "this file", "cannot be run",
    "powershell", "cmd.exe", "kernel32", "advapi32", "user32.dll", "ntdll",
    "<?xml", "<html", "<script", "</script>", "<body", "<head", "javascript",
    "content-type", "user-agent", "mozilla", "select ", "insert into",
    "\\x00", "%s%s", "%d%d", "password", "admin", "root", "error", "warning",
    "software\\", "currentversion", "temp", "appdata", "system32"
  ].forEach(function (s) { GENERIC_LITERALS[s] = true; });

  /* A curated list, deliberately short: constants whose presence in ordinary software
     is structural rather than accidental. A long list of hex strings would be the
     generic literal check again. Kept identical to CONSTANTS in overmatch.py. */
  var CONSTANTS = [
    ["the MD5 initialisation vector, word 1", [0x01, 0x23, 0x45, 0x67]],
    ["the MD5 initialisation vector, word 2", [0x89, 0xab, 0xcd, 0xef]],
    ["the MD5 initialisation vector, word 3", [0xfe, 0xdc, 0xba, 0x98]],
    ["the MD5 initialisation vector, word 4", [0x76, 0x54, 0x32, 0x10]],
    ["the SHA-1 initialisation vector, word 1", [0x67, 0x45, 0x23, 0x01]],
    ["the SHA-1 initialisation vector, word 2", [0xef, 0xcd, 0xab, 0x89]],
    ["the SHA-256 initialisation vector, word 1", [0x6a, 0x09, 0xe6, 0x67]],
    ["the MD5/SHA-1 round constant", [0xd7, 0x6a, 0xa4, 0x78]],
    ["the AES S-box opening", [0x63, 0x7c, 0x77, 0x7b]],
    ["the base64 alphabet", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"],
    ["the ZIP local-file header", [0x50, 0x4b, 0x03, 0x04]],
    ["the gzip header", [0x1f, 0x8b, 0x08]],
    ["the ELF header", [0x7f, 0x45, 0x4c, 0x46]],
    ["the PNG signature", [0x89, 0x50, 0x4e, 0x47]]
  ];

  function sameBytes(a, b) {
    if (a.length !== b.length) return false;
    for (var i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
    return true;
  }

  /* Hex with no wildcards or jumps, as bytes; null when the pattern is not a
     fixed sequence, because a wildcard is not the constant. */
  function hexBytes(value) {
    var body = String(value).replace(/[{}]/g, "").trim();
    if (!body) return null;
    var tokens = body.split(/\s+/);
    var out = [];
    for (var i = 0; i < tokens.length; i++) {
      if (!/^[0-9a-fA-F]{2}$/.test(tokens[i])) return null;
      out.push(parseInt(tokens[i], 16));
    }
    return out.length ? out : null;
  }

  function constantFor(bytes) {
    if (!bytes) return null;
    for (var i = 0; i < CONSTANTS.length; i++) {
      var want = CONSTANTS[i][1];
      if (typeof want === "string") {
        var codes = [];
        for (var j = 0; j < want.length; j++) codes.push(want.charCodeAt(j));
        want = codes;
      }
      if (sameBytes(bytes, want)) return CONSTANTS[i][0];
    }
    return null;
  }

  function bandFor(score) {
    for (var i = 0; i < BANDS.length; i++) {
      if (score >= BANDS[i][0]) return BANDS[i][1];
    }
    return "low";
  }

  /* Blank out comments, keeping every offset and newline in place. */
  function blankComments(text) {
    var out = text.split("");
    var i = 0, n = text.length, state = "normal", prev = "";
    while (i < n) {
      var ch = text[i];
      if (state === "line") {
        if (ch === "\n") { state = "normal"; } else { out[i] = " "; }
        i++; continue;
      }
      if (state === "block") {
        if (ch === "*" && text[i + 1] === "/") {
          out[i] = " "; out[i + 1] = " "; i += 2; state = "normal"; continue;
        }
        if (ch !== "\n") out[i] = " ";
        i++; continue;
      }
      if (state === "dq") {
        if (ch === "\\") { i += 2; continue; }
        if (ch === '"') { state = "normal"; prev = '"'; }
        i++; continue;
      }
      if (state === "regex") {
        if (ch === "\\") { i += 2; continue; }
        if (ch === "/") { state = "normal"; prev = "/"; }
        i++; continue;
      }
      if (ch === "/" && text[i + 1] === "/") { out[i] = " "; state = "line"; i++; continue; }
      if (ch === "/" && text[i + 1] === "*") { out[i] = " "; state = "block"; i++; continue; }
      if (ch === '"') { state = "dq"; i++; continue; }
      if (ch === "/" && prev === "=") { state = "regex"; i++; continue; }
      if (!/\s/.test(ch)) prev = ch;
      i++;
    }
    return out.join("");
  }

  function countNewlines(s, upto) {
    var n = 0;
    for (var i = 0; i < upto && i < s.length; i++) if (s.charCodeAt(i) === 10) n++;
    return n;
  }

  function findRules(text) {
    /* Braces are matched in the masked view, where string and regex bodies are blank
     * too: a literal such as "type={" otherwise opens a brace that never closes, the
     * body scan runs to the end of the file and the rule is dropped. That lost 288
     * corpus rules from the count. */
    var cleaned = maskForSections(text);
    var re = /(^|\n)[ \t]*(?:private\s+|global\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)/g;
    var out = [], m;
    while ((m = re.exec(cleaned)) !== null) {
      var name = m[2];
      var after = m.index + m[0].length;
      var brace = cleaned.indexOf("{", after);
      if (brace < 0) continue;
      var depth = 0, end = -1;
      for (var i = brace; i < cleaned.length; i++) {
        if (cleaned[i] === "{") depth++;
        else if (cleaned[i] === "}") {
          depth--;
          if (depth === 0) { end = i; break; }
        }
      }
      if (end < 0) continue;
      var header = cleaned.slice(after, brace);
      var tags = "";
      var colon = header.indexOf(":");
      if (colon >= 0) tags = header.slice(colon + 1).trim();
      /* The line the rule starts on, and the line its body starts on: a finding about
       * the rule belongs on the first, a finding about a string is counted from the
       * second. The regex may begin at the newline before the keyword, so the offset
       * is taken at the keyword itself. */
      var at = m.index + (m[1] ? m[1].length : 0);
      out.push({ name: name, tags: tags, start: brace + 1, end: end,
                 line: countNewlines(cleaned, at) + 1,
                 bodyLine: countNewlines(cleaned, brace) + 1 });
      re.lastIndex = end;
    }
    return out;
  }

  var SECTION_KEYWORD = /(?:^|[\s{}])(meta|strings|condition)\s*:/g;

  /* The body with comments and string bodies blanked, every offset kept, so a
     literal that contains "condition:" cannot open a section. */
  function maskForSections(text) {
    var out = text.split("");
    var i = 0, n = text.length, state = "normal", prev = "";
    while (i < n) {
      var ch = text[i];
      if (state === "line") {
        if (ch === "\n") { state = "normal"; } else { out[i] = " "; }
        i++; continue;
      }
      if (state === "block") {
        if (ch === "*" && text[i + 1] === "/") {
          out[i] = " "; out[i + 1] = " "; i += 2; state = "normal"; continue;
        }
        if (ch !== "\n") out[i] = " ";
        i++; continue;
      }
      if (state === "dq") {
        if (ch === "\\") { out[i] = " "; if (i + 1 < n) out[i + 1] = " "; i += 2; continue; }
        if (ch === '"') { out[i] = " "; state = "normal"; prev = '"'; i++; continue; }
        out[i] = " "; i++; continue;
      }
      if (state === "regex") {
        if (ch === "\\") { out[i] = " "; if (i + 1 < n) out[i + 1] = " "; i += 2; continue; }
        if (ch === "/") { out[i] = " "; state = "normal"; prev = "/"; i++; continue; }
        out[i] = " "; i++; continue;
      }
      if (ch === "/" && text[i + 1] === "/") { out[i] = " "; state = "line"; i++; continue; }
      if (ch === "/" && text[i + 1] === "*") { out[i] = " "; state = "block"; i++; continue; }
      if (ch === '"') { out[i] = " "; state = "dq"; i++; continue; }
      if (ch === "/" && prev === "=") { out[i] = " "; state = "regex"; i++; continue; }
      if (!/\s/.test(ch)) prev = ch;
      i++;
    }
    return out.join("");
  }

  /* Split a rule body into meta / strings / condition text. The keywords are
     found wherever they sit, not only at the start of a line: a rule written on
     one line is valid YARA, and a line-anchored split read that whole body as
     meta and reported a rule with a two-byte literal as nearly clean. */
  function splitSections(body, withOffsets) {
    var masked = maskForSections(body);
    var marks = [], seen = {}, m;
    SECTION_KEYWORD.lastIndex = 0;
    while ((m = SECTION_KEYWORD.exec(masked)) !== null) {
      var name = m[1];
      if (seen[name]) continue;
      seen[name] = true;
      marks.push({ name: name, start: m.index + m[0].indexOf(name), end: m.index + m[0].length });
    }
    var sections = { meta: "", strings: "", condition: "" };
    var starts = { meta: null, strings: null, condition: null };
    for (var i = 0; i < marks.length; i++) {
      var stop = i + 1 < marks.length ? marks[i + 1].start : body.length;
      if (starts[marks[i].name] === null) starts[marks[i].name] = marks[i].end;
      sections[marks[i].name] += body.slice(marks[i].end, stop);
    }
    return withOffsets ? { sections: sections, starts: starts } : sections;
  }

  var STRING_DEF = /\$[A-Za-z0-9_]*\s*=/g;

  function parseStrings(text) {
    var strings = [], m;
    STRING_DEF.lastIndex = 0;
    while ((m = STRING_DEF.exec(text)) !== null) {
      var ident = m[0].split("=")[0].trim();
      var j = m.index + m[0].length;
      while (j < text.length && /\s/.test(text[j])) j++;
      if (j >= text.length) break;
      var ch = text[j], entry = { id: ident, kind: null, raw: "", value: "", modifiers: "", at: m.index };
      var end = j;
      if (ch === '"') {
        var k = j + 1, buf = "";
        while (k < text.length) {
          if (text[k] === "\\" && k + 1 < text.length) {
            if (text.substr(k, 2) === "\\x" && k + 3 < text.length) { buf += text.substr(k, 4); k += 4; continue; }
            buf += text.substr(k, 2); k += 2; continue;
          }
          if (text[k] === '"') break;
          buf += text[k]; k++;
        }
        entry.kind = "text"; entry.raw = text.slice(j, k + 1); entry.value = buf; end = k + 1;
      } else if (ch === "{") {
        var depth = 0, kk = j;
        while (kk < text.length) {
          if (text[kk] === "{") depth++;
          else if (text[kk] === "}") { depth--; if (depth === 0) { kk++; break; } }
          kk++;
        }
        entry.kind = "hex"; entry.raw = text.slice(j, kk); entry.value = entry.raw; end = kk;
      } else if (ch === "/") {
        var k3 = j + 1;
        while (k3 < text.length) {
          if (text[k3] === "\\") { k3 += 2; continue; }
          if (text[k3] === "/") { k3++; break; }
          k3++;
        }
        entry.kind = "regex"; entry.raw = text.slice(j, k3); entry.value = entry.raw; end = k3;
      } else {
        continue;
      }
      /* Modifiers run to the next string definition, not to the end of the
         line: a rule written on one line has every string on that one line. */
      STRING_DEF.lastIndex = end;
      var nxt = STRING_DEF.exec(text);
      var stop = nxt ? nxt.index : text.length;
      entry.modifiers = text.slice(end, stop).trim();
      strings.push(entry);
      STRING_DEF.lastIndex = end;
    }
    return strings;
  }

  function literalBytes(value) {
    var bytes = [];
    var i = 0;
    while (i < value.length) {
      var ch = value[i];
      if (ch === "\\" && i + 1 < value.length) {
        var nxt = value[i + 1];
        if (nxt === "x" && i + 3 < value.length) {
          var code = parseInt(value.substr(i + 2, 2), 16);
          if (!isNaN(code)) { bytes.push(code); i += 4; continue; }
        }
        var map = { n: 10, t: 9, r: 13, "\\": 92, '"': 34 };
        if (Object.prototype.hasOwnProperty.call(map, nxt)) { bytes.push(map[nxt]); i += 2; continue; }
        bytes.push(nxt.charCodeAt(0)); i += 2; continue;
      }
      var cp = value.codePointAt(i);
      if (cp > 0x7f) {
        var enc = new TextEncoder().encode(String.fromCodePoint(cp));
        for (var e = 0; e < enc.length; e++) bytes.push(enc[e]);
        i += String.fromCodePoint(cp).length;
        continue;
      }
      bytes.push(cp); i++;
    }
    return bytes;
  }

  var HEX_BYTE = /^[0-9a-fA-F?]{2}$/;

  function hexStats(value) {
    var inner = value.trim();
    if (inner[0] === "{") inner = inner.slice(1);
    if (inner[inner.length - 1] === "}") inner = inner.slice(0, -1);
    inner = inner.replace(/\/\/[^\n]*/g, " ");
    var tokens = inner.split(/\s+/).filter(Boolean);
    var total = 0, wild = 0, jump = 0;
    tokens.forEach(function (tok) {
      if (HEX_BYTE.test(tok)) {
        total++;
        if (tok.indexOf("?") >= 0) wild++;
      } else if (/^\[[^\]]+\]$/.test(tok)) {
        var span = tok.slice(1, -1).split("-").pop();
        var hi = parseInt(span, 10);
        if (!isNaN(hi)) jump = Math.max(jump, hi);
        total++;
      }
    });
    return { total: total, wild: wild, jump: jump };
  }

  /* Definite YARA syntax problems, never style. A subset of what libyara
     rejects, not a compile check: a rule that passes here can still fail to
     compile. It exists so a reader who pastes a broken rule is told which part
     is broken instead of being given findings about a rule that would never
     run. */
  function structureIssues(body) {
    var issues = [];
    var cleaned = blankComments(body);
    var sections = splitSections(cleaned);
    var strings = parseStrings(sections.strings);
    var condition = sections.condition.trim();
    if (!condition) issues.push({ code: "Y001", detail: "no condition section" });
    if (maskForSections(cleaned).indexOf("strings:") >= 0 && !strings.length) {
      issues.push({ code: "Y002", detail: "strings section defines no string" });
    }
    var ids = strings.map(function (s) { return s.id; });
    var duplicate = [];
    ids.forEach(function (id, i) {
      /* "$" is an anonymous string; libyara compiles several in one rule. */
      if (id === "$") return;
      if (ids.indexOf(id) !== i && duplicate.indexOf(id) < 0) duplicate.push(id);
    });
    if (duplicate.length) {
      issues.push({ code: "Y003", detail: "duplicate string identifier " + duplicate.sort().join(", ") });
    }
    if (condition) {
      /* A wildcard reference ($b*) matches every identifier with that prefix,
         so it is only undefined when no string carries the prefix. */
      var used = condition.match(/\$[A-Za-z0-9_]+\*?|\$\*/g) || [];
      /* @id, #id and !id name a string too. */
      (condition.match(/[@#!]([A-Za-z0-9_]+)/g) || []).forEach(function (m) { used.push("$" + m.slice(1)); });
      var missing = [];
      used.forEach(function (u) {
        var gone;
        if (u.charAt(u.length - 1) === "*") {
          var prefix = "$" + u.slice(1, -1);
          gone = !ids.some(function (i) { return i.indexOf(prefix) === 0; });
        } else {
          gone = ids.indexOf(u) < 0;
        }
        if (gone && missing.indexOf(u) < 0) missing.push(u);
      });
      if (missing.length) {
        issues.push({ code: "Y004", detail: "condition uses " + missing.sort().join(", ") + ", which is not defined" });
      }
    }
    return issues;
  }

  function lintRule(name, tags, body, bodyLine) {
    /* Comments are blanked first, keeping every offset: a string definition
       commented out is not a string the rule carries, a "filesize" in a
       comment is not a guard, and a "description" in a comment is not a meta
       description. */
    body = blankComments(body);
    var split = splitSections(body, true);
    var sections = split.sections;
    var stringsAt = split.starts.strings;
    var strings = parseStrings(sections.strings);

    function lineOf(at) {
      if (bodyLine == null || stringsAt == null || at == null) return null;
      return bodyLine + countNewlines(body, stringsAt + at);
    }
    var condition = sections.condition.replace(/\s+/g, " ").trim();
    var cond = condition.toLowerCase();
    var findings = [];

    function add(fid, detail, evidence, at) {
      var meta = FINDINGS[fid];
      var finding = {
        id: fid, title: meta.title, severity: meta.severity, weight: meta.weight,
        why: meta.why, fix: meta.fix, detail: detail, evidence: evidence || ""
      };
      var line = lineOf(at);
      if (line != null) finding.line = line;
      findings.push(finding);
    }

    strings.forEach(function (s) {
      var constantBytes = s.kind === "text" ? literalBytes(s.value)
        : (s.kind === "hex" ? hexBytes(s.value) : null);
      var constantName = constantFor(constantBytes);
      if (constantName) add("OM112", s.id + " is " + constantName, s.raw, s.at);
      if (s.kind === "text") {
        var bytes = literalBytes(s.value);
        var mods = s.modifiers.toLowerCase();
        if (bytes.length > 0 && bytes.length < 4) add("OM101", s.id + " is " + bytes.length + " byte(s)", s.raw, s.at);
        if (mods.indexOf("nocase") >= 0 && bytes.length <= 5) add("OM106", s.id + " is " + bytes.length + " bytes with nocase", s.raw, s.at);
        var low = "";
        for (var i = 0; i < bytes.length; i++) low += String.fromCharCode(bytes[i]);
        low = low.toLowerCase();
        if (GENERIC_LITERALS[low]) add("OM105", s.id + " is a generic literal", s.raw, s.at);
      } else if (s.kind === "hex") {
        var st = hexStats(s.value);
        if (st.total >= 4 && st.wild / st.total >= 0.5) {
          add("OM104", s.id + " is " + st.wild + "/" + st.total + " wildcard bytes", s.raw.replace(/\s+/g, " ").trim(), s.at);
        } else if (st.jump >= 64) {
          add("OM104", s.id + " jumps up to " + st.jump + " bytes", s.raw.replace(/\s+/g, " ").trim(), s.at);
        }
      } else if (s.kind === "regex") {
        var rx = s.value;
        if (/^\s*\/\.\*/.test(rx) || /\.\*\s*\/$/.test(rx) || rx.indexOf("{0,}") >= 0) {
          add("OM107", s.id + " is unbounded", s.raw, s.at);
        }
      }
    });

    if (/\bany\s+of\s+them\b/.test(cond) && strings.length < 3) {
      add("OM102", "any of them over " + strings.length + " string(s)", condition.slice(0, 120));
    }

    var guarded = cond.indexOf("filesize") >= 0 || /\b(?:u?int(?:8|16|32)(?:be)?)\s*\(\s*0\s*\)/.test(cond);
    if (strings.length && !guarded) add("OM103", "condition has no filesize or magic-byte test", condition.slice(0, 120));
    if (strings.length === 1) add("OM108", "rule has a single string (" + strings[0].id + ")", strings[0].raw);

    /* A string the condition never names is dead weight: the rule is not testing
       what its author wrote. "any of them", "N of them" and "$*" cover every
       string, and a wildcard covers the family it names, so those are exempt. */
    if (strings.length && cond) {
      var coversAll = /\b(?:all|any|\d+)\s+of\s+them\b/.test(cond) || condition.indexOf("$*") >= 0;
      if (!coversAll) {
        var named = condition.match(/\$[A-Za-z0-9_]+/g) || [];
        /* @id, #id and !id reference a string too: offset, count, length. */
        (condition.match(/[@#!]([A-Za-z0-9_]+)/g) || []).forEach(function (m) { named.push("$" + m.slice(1)); });
        var wild = condition.match(/\$[A-Za-z0-9_]*\*/g) || [];
        strings.forEach(function (s) {
          if (s.id === "$" || named.indexOf(s.id) >= 0) return;
          var covered = wild.some(function (w) { return s.id.indexOf(w.slice(0, -1)) === 0; });
          if (!covered) add("OM113", s.id + " is defined but the condition never references it", s.raw, s.at);
        });
      }
    }

    var metaText = sections.meta.toLowerCase();
    if (metaText.indexOf("description") < 0) add("OM109", "no meta description", "");
    if (!tags) add("OM110", "no tags", "");

    var score = 0;
    findings.forEach(function (f) { score += f.weight; });
    score = Math.min(100, score);

    return { rule: name, tags: tags.split(/\s+/).filter(Boolean), strings: strings.length, score: score, band: bandFor(score), findings: findings, structure: structureIssues(body) };
  }

  function lintText(text) {
    if (typeof text !== "string") {
      throw new TypeError("lintText needs the rule source as a string");
    }
    return findRules(text).map(function (r) {
      var rule = lintRule(r.name, r.tags, text.slice(r.start, r.end), r.bodyLine);
      rule.line = r.line;
      return rule;
    });
  }

  /* ------------------------------------------------------------------ UI */

  var SAMPLE = [
    "rule Suspicious_Downloader",
    "{",
    "    strings:",
    '        $a = "MZ"',
    '        $b = "This program cannot be run in DOS mode"',
    "        $c = { 4D 5A ?? ?? ?? ?? ?? ?? 50 45 }",
    "        $d = /.*powershell.*/",
    "    condition:",
    "        any of them",
    "}",
    ""
  ].join("\n");

  var SAMPLE_GOOD = [
    "rule FamilyX_Config_Marker : malware familyx",
    "{",
    "    meta:",
    '        description = "Twelve-byte config header seen in FamilyX builds since 2024"',
    '        author = "Samrudh Dwivedula"',
    '        reference = "https://example.org/report"',
    "    strings:",
    "        $header = { 6A 40 68 00 30 00 00 68 1B 1F 70 6A }",
    '        $id     = "familyx-c2-id" ascii',
    "        $path   = \"/api/v2/beacon\" ascii",
    "    condition:",
    "        uint16(0) == 0x5A4D and filesize < 2MB and all of them",
    "}",
    ""
  ].join("\n");

  var els = {};

  function esc(s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  function emptyMessage(text) {
    if (!text.trim()) return "Paste a YARA rule in the box: a block that starts with <code>rule Name {</code> and ends with <code>}</code>.";
    if (/\brule\b/.test(text)) return "There is a <code>rule</code> in this text but no complete rule body. A rule needs a name and a closing brace.";
    return "No rule found in this text. Paste a YARA rule (a block starting with <code>rule Name {</code>) and lint again.";
  }

  /* The same four codes the console shows, in the in-page tool: a visitor who
     pastes a rule that would not compile should be told that here too. */
  function structureBlock(r) {
    if (!r.structure || !r.structure.length) return "";
    return '<div class="struct"><b>Would not compile</b><ul>' +
      r.structure.map(function (i) {
        return "<li><code>" + esc(i.code) + "</code> " + esc(i.detail) + "</li>";
      }).join("") +
      '</ul><span class="sub">These are definite YARA errors, a subset of what libyara rejects. A rule that passes here can still fail to compile: this page does not compile anything.</span></div>';
  }

  function render(results) {
    var host = els.results;
    if (!results.length) {
      host.innerHTML = '<div class="clean">' + emptyMessage(els.input.value) + '</div>';
      els.summary.hidden = true;
      return;
    }
    var worst = results.slice().sort(function (a, b) { return b.score - a.score; })[0];
    var totalFindings = results.reduce(function (n, r) { return n + r.findings.length; }, 0);
    els.summary.hidden = false;
    els.scoreEl.innerHTML = worst.score + "<small>/100</small>";
    els.bandEl.className = "band " + worst.band;
    els.bandEl.textContent = worst.band;
    els.barEl.style.width = Math.max(2, worst.score) + "%";
    els.countsEl.textContent = results.length + (results.length === 1 ? " rule" : " rules") +
      " \u00b7 " + totalFindings + (totalFindings === 1 ? " finding" : " findings") +
      " \u00b7 highest: " + worst.rule;

    var html = results.map(function (r) {
      var head = '<div class="finding" style="border-left-color:var(--' + r.band + ')">' +
        '<div class="head"><span class="title">' + esc(r.rule) + '</span>' +
        (r.line ? lineChip(r.line) : "") +
        '<span class="id">' + r.strings + " strings</span>" +
        '<span class="sev">' + r.band + " " + r.score + "/100</span></div>";
      if (!r.findings.length) {
        return head + structureBlock(r) + '<div class="detail">No overmatch properties found.</div></div>';
      }
      return head + structureBlock(r) + r.findings.map(function (f) {
        return '<div class="finding ' + f.severity + '" style="margin:10px 0 0">' +
          '<div class="head"><span class="id">' + f.id + '</span><span class="title">' + esc(f.title) + '</span>' +
          (f.line ? lineChip(f.line) : "") +
          '<span class="sev">' + f.severity + " +" + f.weight + "</span></div>" +
          '<div class="detail">' + esc(f.detail) + "</div>" +
          (f.evidence ? '<div class="evidence">' + esc(f.evidence) + "</div>" : "") +
          '<div class="why">' + esc(f.why) + "</div>" +
          '<div class="fix"><b>Fix:</b> ' + esc(f.fix) + "</div>" +
          "</div>";
      }).join("") + "</div>";
    }).join("");
    host.innerHTML = html;
  }

  /* The line is only worth showing if it takes you to the place. The chip selects that
   * line in the box, which is the closest thing to a jump a paste can offer. */
  function lineChip(line) {
    return '<button type="button" class="fline" data-line="' + line +
      '" title="select this line in the rule">line ' + line + "</button>";
  }

  function selectLine(line) {
    if (!line || !els.input) return;
    var lines = els.input.value.split("\n");
    if (line > lines.length) return;
    var start = 0;
    for (var i = 0; i < line - 1; i++) start += lines[i].length + 1;
    els.input.focus();
    els.input.setSelectionRange(start, start + lines[line - 1].length);
    var lineHeight = parseFloat(window.getComputedStyle(els.input).lineHeight) || 18;
    els.input.scrollTop = Math.max(0, (line - 1) * lineHeight - els.input.clientHeight / 3);
  }

  function run() {
    var text = els.input.value || "";
    var results;
    try {
      results = lintText(text);
    } catch (err) {
      els.results.innerHTML = '<div class="clean">Could not read this rule: ' + esc(err.message) + "</div>";
      return;
    }
    render(results);
  }

  /* The markup this script expects. Pages serves the HTML with a ten-minute
     cache and gives no header control, so a returning reader can run today's
     script against yesterday's page. When that happens the script says so
     instead of wiring listeners to elements that are not there. */
  var MARKUP = "3";

  function markupIsCurrent() {
    return !!(document.body && document.body.getAttribute("data-markup") === MARKUP);
  }

  function sayStaleCopy() {
    var host = document.getElementById("findings") || document.getElementById("main") || document.body;
    if (!host) return;
    var note = document.createElement("div");
    note.className = "clean";
    note.textContent = "This page is an older cached copy and the script behind it is newer, so the tool is not wired up. Reload the page to get the current one.";
    if (host.firstChild) host.insertBefore(note, host.firstChild); else host.appendChild(note);
  }

  function initTool() {
    if (!markupIsCurrent()) { sayStaleCopy(); return; }
    els.input = document.getElementById("rules");
    els.results = document.getElementById("findings");
    if (els.results) {
      els.results.addEventListener("click", function (event) {
        var chip = event.target.closest ? event.target.closest(".fline") : null;
        if (chip) selectLine(Number(chip.dataset.line));
      });
    }
    els.summary = document.getElementById("summary");
    els.scoreEl = document.getElementById("score");
    els.bandEl = document.getElementById("band");
    els.barEl = document.getElementById("bar");
    els.countsEl = document.getElementById("counts");

    els.input.value = SAMPLE;
    var timer = null;
    els.input.addEventListener("input", function () {
      clearTimeout(timer);
      timer = setTimeout(run, 250);
    });
    document.getElementById("lint").addEventListener("click", run);
    document.getElementById("sample").addEventListener("click", function () {
      els.input.value = SAMPLE; run();
    });
    document.getElementById("sample-good").addEventListener("click", function () {
      els.input.value = SAMPLE_GOOD; run();
    });
    run();
  }

  /* ------------------------------------------------------- benchmark panel */

  function stageDate(data, stage) {
    var run = ((data.stages || {})[stage] || {}).run || data.generated;
    if (!run) return "at an unrecorded time";
    var d = new Date(run);
    if (isNaN(d.getTime())) return esc(run);
    /* UTC, so the date on the page is the date in the file and not the
       reader's midnight. */
    return d.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
  }

  function initBench() {
    var host = document.getElementById("bench-body");
    if (!host) return;
    fetch("results/measurement.json").then(function (r) {
      if (!r.ok) throw new Error("no measurement");
      return r.json();
    }).then(function (data) {
      var t = data.totals, b = data.benign, s = data.summary;
      document.getElementById("stats").innerHTML = [
        stat(t.rules.toLocaleString(), "rules linted from " + data.corpora["yara-rules"].rule_files + " + " + data.corpora["signature-base"].rule_files + " rule files in two public corpora"),
        stat(s.flagged_pct + "%", "carry at least one overmatch property (" + s.flagged.toLocaleString() + " rules)"),
        stat((s.bands.high + s.bands.severe).toLocaleString(), "score high or severe"),
        stat(b.rules_matching_any + "", "of them fired on one of " + b.files + " ordinary files")
      ].join("");

      var rows = Object.keys(data.by_finding_benign).map(function (id) {
        var f = data.by_finding_benign[id];
        return "<tr><td class='id'>" + id + "</td><td>" + esc(f.title) + "</td><td class='num'>" + f.severity +
          "</td><td class='num'>" + f.rules_with.toLocaleString() + "</td></tr>";
      }).join("");
      /* The chart is a second reading of the same numbers as the table below it:
         how many rules carry each property, and how many of those fired on an
         ordinary file. A bar is drawn at its final width; the transition only
         softens its arrival, so nothing here is invisible when a script or a
         transition does not run. */
      var bars = document.getElementById("bars");
      if (bars) {
        var most = 0;
        Object.keys(data.by_finding_benign).forEach(function (id) {
          most = Math.max(most, data.by_finding_benign[id].matched_with);
        });
        bars.innerHTML = Object.keys(data.by_finding_benign).map(function (id) {
          var f = data.by_finding_benign[id];
          var width = most ? Math.round((f.matched_with / most) * 100) : 0;
          return '<div class="mbar"><span>' + id + " " + esc(f.title) + "</span>" +
            '<span class="track"><i class="fill" style="--w:' + width + '%"></i></span>' +
            '<span class="n">' + f.matched_with + " of " + f.rules_with + "</span></div>";
        }).join("");
      }

      document.getElementById("finding-table").innerHTML =
        "<tr><th>ID</th><th>Property</th><th class='num'>Severity</th><th class='num'>Rules</th></tr>" + rows;

      document.getElementById("method-note").innerHTML =
        "Each stage carries its own run date. The lint stage ran " + stageDate(data, "lint") +
        "; the compile check and the benign scan ran " + stageDate(data, "scan") + " with libyara " + esc(data.libyara) + ". " +
        "Corpora pinned at <code>" + esc(data.corpora["yara-rules"].commit.slice(0, 10)) + "</code> " +
        "(Yara-Rules/rules) and <code>" + esc(data.corpora["signature-base"].commit.slice(0, 10)) + "</code> " +
        "(Neo23x0/signature-base). " + t.files_compiled + " rule files compile with libyara, " +
        t.files_invalid + " do not. The benign set is " + b.binaries + " ELF binaries from this build image, " +
        b.pe + " Windows PE files unpacked from public PyPI wheels, and " + b.texts +
        " Python standard-library sources; every file is hashed in the results file.";
    }).catch(function () {
      host.innerHTML = '<p class="sub">The measurement file could not be loaded. It ships in the repository at <code>results/measurement.json</code>.</p>';
    });
  }

  function stat(n, label) {    return '<div class="stat"><div class="n">' + n + '</div><div class="l">' + esc(label) + "</div></div>";
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", function () { initTool(); initBench(); });
  } else {
    initTool(); initBench();
  }

  /* The same aggregate overmatch.py prints under "summary" in --json, so a
     report exported from this page and a report from the CLI carry the same
     numbers for the same rules. */
  function summarise(results) {
    var byFinding = {}, bands = { low: 0, moderate: 0, high: 0, severe: 0 };
    Object.keys(FINDINGS).forEach(function (fid) { byFinding[fid] = 0; });
    var total = 0;
    results.forEach(function (r) {
      bands[r.band] += 1;
      total += r.score;
      r.findings.forEach(function (f) { byFinding[f.id] += 1; });
    });
    var flagged = results.length - bands.low;
    return {
      rules: results.length,
      flagged: flagged,
      flagged_pct: results.length ? Math.round(1000 * flagged / results.length) / 10 : 0,
      bands: bands,
      by_finding: byFinding,
      mean_score: results.length ? Math.round(10 * total / results.length) / 10 : 0
    };
  }

  // Which build is this? Read from the record the deploy serves, never baked into the page:
  // a page that carries its own stamp can claim a build it is not, and one that reads it
  // says what the served record says. The reader check (tools/build_reader_check.js) runs
  // this file against a stub DOM and fails if any field renders undefined, NaN or an object.
  function renderBuildLine() {
    var el = document.getElementById("build-line");
    if (!el || typeof fetch !== "function") return;
    fetch("build.json?t=" + Date.now()).then(function (r) {
      if (!r.ok) throw new Error("build.json " + r.status);
      return r.json();
    }).then(function (b) {
      var sha = String((b && (b.commit || b.sha)) || "");
      var when = String((b && b.generated) || "");
      var files = b && b.files ? Object.keys(b.files).length : 0;
      if (!sha || !when || !files) {
        el.textContent = "build record is incomplete: no commit, time or file count to show";
        return;
      }
      // The third thing a reader needs is a hash they can compare, not a count: "17 files
      // hashed" says how many, and a reader who wants to know whether the app.js they are
      // running is the one the record describes needs the hash itself. It comes from the
      // record the page already fetches, never computed here, so there is one writer.
      var tool = (b && b.files && b.files["app.js"]) ? String(b.files["app.js"]) : "";
      el.textContent = "build " + sha.slice(0, 7) + " generated " + when + ", " + files + " files hashed"
        + (tool ? " \u00b7 app.js " + tool.slice(0, 7) : "");
    }).catch(function () {
      el.textContent = "build record unavailable";
    });
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", renderBuildLine);
  else renderBuildLine();

  window.overmatch = { lintText: lintText, summarise: summarise, FINDINGS: FINDINGS, VERSION: VERSION };
})();
