/* Rules written on one line. They are valid YARA, they are what people paste
   from a blog post or a chat message, and the linter used to read the whole
   body as meta: no strings, no condition, a rule carrying "MZ" scored 2. */

rule Oneline_Short_Literal { strings: $a = "MZ" condition: $a }

rule Oneline_Clean : malware example { meta: description = "a guarded one-line rule" author = "Samrudh Dwivedula" strings: $h = { 6A 40 68 00 30 00 00 } $s = "oneline-fixture-id" condition: uint16(0) == 0x5A4D and filesize < 1MB and all of them }

rule Oneline_Keyword_In_Literal { strings: $a = "condition: strings: meta:" condition: $a }
