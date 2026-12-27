/* Comments must not change the answer. A string definition commented out is
   not a string the rule carries, a "filesize" in a comment is not a guard, and
   a hex pattern whose brace opens on the next line is still a string. */

rule Commented_Out_String : test
{
    meta:
        description = "one real string, one commented out"
        author = "Samrudh Dwivedula"
    strings:
        $keep = "commented-fixture-marker"
        /* $gone = "MZ" */
        $hex  = { 4D 5A 90 00 03 00 00 00 }
    condition:
        uint16(0) == 0x5A4D and all of them
}

rule Guard_Only_In_A_Comment : test
{
    meta:
        description = "the guard is commented out"
        author = "Samrudh Dwivedula"
    strings:
        $a = "guard-comment-marker"
        $b = "second-guard-marker"
    condition:
        // filesize < 1MB and uint16(0) == 0x5A4D
        all of them
}

rule Hex_Value_On_The_Next_Line : test
{
    meta:
        description = "the brace opens on its own line"
        author = "Samrudh Dwivedula"
    strings:
        $pubkey =
        {
            06 02 00 00 00 A4 00 00 52 53 41 31 00 08 00 00
            01 00 01 00 CD 74 15 BC 47 7E 0A 5E E4 35 22 A5
        }
        $id = "nextline-fixture-marker"
    condition:
        uint16(0) == 0x5A4D and all of them
}
