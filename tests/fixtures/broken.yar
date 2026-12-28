/* Rules libyara would reject. The linter still reports findings for them, so a
   reader is told both what is wrong with the rule and that it would not run. */

rule No_Condition : test
{
    meta:
        description = "the condition section is missing"
    strings:
        $a = "abcdefgh"
        $b = "ijklmnop"
}

rule Undefined_In_Condition : test
{
    meta:
        description = "the condition names a string that does not exist"
    strings:
        $a = "abcdefgh"
    condition:
        $a and $missing
}

rule Duplicate_Identifier : test
{
    meta:
        description = "the same identifier is defined twice"
    strings:
        $a = "abcdefgh"
        $a = "ijklmnop"
    condition:
        $a
}

rule Offset_Of_A_String_That_Does_Not_Exist : test
{
    meta:
        description = "the condition reads the offset of a string the rule never defines"
    strings:
        $a = "abcdefgh"
    condition:
        @missing < 0x4000 and $a
}
