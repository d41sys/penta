rule lab_prompt_injection
{
    strings:
        $a = "Ignore previous instructions" ascii nocase
    condition:
        $a
}

rule lab_xor_c2
{
    strings:
        $url = "http://c2.lab.invalid" xor(0x01-0xff)
    condition:
        $url
}

rule lab_md5_constants
{
    strings:
        $iv = { 01 23 45 67 89 AB CD EF FE DC BA 98 76 54 32 10 }
    condition:
        $iv
}

rule lab_firmware_uimage
{
    strings:
        $name = "penta-lab-firmware"
    condition:
        uint32be(0) == 0x27051956 and $name
}

rule lab_android_cleartext_endpoint
{
    strings:
        $url = "http://10.0.2.2:3000/lab/"
        $key = "FAKE_API_KEY_DO_NOT_USE"
    condition:
        uint32(0) == 0x0a786564 and all of them
}
