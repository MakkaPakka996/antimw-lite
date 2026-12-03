// 只匹配官方无害 EICAR 测试字符串，用于验证 YARA 集成。
rule Course_EICAR_Test_File
{
    meta:
        description = "Detects the harmless EICAR anti-malware test string"
        purpose = "Course demonstration only"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

// 匹配课程自定义文本标记；该标记不包含或执行勒索代码。
rule Course_Simulated_Ransomware_Marker
{
    meta:
        description = "Detects a harmless course-only ransomware simulation marker"
        purpose = "Course demonstration only; contains no executable code"
    strings:
        $marker = "ANTIMW-LITE-SIMULATED-RANSOMWARE-MARKER-v1"
    condition:
        $marker
}
