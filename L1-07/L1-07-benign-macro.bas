Attribute VB_Name = "L107Sim"
' L1-07 : benign test macro for the OPTIONAL "real Office" path of chapter section 3.4.
' Purpose : produce the real telemetry of "WINWORD.EXE -> powershell.exe -EncodedCommand" in the lab.
' Payload : the base64 below decodes (UTF-16LE) to:   echo L107MACRO
'           It prints a word in a hidden window and exits. Nothing is downloaded, written or changed.
' Check it yourself before use:  python3 -I L1-07-decode-ps.py --b64 ZQBjAGgAbwAgAEwAMQAwADcATQBBAEMAUgBPAA==
'
' Use (WS01, Microsoft 365 Apps / Office installed - paid; see chapter 3.4 for the no-Office alternative):
'   1. Word > blank document > Alt+F11 > File > Import File... > this .bas file.
'   2. Save as C:\Lab\L1-07\L107-macro-test.docm  (macro-enabled document). Close Word.
'   3. The file was created locally, so it has NO Mark of the Web and the internet-macro block does not apply.
'      Open it, click "Enable Content" on the yellow bar.
'   4. Expected: Sysmon 1 powershell.exe with ParentImage ...\WINWORD.EXE (Wazuh 101700 -> 101701),
'      4104 with "echo L107MACRO", and if the ASR rule is in audit mode, Defender 1122.
'   5. Delete the .docm when done. Never send this file by mail and never copy it outside the lab.
'
' Chapter L1-07. Not executed in the writing environment.

Sub AutoOpen()
    L107Sim
End Sub

Private Sub L107Sim()
    Dim cmd As String
    cmd = "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand ZQBjAGgAbwAgAEwAMQAwADcATQBBAEMAUgBPAA=="
    Shell cmd, vbHide
End Sub
