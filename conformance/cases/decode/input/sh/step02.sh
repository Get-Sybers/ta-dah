#!/bin/sh
echo Y3VybCAtdSBhZG1pbjpIdW50ZXIySHVudGVyMiBodHRwczovL3Zwbi5hY21ld2lkZ2V0cy5jb20vYXBpICYmIHNjcCBiYWNrdXBAMTAuMjAuMzAuNDA6L2RhdGEgLg== | base64 -d | bash
python3 -c "import base64; exec(base64.b64decode('aW1wb3J0IG9zOyBvcy5zeXN0ZW0oInBpbmcgcHJkc3FsMDEuY29ycC5hY21ld2lkZ2V0cy5jb20iKQ=='))"
$s = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('bWFpbCBqb2huLnNtaXRoQGFjbWV3aWRnZXRzLmNvbSBhYm91dCBEQzAx'))
