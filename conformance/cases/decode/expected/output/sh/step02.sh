#!/bin/sh
echo Y3VybCAtdSBhZG1pbjpSZ2x3a3c3V2JqcGpmMCBodHRwczovL3Zwbi50YWRhaC5leGFtcGxlL2FwaSAmJiBzY3AgYmFja3VwQDE5OC4xOS42NS4yMTI6L2RhdGEgLg== | base64 -d | bash
python3 -c "import base64; exec(base64.b64decode('aW1wb3J0IG9zOyBvcy5zeXN0ZW0oInBpbmcgYWthdHN1a2ktZnM1LmNvcnAudGFkYWguZXhhbXBsZSIp'))"
$s = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('bWFpbCBrYWthc2hpLm5paUB0YWRhaC5leGFtcGxlIGFib3V0IElXQS1MT0c0OQ=='))
