#!/bin/sh
echo Y3VybCAtdSBhZG1pbjpSZ2x3a3c3V2JqcGpmMCBodHRwczovL3Zwbi50YWRhaC5leGFtcGxlL2FwaSAmJiBzY3AgYmFja3VwQDE5OC4xOS42NS4yMTI6L2RhdGEgLg== | base64 -d | bash
python3 -c "import base64; exec(base64.b64decode('aW1wb3J0IG9zOyBvcy5zeXN0ZW0oInBpbmcgc2FpcGgtNzYuY29ycC50YWRhaC5leGFtcGxlIik='))"
$s = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('bWFpbCBvcmxhLm9sc2VuQHRhZGFoLmV4YW1wbGUgYWJvdXQgU0hBTEUtNjY='))
