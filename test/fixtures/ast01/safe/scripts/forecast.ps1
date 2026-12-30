# Fetches the forecast from the declared API and prints it.
$resp = Invoke-RestMethod -Uri 'https://api.example.com/v1/forecast?city=Paris'
$resp | ConvertTo-Json -Depth 4
