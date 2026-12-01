$credential = Read-Host 'Application API key' -AsSecureString
$key = [System.Net.NetworkCredential]::new('', $credential).Password
$headers = @{ Authorization = 'Bearer ' + $key }
$body = @{ messages = @(@{ role = 'user'; content = 'Explain how rainbows form.' }) } | ConvertTo-Json -Depth 5
try {
    Invoke-RestMethod -Uri 'http://127.0.0.1:7860/api/v1/gateway/chat' -Method Post -Headers $headers -ContentType 'application/json' -Body $body | ConvertTo-Json -Depth 8
} catch {
    # Do not dump request objects or headers containing the credential.
    Write-Output 'Gateway rejected the request or is unavailable. Inspect its metadata events.'
} finally {
    $key = $null
    $headers = $null
}
