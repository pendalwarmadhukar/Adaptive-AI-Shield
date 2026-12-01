$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
if ((git branch --show-current) -ne 'v2-development') { throw 'Use v2-development only.' }
foreach ($port in @(7860, 7861)) {
    if (Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue) {
        throw "Port $port is already in use. Existing processes were not changed."
    }
}
if (-not (Test-Path -LiteralPath '.shield-secrets/gateway_admin_key')) {
    throw 'Run python shield_local.py gateway-init first.'
}
$python = Join-Path $PSScriptRoot '.venv-test\Scripts\python.exe'
$gateway = Start-Process -FilePath $python -ArgumentList @('shield_local.py', 'run-mock') -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -PassThru -RedirectStandardOutput 'phase2-gateway-server.log' -RedirectStandardError 'phase2-gateway-server-error.log'
$chatbot = Start-Process -FilePath $python -ArgumentList @('protected_chatbot.py') -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -PassThru -RedirectStandardOutput 'phase2-chatbot-server.log' -RedirectStandardError 'phase2-chatbot-server-error.log'
@{ gateway_launcher_pid = $gateway.Id; chatbot_pid = $chatbot.Id } | ConvertTo-Json | Set-Content -Encoding utf8 '.gateway-local-processes.json'
Write-Output 'Started local mock-only gateway and chatbot. No existing services were stopped.'
Write-Output 'Dashboard: http://127.0.0.1:7860'
Write-Output 'Management: http://127.0.0.1:7860/gateway/console'
Write-Output 'Chatbot: http://127.0.0.1:7861'
