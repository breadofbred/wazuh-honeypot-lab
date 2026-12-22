# Sets up the Wazuh honeypot lab. Run it from this folder:
#   powershell -ExecutionPolicy Bypass -File setup.ps1
Set-Location $PSScriptRoot
function Stop-If($msg) { if ($LASTEXITCODE -ne 0) { Write-Host "`n$msg" -ForegroundColor Red; exit 1 } }

docker info *> $null
Stop-If "Docker isn't running. Open Docker Desktop, wait until it says 'Engine running', then try again."

if (Select-String -Quiet "HONEYPOT_HOST=192.0.2.10" honeypot.env) { Write-Host "Put your honeypot's address in honeypot.env first." -ForegroundColor Red; exit 1 }

Write-Host "Building the log copier..." -ForegroundColor Green
docker compose build honeypot-sync
Stop-If "The build failed. The lines above say why."

New-Item -ItemType Directory -Force config/certs | Out-Null
docker run --rm --user 0 -v "${PWD}/config/certs:/certs" wazuh-lab-honeypot-sync bash /make-certs.sh
Stop-If "Making the certificates failed."

Write-Host "Downloading and starting Wazuh (several GB the first time)..." -ForegroundColor Green
docker compose up -d
Stop-If "Wazuh didn't start. The lines above say why."

$key = docker compose exec -T honeypot-sync python3 /sync.py key
Stop-If "Couldn't read the key. Run setup.ps1 again."

Write-Host "`nWazuh is starting. Give it 2 minutes, then open https://localhost" -ForegroundColor Green
Write-Host "`nNow run this on the honeypot, from the folder you copied there:`n"
Write-Host "sudo bash setup.sh '$key'" -ForegroundColor Cyan
