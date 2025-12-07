# Script para ver los logs del servidor IDS en tiempo real
Write-Host "Mostrando logs del servidor IDS..." -ForegroundColor Green
Write-Host "Presiona Ctrl+C para salir" -ForegroundColor Yellow
Write-Host ""

if (Test-Path "ids_web_server.log") {
    Get-Content "ids_web_server.log" -Wait -Tail 50
} else {
    Write-Host "El archivo de log aún no existe. El servidor debe estar iniciándose..." -ForegroundColor Yellow
    Write-Host "Esperando a que se cree el archivo..." -ForegroundColor Yellow
    while (-not (Test-Path "ids_web_server.log")) {
        Start-Sleep -Seconds 1
    }
    Get-Content "ids_web_server.log" -Wait -Tail 50
}






