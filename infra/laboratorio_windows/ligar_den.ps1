# Laboratorio do Den: deixa a VM Windows (den-lab-windows) chegar ao Den, para o agente do EPM. Rode uma vez, no
# PowerShell como administrador:
#
#   powershell -ExecutionPolicy Bypass -File C:\Projetos\Panthera_Den\infra\laboratorio_windows\ligar_den.ps1
#
# O Den roda no WSL e a borda atende em 127.0.0.1:8443 do Windows. A VM so ve o Windows pelo switch interno
# "Den Lab" (192.168.250.1), entao o Windows repassa 192.168.250.1:8443 para 127.0.0.1:8443, aceitando so a rede do
# switch. Na VM, o nome den.lab.test aponta para 192.168.250.1, e a borda so atende ali o caminho do agente
# (/api/v1/epm/...): a console e o resto do Den nao aparecem para a VM.
#
# Para desfazer: ligar_den.ps1 -Remover (o criar_vm.ps1 -Remover tambem desfaz).
param([switch]$Remover)

$ErrorActionPreference = "Stop"
$IpHost = "192.168.250.1"
$Porta = 8443
$Regra = "Panthera Den - agente do EPM na VM"

$eu = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $eu.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Rode no PowerShell como administrador." }

netsh interface portproxy delete v4tov4 listenaddress=$IpHost listenport=$Porta 2>$null | Out-Null
Get-NetFirewallRule -DisplayName $Regra -ErrorAction SilentlyContinue | Remove-NetFirewallRule
if ($Remover) {
    Write-Host "Repasse e regra do firewall removidos."
    return
}
netsh interface portproxy add v4tov4 listenaddress=$IpHost listenport=$Porta connectaddress=127.0.0.1 connectport=$Porta | Out-Null
New-NetFirewallRule -DisplayName $Regra -Direction Inbound -Protocol TCP -LocalAddress $IpHost -LocalPort $Porta -RemoteAddress 192.168.250.0/24 `
    -Action Allow -Profile Any | Out-Null
Write-Host "Pronto: a VM chega ao Den por ${IpHost}:${Porta}. Pode avisar o Claude."
